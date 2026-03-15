//! Merkle tree authentication path verification circuit.
//!
//! compute_root: given a leaf, leaf_idx, auth_path, and tree_height,
//! computes the Merkle root using thash with 2 blocks at each level.

use plonky2::field::extension::Extendable;
use plonky2::hash::hash_types::RichField;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::config::AlgebraicHasher;

use crate::address::SpxAddressTarget;
use crate::thash::thash_circuit;

/// Right-shift a Target by `shift` bits in-circuit.
/// Decomposes into bits, drops low `shift` bits, recomposes.
pub fn rsh_target<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    val: Target,
    num_bits: usize,
    shift: usize,
) -> Target {
    let bits = builder.split_le(val, num_bits);
    let mut result = builder.zero();
    for (i, &bit) in bits[shift..].iter().enumerate() {
        let coeff = builder.constant(F::from_canonical_u64(1u64 << i));
        let term = builder.mul(bit.target, coeff);
        result = builder.add(result, term);
    }
    result
}

/// Compute Merkle root in-circuit.
///
/// `leaf`: 2 GL elements (= SPX_N bytes) for the leaf node.
/// `leaf_idx`: Target representing the leaf index (u32).
/// `idx_offset`: Target representing the index offset.
/// `auth_path`: slice of 2 * tree_height GL elements (each auth node = 2 GL).
/// `tree_height`: height of the tree (compile-time constant).
/// `pub_seed_gl`: 2 GL elements for public seed.
/// `addr`: address target. GL[0], GL[1], GL[2] should be pre-set (layer/tree/type).
///         GL[3] (height/index) will be set at each level.
///
/// Returns 2 GL elements for the root.
pub fn compute_root_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    leaf: &[Target; 2],
    leaf_idx: Target,
    idx_offset: Target,
    auth_path: &[Target], // 2 * tree_height GL elements
    tree_height: usize,
    pub_seed_gl: &[Target; 2],
    addr: &mut SpxAddressTarget,
) -> [Target; 2]
where
    PoseidonHash: AlgebraicHasher<F>,
{
    debug_assert_eq!(auth_path.len(), 2 * tree_height);

    // Bit-decompose leaf_idx to determine swap direction at each level.
    // We need tree_height bits.
    let idx_bits = builder.split_le(leaf_idx, tree_height);

    // Track current node and running indices
    let mut current = [leaf[0], leaf[1]];
    let mut running_leaf_idx = leaf_idx;
    let mut running_idx_offset = idx_offset;

    for i in 0..tree_height {
        let auth_0 = auth_path[2 * i];
        let auth_1 = auth_path[2 * i + 1];

        // If bit i of leaf_idx is 1: auth goes left, current goes right
        // If bit i is 0: current goes left, auth goes right
        let swap = idx_bits[i];

        let left_0 = builder._if(swap, auth_0, current[0]);
        let left_1 = builder._if(swap, auth_1, current[1]);
        let right_0 = builder._if(swap, current[0], auth_0);
        let right_1 = builder._if(swap, current[1], auth_1);

        // Shift indices: leaf_idx >>= 1, idx_offset >>= 1
        running_leaf_idx = rsh_target(builder, running_leaf_idx, tree_height - i, 1);
        running_idx_offset = rsh_target(builder, running_idx_offset, 32, 1);

        // Set address height and index
        let height_target = builder.constant(F::from_canonical_u64((i + 1) as u64));
        let idx_sum = builder.add(running_leaf_idx, running_idx_offset);
        addr.set_height_and_index(builder, height_target, idx_sum);

        // Concatenate left || right for thash with 2 blocks
        let input = [left_0, left_1, right_0, right_1];
        current = thash_circuit(builder, pub_seed_gl, addr, &input);
    }

    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use plonky2::field::goldilocks_field::GoldilocksField;
    use plonky2::field::types::Field;
    use plonky2::iop::witness::PartialWitness;
    use plonky2::plonk::circuit_data::CircuitConfig;
    use plonky2::plonk::config::PoseidonGoldilocksConfig;
    use sphincsplus_params::*;
    use sphincsplus_poseidon::goldilocks::bytes_to_gl;

    type F = GoldilocksField;
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;

    #[test]
    fn test_compute_root_circuit() {
        // Small test: tree_height=3, known leaf and auth path
        let ctx = SpxCtx {
            pub_seed: {
                let mut s = [0u8; SPX_N];
                for i in 0..SPX_N {
                    s[i] = (i as u8) + 0x10;
                }
                s
            },
            sk_seed: [0u8; SPX_N],
        };

        let mut leaf = [0u8; SPX_N];
        for i in 0..SPX_N {
            leaf[i] = (i as u8) + 0x40;
        }

        let tree_height = 3;
        let mut auth_path_bytes = vec![0u8; tree_height * SPX_N];
        for i in 0..auth_path_bytes.len() {
            auth_path_bytes[i] = (i as u8) + 0x50;
        }

        let leaf_idx: u32 = 5; // binary 101
        let idx_offset: u32 = 0;

        // Native computation
        let mut addr = SpxAddress::new();
        addr.set_type(SPX_ADDR_TYPE_HASHTREE);
        addr.set_layer(2);
        addr.set_tree(0x42);

        let native_root = sphincsplus_poseidon::fors::compute_root(
            &leaf,
            leaf_idx,
            idx_offset,
            &auth_path_bytes,
            tree_height,
            &ctx,
            &mut addr,
        );

        // Convert to GL elements
        let mut ps_gl = [0u64; 2];
        bytes_to_gl(&mut ps_gl, &ctx.pub_seed);
        let mut leaf_gl = [0u64; 2];
        bytes_to_gl(&mut leaf_gl, &leaf);

        let mut auth_gl = Vec::new();
        for i in 0..tree_height {
            let mut tmp = [0u64; 2];
            bytes_to_gl(&mut tmp, &auth_path_bytes[i * SPX_N..(i + 1) * SPX_N]);
            auth_gl.push(tmp[0]);
            auth_gl.push(tmp[1]);
        }

        let mut expected_gl = [0u64; 2];
        bytes_to_gl(&mut expected_gl, &native_root);

        // Build circuit
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let ps_t = [
            builder.constant(F::from_canonical_u64(ps_gl[0])),
            builder.constant(F::from_canonical_u64(ps_gl[1])),
        ];
        let leaf_t = [
            builder.constant(F::from_canonical_u64(leaf_gl[0])),
            builder.constant(F::from_canonical_u64(leaf_gl[1])),
        ];
        let idx_t = builder.constant(F::from_canonical_u64(leaf_idx as u64));
        let offset_t = builder.constant(F::from_canonical_u64(idx_offset as u64));
        let auth_t: Vec<Target> = auth_gl
            .iter()
            .map(|&v| builder.constant(F::from_canonical_u64(v)))
            .collect();

        // Reconstruct initial address state
        let mut addr_reset = SpxAddress::new();
        addr_reset.set_type(SPX_ADDR_TYPE_HASHTREE);
        addr_reset.set_layer(2);
        addr_reset.set_tree(0x42);
        let mut addr_gl_vals = [0u64; 4];
        bytes_to_gl(&mut addr_gl_vals, &addr_reset.bytes);

        let mut addr_t = SpxAddressTarget {
            gl: [
                builder.constant(F::from_canonical_u64(addr_gl_vals[0])),
                builder.constant(F::from_canonical_u64(addr_gl_vals[1])),
                builder.constant(F::from_canonical_u64(addr_gl_vals[2])),
                builder.constant(F::from_canonical_u64(addr_gl_vals[3])),
            ],
        };

        let root = compute_root_circuit(
            &mut builder,
            &leaf_t,
            idx_t,
            offset_t,
            &auth_t,
            tree_height,
            &ps_t,
            &mut addr_t,
        );

        builder.register_public_input(root[0]);
        builder.register_public_input(root[1]);

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        assert_eq!(
            proof.public_inputs[0],
            F::from_canonical_u64(expected_gl[0]),
            "root[0] mismatch"
        );
        assert_eq!(
            proof.public_inputs[1],
            F::from_canonical_u64(expected_gl[1]),
            "root[1] mismatch"
        );
    }
}
