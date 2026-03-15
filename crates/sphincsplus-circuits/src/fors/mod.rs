//! FORS (Forest of Random Subsets) verification circuit for SPHINCS+.
//!
//! Given a FORS signature and message digest, derives the FORS public key.
//! 14 trees × (1 leaf hash + 12 Merkle levels) + root compression.

use plonky2::field::extension::Extendable;
use plonky2::hash::hash_types::RichField;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::config::AlgebraicHasher;
use sphincsplus_params::*;

use crate::address::SpxAddressTarget;
use crate::merkle::compute_root_circuit;
use crate::thash::thash_circuit;

/// Extract FORS indices from the message digest in-circuit.
/// Each index is SPX_FORS_HEIGHT (12) bits, extracted from the digest.
///
/// `digest_gl`: GL element targets covering SPX_FORS_MSG_BYTES (21 bytes = 3 GL elements).
///
/// Returns SPX_FORS_TREES (14) targets, each representing a 12-bit index.
pub fn message_to_indices_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    digest_gl: &[Target],
) -> [Target; SPX_FORS_TREES] {
    // We need 14 * 12 = 168 bits from the digest (21 bytes = 168 bits exactly)
    // digest_gl covers ceil(21/8) = 3 GL elements

    // Decompose all GL elements into bits
    let mut all_bits = Vec::new();
    for &gl_elem in digest_gl.iter() {
        let bits = builder.split_le(gl_elem, 64);
        all_bits.extend(bits);
    }

    // Extract 12-bit indices
    let mut indices = [builder.zero(); SPX_FORS_TREES];
    for (tree_idx, index) in indices.iter_mut().enumerate() {
        let bit_offset = tree_idx * SPX_FORS_HEIGHT;
        let mut val = builder.zero();
        for j in 0..SPX_FORS_HEIGHT {
            if bit_offset + j < all_bits.len() {
                let coeff = builder.constant(F::from_canonical_u64(1u64 << j));
                let term = builder.mul(all_bits[bit_offset + j].target, coeff);
                val = builder.add(val, term);
            }
        }
        *index = val;
    }

    indices
}

/// Derive FORS public key from signature in-circuit.
///
/// `sig_gl`: FORS signature as GL elements. Layout per tree:
///   - 2 GL elements for the leaf secret value
///   - 2 * SPX_FORS_HEIGHT GL elements for the auth path
///   Total per tree: 2 + 2*12 = 26 GL elements
///   Total: 14 * 26 = 364 GL elements
///
/// `digest_gl`: 3 GL elements from the message hash.
/// `pub_seed_gl`: 2 GL elements.
/// `fors_addr`: address with layer/tree/keypair pre-set (type = WOTS initially).
///
/// Returns 2 GL elements for the FORS public key.
pub fn fors_pk_from_sig_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    sig_gl: &[Target],
    digest_gl: &[Target],
    pub_seed_gl: &[Target; 2],
    fors_addr: &SpxAddressTarget,
) -> [Target; 2]
where
    PoseidonHash: AlgebraicHasher<F>,
{
    let indices = message_to_indices_circuit(builder, digest_gl);

    let gl_per_tree = 2 + 2 * SPX_FORS_HEIGHT; // 26
    debug_assert_eq!(sig_gl.len(), SPX_FORS_TREES * gl_per_tree);

    let mut fors_tree_addr = fors_addr.clone();
    let mut fors_pk_addr = fors_addr.clone();

    // Set address types by adjusting GL[2]:
    // fors_addr has type=WOTS (0), so gl[2] = 0<<24 + kp_swapped<<32 = kp_swapped<<32
    // We add the new type constant to gl[2] since the old type is 0.
    let forstree_type =
        builder.constant(F::from_canonical_u64((SPX_ADDR_TYPE_FORSTREE as u64) << 24));
    fors_tree_addr.gl[2] = builder.add(fors_addr.gl[2], forstree_type);

    let forspk_type =
        builder.constant(F::from_canonical_u64((SPX_ADDR_TYPE_FORSPK as u64) << 24));
    fors_pk_addr.gl[2] = builder.add(fors_addr.gl[2], forspk_type);

    // Collect all tree roots
    let mut all_roots = Vec::with_capacity(SPX_FORS_TREES * 2);

    for i in 0..SPX_FORS_TREES {
        let sig_offset = i * gl_per_tree;
        let idx_offset_val = (i as u32) * (1u32 << SPX_FORS_HEIGHT);

        let idx_offset = builder.constant(F::from_canonical_u64(idx_offset_val as u64));

        // Set tree_height = 0, tree_index = indices[i] + idx_offset
        let leaf_tree_index = builder.add(indices[i], idx_offset);
        let zero_height = builder.zero();
        fors_tree_addr.set_height_and_index(builder, zero_height, leaf_tree_index);

        // Derive leaf from sig: thash(sig_leaf_value, 1, ctx, fors_tree_addr)
        let sig_leaf = &sig_gl[sig_offset..sig_offset + 2];
        let leaf = thash_circuit(builder, pub_seed_gl, &fors_tree_addr, sig_leaf);

        // Auth path for this tree
        let auth_path =
            &sig_gl[sig_offset + 2..sig_offset + 2 + 2 * SPX_FORS_HEIGHT];

        // Compute root via Merkle authentication path
        let root = compute_root_circuit(
            builder,
            &leaf,
            indices[i],
            idx_offset,
            auth_path,
            SPX_FORS_HEIGHT,
            pub_seed_gl,
            &mut fors_tree_addr,
        );

        all_roots.push(root[0]);
        all_roots.push(root[1]);
    }

    // Hash horizontally across all tree roots: thash(all_roots, SPX_FORS_TREES, ctx, fors_pk_addr)
    thash_circuit(builder, pub_seed_gl, &fors_pk_addr, &all_roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plonky2::field::goldilocks_field::GoldilocksField;
    use plonky2::field::types::Field;
    use plonky2::iop::witness::PartialWitness;
    use plonky2::plonk::circuit_data::CircuitConfig;
    use plonky2::plonk::config::PoseidonGoldilocksConfig;
    use sphincsplus_poseidon::goldilocks::bytes_to_gl;

    type F = GoldilocksField;
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;

    #[test]
    fn test_message_to_indices_circuit() {
        // Test with known digest bytes
        let digest_bytes: [u8; SPX_FORS_MSG_BYTES] = {
            let mut d = [0u8; SPX_FORS_MSG_BYTES];
            for i in 0..SPX_FORS_MSG_BYTES {
                d[i] = (i as u8) * 7 + 3;
            }
            d
        };

        // Native
        let native_indices =
            sphincsplus_poseidon::fors::message_to_indices(&digest_bytes);

        // Convert to GL elements (need ceil(21/8) = 3 GL elements)
        let mut digest_gl = [0u64; 3];
        bytes_to_gl(&mut digest_gl, &digest_bytes);

        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let digest_t: Vec<Target> = digest_gl
            .iter()
            .map(|&v| builder.constant(F::from_canonical_u64(v)))
            .collect();

        let indices = message_to_indices_circuit(&mut builder, &digest_t);

        for i in 0..SPX_FORS_TREES {
            builder.register_public_input(indices[i]);
        }

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        for i in 0..SPX_FORS_TREES {
            assert_eq!(
                proof.public_inputs[i],
                F::from_canonical_u64(native_indices[i] as u64),
                "index[{}] mismatch",
                i
            );
        }
    }
}
