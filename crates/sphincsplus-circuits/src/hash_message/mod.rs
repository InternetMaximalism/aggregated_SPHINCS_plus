//! hash_message circuit for SPHINCS+.
//!
//! Computes: hash_message(R, pk, msg) -> (digest, tree_idx, leaf_idx)
//! Uses the custom Poseidon sponge with DOMAIN_HASH_MESSAGE.

use plonky2::field::extension::Extendable;
use plonky2::hash::hash_types::RichField;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::config::AlgebraicHasher;
use sphincsplus_params::*;

use crate::poseidon_sponge::PoseidonSpongeTarget;

/// Hash message in-circuit.
///
/// `r_gl`: 2 GL elements for the randomizer R.
/// `pk_gl`: 4 GL elements for the public key (pub_seed || root = 32 bytes).
/// `msg_gl`: GL elements for the message (ceil(msg_len / 8) elements).
///
/// Returns:
/// - digest_gl: 3 GL elements covering SPX_FORS_MSG_BYTES (21 bytes)
/// - tree_idx: Target for the tree index (masked to SPX_TREE_BITS = 54 bits)
/// - leaf_idx: Target for the leaf index (masked to SPX_LEAF_BITS = 9 bits)
pub fn hash_message_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    r_gl: &[Target; 2],
    pk_gl: &[Target],
    msg_gl: &[Target],
) -> (Vec<Target>, Target, Target)
where
    PoseidonHash: AlgebraicHasher<F>,
{
    let mut sponge = PoseidonSpongeTarget::new(builder, DOMAIN_HASH_MESSAGE);

    // Absorb R (2 GL elements) + permute
    sponge.absorb(builder, r_gl);
    sponge.permute(builder);

    // Absorb pk (4 GL elements for SPX_PK_BYTES=32 bytes) + permute
    // pk_gl should have ceil(32/8) = 4 elements
    let pk_block: Vec<Target> = pk_gl.iter().copied().take(POSEIDON_RATE).collect();
    sponge.absorb(builder, &pk_block);
    sponge.permute(builder);

    // Absorb message in chunks of POSEIDON_RATE elements
    if msg_gl.is_empty() {
        sponge.permute(builder);
    } else {
        sponge.absorb_and_permute(builder, msg_gl);
    }

    // Squeeze SPX_DGST_BYTES (30 bytes) = ceil(30/8) = 4 GL elements
    let n_squeeze = (SPX_DGST_BYTES + 7) / 8; // = 4
    let squeezed = sponge.squeeze(n_squeeze);

    // The squeezed GL elements contain all the digest bytes.
    // We need to extract:
    // - digest: first SPX_FORS_MSG_BYTES (21) bytes
    // - tree: next SPX_TREE_BYTES (7) bytes, masked to SPX_TREE_BITS (54) bits
    // - leaf_idx: next SPX_LEAF_BYTES (2) bytes, masked to SPX_LEAF_BITS (9) bits
    //
    // In the native code, bytes are squeezed from GL elements, then parsed in big-endian.
    // For the circuit, we extract bits from GL elements and recompose.

    // First, get all bits from the squeezed elements
    let mut all_bits = Vec::new();
    for &gl_elem in squeezed.iter() {
        let bits = builder.split_le(gl_elem, 64);
        all_bits.extend(bits);
    }
    // Total bits: 4 * 64 = 256 (more than enough for 30 bytes = 240 bits)

    // Digest GL elements: first 21 bytes = first 168 bits
    // Pack into 3 GL elements (8, 8, 5 bytes)
    let mut digest_gl = Vec::with_capacity(3);
    for gl_idx in 0..3 {
        let n_bytes = if gl_idx < 2 { 8 } else { 5 };
        let mut elem = builder.zero();
        for byte_idx in 0..n_bytes {
            let bit_offset = gl_idx * 64 + byte_idx * 8;
            for bit_idx in 0..8 {
                if bit_offset + bit_idx < all_bits.len() {
                    let coeff = builder.constant(F::from_canonical_u64(
                        1u64 << (byte_idx * 8 + bit_idx),
                    ));
                    let term = builder.mul(all_bits[bit_offset + bit_idx].target, coeff);
                    elem = builder.add(elem, term);
                }
            }
        }
        digest_gl.push(elem);
    }

    // Tree index: bytes at offset SPX_FORS_MSG_BYTES = 21, length SPX_TREE_BYTES = 7
    // These bytes are in big-endian order in the native code (bytes_to_ull)
    // Bit offset in our squeezed stream: 21 * 8 = 168
    let tree_bit_offset = SPX_FORS_MSG_BYTES * 8; // 168
    let _tree_total_bits = SPX_TREE_BYTES * 8; // 56

    // Extract tree bytes in LE order from our bit stream, then interpret as BE
    // In the native code: bytes_to_ull reads big-endian.
    // Our bits are in LE within each GL element. Bytes at offset 21-27 span
    // GL[2] (bytes 16-23) and GL[3] (bytes 24-31).
    //
    // byte 21 = GL[2] bits [40..48]
    // byte 22 = GL[2] bits [48..56]
    // byte 23 = GL[2] bits [56..64]
    // byte 24 = GL[3] bits [0..8]
    // byte 25 = GL[3] bits [8..16]
    // byte 26 = GL[3] bits [16..24]
    // byte 27 = GL[3] bits [24..32]
    //
    // bytes_to_ull interprets these 7 bytes in big-endian:
    // tree = byte[21]*2^48 + byte[22]*2^40 + ... + byte[27]*2^0
    // Then masked to SPX_TREE_BITS = 54 bits.

    let mut tree_idx = builder.zero();
    for byte_pos in 0..SPX_TREE_BYTES {
        let byte_offset_in_bits = tree_bit_offset + byte_pos * 8;
        // In big-endian: byte at position byte_pos has weight 2^(8*(6-byte_pos))
        let be_shift = (SPX_TREE_BYTES - 1 - byte_pos) * 8;
        for bit_idx in 0..8 {
            if byte_offset_in_bits + bit_idx < all_bits.len() {
                let coeff = builder.constant(F::from_canonical_u64(1u64 << (be_shift + bit_idx)));
                let term = builder.mul(all_bits[byte_offset_in_bits + bit_idx].target, coeff);
                tree_idx = builder.add(tree_idx, term);
            }
        }
    }
    // Mask to SPX_TREE_BITS (54 bits) by decomposing into full byte-count bits
    // then only using the lower SPX_TREE_BITS bits.
    let tree_all_bits = SPX_TREE_BYTES * 8; // 56
    let tree_bits = builder.split_le(tree_idx, tree_all_bits);
    let mut tree_masked = builder.zero();
    for i in 0..SPX_TREE_BITS {
        let coeff = builder.constant(F::from_canonical_u64(1u64 << i));
        let term = builder.mul(tree_bits[i].target, coeff);
        tree_masked = builder.add(tree_masked, term);
    }

    // Leaf index: bytes at offset SPX_FORS_MSG_BYTES + SPX_TREE_BYTES = 28, length SPX_LEAF_BYTES = 2
    let leaf_bit_offset = (SPX_FORS_MSG_BYTES + SPX_TREE_BYTES) * 8; // 224
    let mut leaf_idx = builder.zero();
    for byte_pos in 0..SPX_LEAF_BYTES {
        let byte_offset_in_bits = leaf_bit_offset + byte_pos * 8;
        let be_shift = (SPX_LEAF_BYTES - 1 - byte_pos) * 8;
        for bit_idx in 0..8 {
            if byte_offset_in_bits + bit_idx < all_bits.len() {
                let coeff = builder.constant(F::from_canonical_u64(1u64 << (be_shift + bit_idx)));
                let term = builder.mul(all_bits[byte_offset_in_bits + bit_idx].target, coeff);
                leaf_idx = builder.add(leaf_idx, term);
            }
        }
    }
    // Mask to SPX_LEAF_BITS (9 bits) by decomposing into full byte-count bits
    let leaf_all_bits = SPX_LEAF_BYTES * 8; // 16
    let leaf_bits = builder.split_le(leaf_idx, leaf_all_bits);
    let mut leaf_masked = builder.zero();
    for i in 0..SPX_LEAF_BITS {
        let coeff = builder.constant(F::from_canonical_u64(1u64 << i));
        let term = builder.mul(leaf_bits[i].target, coeff);
        leaf_masked = builder.add(leaf_masked, term);
    }

    (digest_gl, tree_masked, leaf_masked)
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
    use sphincsplus_poseidon::hash_functions;

    type F = GoldilocksField;
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;

    #[test]
    fn test_hash_message_circuit() {
        // Use test vectors from the signature verification
        let pk_hex = "2122232425262728292a2b2c2d2e2f30f9fcb2b475e022acffc3ef0f7ad11c33";
        let pk: Vec<u8> = (0..pk_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&pk_hex[i..i + 2], 16).unwrap())
            .collect();

        let msg = b"test message for sphincs+";
        let sig_hex = include_str!("../../../sphincsplus-poseidon/tests/sig_vector.hex");
        let sig: Vec<u8> = {
            let hex = sig_hex.trim();
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        };
        let r = &sig[..SPX_N];

        // Native computation
        let ctx = SpxCtx {
            pub_seed: {
                let mut s = [0u8; SPX_N];
                s.copy_from_slice(&pk[..SPX_N]);
                s
            },
            sk_seed: [0u8; SPX_N],
        };

        let (native_digest, native_tree, native_leaf) =
            hash_functions::hash_message(r, &pk, msg, &ctx);

        // Convert to GL elements
        let mut r_gl = [0u64; 2];
        bytes_to_gl(&mut r_gl, r);
        let mut pk_gl = [0u64; 4];
        bytes_to_gl(&mut pk_gl, &pk);
        let mut msg_gl = [0u64; 4]; // ceil(25/8) = 4
        bytes_to_gl(&mut msg_gl, msg);
        let msg_n_gl = (msg.len() + 7) / 8;

        let mut digest_gl_expected = [0u64; 3];
        bytes_to_gl(&mut digest_gl_expected, &native_digest);

        // Build circuit
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let r_t = [
            builder.constant(F::from_canonical_u64(r_gl[0])),
            builder.constant(F::from_canonical_u64(r_gl[1])),
        ];
        let pk_t: Vec<Target> = pk_gl
            .iter()
            .map(|&v| builder.constant(F::from_canonical_u64(v)))
            .collect();
        let msg_t: Vec<Target> = msg_gl[..msg_n_gl]
            .iter()
            .map(|&v| builder.constant(F::from_canonical_u64(v)))
            .collect();

        let (digest, tree, leaf) =
            hash_message_circuit(&mut builder, &r_t, &pk_t, &msg_t);

        // Register outputs
        for d in &digest {
            builder.register_public_input(*d);
        }
        builder.register_public_input(tree);
        builder.register_public_input(leaf);

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        // Verify digest
        for i in 0..3 {
            assert_eq!(
                proof.public_inputs[i],
                F::from_canonical_u64(digest_gl_expected[i]),
                "digest[{}] mismatch",
                i
            );
        }

        // Verify tree index
        assert_eq!(
            proof.public_inputs[3],
            F::from_canonical_u64(native_tree),
            "tree index mismatch: got {:?}, expected {}",
            proof.public_inputs[3],
            native_tree
        );

        // Verify leaf index
        assert_eq!(
            proof.public_inputs[4],
            F::from_canonical_u64(native_leaf as u64),
            "leaf index mismatch: got {:?}, expected {}",
            proof.public_inputs[4],
            native_leaf
        );
    }
}
