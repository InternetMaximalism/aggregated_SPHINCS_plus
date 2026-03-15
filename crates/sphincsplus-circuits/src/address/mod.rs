//! Address manipulation circuit for SPHINCS+.
//!
//! Represents the 32-byte SPHINCS+ address as 4 Goldilocks field elements
//! matching the native `bytes_to_gl` packing (LE 8-byte chunks).

use plonky2::field::extension::Extendable;
use plonky2::hash::hash_types::RichField;
use plonky2::iop::target::Target;
use plonky2::plonk::circuit_builder::CircuitBuilder;

/// 4 Goldilocks elements representing a 32-byte SPHINCS+ address.
///
/// GL element layout (from bytes_to_gl LE packing):
/// - gl[0] = bytes[0..8]:  contains layer at byte[3]  → layer << 24
/// - gl[1] = bytes[8..16]: contains tree (BE u64)     → tree_byte_swapped
/// - gl[2] = bytes[16..24]: type at byte[19], keypair (BE u32) at bytes[20..24]
/// - gl[3] = bytes[24..32]: chain/height at byte[27], hash/index (BE u32) at bytes[28..32]
#[derive(Clone, Debug)]
pub struct SpxAddressTarget {
    pub gl: [Target; 4],
}

impl SpxAddressTarget {
    /// Create a zero address.
    pub fn new<F: RichField + Extendable<D>, const D: usize>(
        builder: &mut CircuitBuilder<F, D>,
    ) -> Self {
        let zero = builder.zero();
        Self { gl: [zero; 4] }
    }

    /// Build GL[0] from layer (u8 value).
    /// GL[0] = layer << 24
    pub fn set_layer<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        layer: Target,
    ) {
        let shift = builder.constant(F::from_canonical_u64(1u64 << 24));
        self.gl[0] = builder.mul(layer, shift);
    }

    /// Build GL[0] from a constant layer value.
    pub fn set_layer_const<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        layer: u32,
    ) {
        self.gl[0] = builder.constant(F::from_canonical_u64((layer as u64) << 24));
    }

    /// Set GL[1] from tree value. Requires byte-swapping.
    /// tree is a u64 field element; GL[1] = tree.swap_bytes().
    pub fn set_tree<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        tree: Target,
    ) {
        self.gl[1] = byte_swap_u64_target(builder, tree);
    }

    /// Set GL[1] from a constant tree value.
    pub fn set_tree_const<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        tree: u64,
    ) {
        self.gl[1] = builder.constant(F::from_canonical_u64(tree.swap_bytes()));
    }

    /// Build GL[2] from type (u8 constant) and keypair (u32 target).
    /// GL[2] = type << 24 + keypair_swapped << 32
    pub fn set_type_and_keypair<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        addr_type: u8,
        keypair: Target,
    ) {
        let type_part = builder.constant(F::from_canonical_u64((addr_type as u64) << 24));
        let kp_swapped = byte_swap_u32_target(builder, keypair);
        let shift32 = builder.constant(F::from_canonical_u64(1u64 << 32));
        let kp_shifted = builder.mul(kp_swapped, shift32);
        self.gl[2] = builder.add(type_part, kp_shifted);
    }

    /// Build GL[2] from constant type and constant keypair.
    pub fn set_type_and_keypair_const<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        addr_type: u8,
        keypair: u32,
    ) {
        let val =
            ((addr_type as u64) << 24) | ((keypair.swap_bytes() as u64) << 32);
        self.gl[2] = builder.constant(F::from_canonical_u64(val));
    }

    /// Set just the type (keeping keypair at 0).
    pub fn set_type_const<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        addr_type: u8,
    ) {
        self.gl[2] = builder.constant(F::from_canonical_u64((addr_type as u64) << 24));
    }

    /// Build GL[3] from chain/height (u8) and hash/index (u32).
    /// GL[3] = chain_or_height << 24 + index_swapped << 32
    pub fn set_chain_and_hash<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        chain: Target,
        hash_addr: Target,
    ) {
        let shift24 = builder.constant(F::from_canonical_u64(1u64 << 24));
        let chain_part = builder.mul(chain, shift24);

        // hash_addr is a single byte at position 31 (bit offset 56 in GL[3])
        let shift56 = builder.constant(F::from_canonical_u64(1u64 << 56));
        let hash_part = builder.mul(hash_addr, shift56);

        self.gl[3] = builder.add(chain_part, hash_part);
    }

    /// Build GL[3] from height and tree_index (for Merkle addresses).
    /// GL[3] = height << 24 + tree_index_swapped << 32
    pub fn set_height_and_index<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        height: Target,
        tree_index: Target,
    ) {
        let shift24 = builder.constant(F::from_canonical_u64(1u64 << 24));
        let height_part = builder.mul(height, shift24);

        let idx_swapped = byte_swap_u32_target(builder, tree_index);
        let shift32 = builder.constant(F::from_canonical_u64(1u64 << 32));
        let idx_part = builder.mul(idx_swapped, shift32);

        self.gl[3] = builder.add(height_part, idx_part);
    }

    /// Build GL[3] from constant chain and constant hash.
    pub fn set_chain_and_hash_const<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        chain: u32,
        hash_addr: u32,
    ) {
        let val = ((chain as u64) << 24) | ((hash_addr as u64) << 56);
        self.gl[3] = builder.constant(F::from_canonical_u64(val));
    }

    /// Copy subtree address (layer + tree = GL[0] and GL[1]) from another address.
    pub fn copy_subtree_addr(&mut self, src: &SpxAddressTarget) {
        self.gl[0] = src.gl[0];
        self.gl[1] = src.gl[1];
    }

    /// Copy keypair address (layer + tree + keypair = GL[0], GL[1], and keypair part of GL[2]).
    /// This also copies the type since GL[2] contains both type and keypair.
    pub fn copy_keypair_addr(&mut self, src: &SpxAddressTarget) {
        self.gl[0] = src.gl[0];
        self.gl[1] = src.gl[1];
        self.gl[2] = src.gl[2];
    }
}

/// Byte-swap a u64 target in-circuit.
/// Decomposes into 8 bytes and reassembles in reverse order.
pub fn byte_swap_u64_target<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    val: Target,
) -> Target {
    let bits = builder.split_le(val, 64);
    let mut result = builder.zero();
    for byte_idx in 0..8usize {
        let dst_shift = (7 - byte_idx) * 8;
        for bit_idx in 0..8usize {
            let src_bit = bits[byte_idx * 8 + bit_idx].target;
            let coeff = builder.constant(F::from_canonical_u64(1u64 << (dst_shift + bit_idx)));
            let term = builder.mul(src_bit, coeff);
            result = builder.add(result, term);
        }
    }
    result
}

/// Byte-swap a u32 target in-circuit.
/// Decomposes into 4 bytes and reassembles in reverse order.
pub fn byte_swap_u32_target<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    val: Target,
) -> Target {
    let bits = builder.split_le(val, 32);
    let mut result = builder.zero();
    for byte_idx in 0..4usize {
        let dst_shift = (3 - byte_idx) * 8;
        for bit_idx in 0..8usize {
            let src_bit = bits[byte_idx * 8 + bit_idx].target;
            let coeff = builder.constant(F::from_canonical_u64(1u64 << (dst_shift + bit_idx)));
            let term = builder.mul(src_bit, coeff);
            result = builder.add(result, term);
        }
    }
    result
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
    fn test_address_gl_packing() {
        // Create a native address and compare GL packing
        let mut addr = SpxAddress::new();
        addr.set_layer(3);
        addr.set_tree(0x123456789A);
        addr.set_type(SPX_ADDR_TYPE_WOTS);
        addr.set_keypair(42);
        addr.set_chain(7);
        addr.set_hash_addr(5);

        let mut native_gl = [0u64; 4];
        bytes_to_gl(&mut native_gl, &addr.bytes);

        // Build circuit
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let mut addr_t = SpxAddressTarget::new(&mut builder);
        addr_t.set_layer_const(&mut builder, 3);

        let tree_t = builder.constant(F::from_canonical_u64(0x123456789A));
        addr_t.set_tree(&mut builder, tree_t);

        addr_t.set_type_and_keypair_const(&mut builder, SPX_ADDR_TYPE_WOTS, 42);
        addr_t.set_chain_and_hash_const(&mut builder, 7, 5);

        for i in 0..4 {
            builder.register_public_input(addr_t.gl[i]);
        }

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        for i in 0..4 {
            assert_eq!(
                proof.public_inputs[i],
                F::from_canonical_u64(native_gl[i]),
                "GL[{}] mismatch: got {:?}, expected {:016x}",
                i,
                proof.public_inputs[i],
                native_gl[i]
            );
        }
    }

    #[test]
    fn test_byte_swap_u64() {
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let val: u64 = 0x0102030405060708;
        let input = builder.constant(F::from_canonical_u64(val));
        let swapped = byte_swap_u64_target(&mut builder, input);
        builder.register_public_input(swapped);

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        let expected = val.swap_bytes();
        assert_eq!(
            proof.public_inputs[0],
            F::from_canonical_u64(expected),
            "swap mismatch"
        );
    }
}
