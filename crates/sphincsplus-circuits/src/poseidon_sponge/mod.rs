//! Custom Poseidon sponge circuit for SPHINCS+.
//!
//! SPHINCS+ uses a different sponge construction than Plonky2's built-in:
//! - Capacity-first: state[0..4] = capacity, state[4..12] = rate
//! - XOR-absorb: new data is added (field addition) to rate, not overwritten
//! - Domain tag: state[0] is initialized with a domain separation tag
//!
//! We use `builder.permute::<PoseidonHash>()` for the raw permutation,
//! which is identical between SPHINCS+ and Plonky2.

use plonky2::field::extension::Extendable;
use plonky2::hash::hash_types::RichField;
use plonky2::hash::hashing::PlonkyPermutation;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::config::AlgebraicHasher;
use sphincsplus_params::{POSEIDON_CAPACITY, POSEIDON_RATE, POSEIDON_WIDTH};

/// A Poseidon sponge state in-circuit with SPHINCS+ layout.
/// state[0..4] = capacity (domain tag in [0]), state[4..12] = rate.
#[derive(Clone, Debug)]
pub struct PoseidonSpongeTarget {
    pub state: [Target; POSEIDON_WIDTH],
}

impl PoseidonSpongeTarget {
    /// Create a new sponge with the given domain tag, rest initialized to zero.
    pub fn new<F: RichField + Extendable<D>, const D: usize>(
        builder: &mut CircuitBuilder<F, D>,
        domain_tag: u64,
    ) -> Self {
        let zero = builder.zero();
        let mut state = [zero; POSEIDON_WIDTH];
        state[0] = builder.constant(F::from_canonical_u64(domain_tag));
        Self { state }
    }

    /// XOR-absorb (field addition) a slice of targets into the rate portion.
    /// `inputs` must have length <= POSEIDON_RATE.
    pub fn absorb<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        inputs: &[Target],
    ) {
        debug_assert!(inputs.len() <= POSEIDON_RATE);
        for (i, &input) in inputs.iter().enumerate() {
            self.state[i + POSEIDON_CAPACITY] =
                builder.add(self.state[i + POSEIDON_CAPACITY], input);
        }
    }

    /// Apply the Poseidon permutation to the state.
    pub fn permute<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
    ) where
        PoseidonHash: AlgebraicHasher<F>,
    {
        let perm_in =
            <PoseidonHash as AlgebraicHasher<F>>::AlgebraicPermutation::new(
                self.state.iter().copied(),
            );
        let perm_out = builder.permute::<PoseidonHash>(perm_in);
        for i in 0..POSEIDON_WIDTH {
            self.state[i] = perm_out.as_ref()[i];
        }
    }

    /// Absorb a full block and permute. If inputs.len() <= POSEIDON_RATE,
    /// absorb all and permute once. Otherwise, absorb in chunks.
    pub fn absorb_and_permute<F: RichField + Extendable<D>, const D: usize>(
        &mut self,
        builder: &mut CircuitBuilder<F, D>,
        inputs: &[Target],
    ) where
        PoseidonHash: AlgebraicHasher<F>,
    {
        for chunk in inputs.chunks(POSEIDON_RATE) {
            self.absorb(builder, chunk);
            self.permute(builder);
        }
    }

    /// Squeeze `n` elements from the rate portion (n <= POSEIDON_RATE).
    pub fn squeeze(&self, n: usize) -> Vec<Target> {
        debug_assert!(n <= POSEIDON_RATE);
        self.state[POSEIDON_CAPACITY..POSEIDON_CAPACITY + n].to_vec()
    }
}

/// Convert a byte array (as Targets representing individual bytes) to Goldilocks
/// field element Targets using little-endian packing (8 bytes per element).
/// Each byte Target should hold a value in [0, 255].
pub fn bytes_to_gl_targets<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    bytes: &[Target],
) -> Vec<Target> {
    let mut result = Vec::new();
    for chunk in bytes.chunks(8) {
        let mut elem = builder.zero();
        for (j, &byte) in chunk.iter().enumerate() {
            let shift = builder.constant(F::from_canonical_u64(1u64 << (8 * j)));
            let shifted = builder.mul(byte, shift);
            elem = builder.add(elem, shifted);
        }
        // Note: We don't reduce mod p here because valid SPHINCS+ inputs
        // are always < 2^64 and Goldilocks handles this naturally.
        result.push(elem);
    }
    result
}

/// Convert Goldilocks field element Targets back to byte Targets (little-endian).
/// Returns `n_bytes` byte targets from the given field elements.
/// Uses range checks to ensure each byte is in [0, 255].
pub fn gl_to_byte_targets<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    elements: &[Target],
    n_bytes: usize,
) -> Vec<Target> {
    let mut result = Vec::with_capacity(n_bytes);
    let mut remaining = n_bytes;

    for &elem in elements {
        if remaining == 0 {
            break;
        }
        let bytes_from_this = std::cmp::min(8, remaining);

        // Split the field element into bytes using the low_bits decomposition
        let bits = builder.split_le(elem, 64);
        for byte_idx in 0..bytes_from_this {
            // Compose 8 bits into a byte
            let byte_bits = &bits[byte_idx * 8..(byte_idx + 1) * 8];
            let mut byte_val = builder.zero();
            for (bit_idx, &bit) in byte_bits.iter().enumerate() {
                let coeff = builder.constant(F::from_canonical_u64(1u64 << bit_idx));
                let term = builder.mul(bit.target, coeff);
                byte_val = builder.add(byte_val, term);
            }
            result.push(byte_val);
        }
        remaining -= bytes_from_this;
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
    use sphincsplus_poseidon::goldilocks::bytes_to_gl;
    use sphincsplus_poseidon::poseidon::poseidon_permute;
    use sphincsplus_poseidon::sponge::poseidon_sponge;

    type F = GoldilocksField;
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;

    #[test]
    fn test_sponge_circuit_matches_native() {
        // Test: sponge with domain_tag=4 (THASH), input = [1,2,3,4,5,6]
        let domain_tag = 4u64;
        let input_vals: Vec<u64> = vec![1, 2, 3, 4, 5, 6];

        // Native computation
        let mut native_out = [0u8; 16];
        poseidon_sponge(&mut native_out, &input_vals, domain_tag);

        // Circuit computation
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let mut sponge = PoseidonSpongeTarget::new(&mut builder, domain_tag);

        // Create input targets
        let input_targets: Vec<Target> = input_vals
            .iter()
            .map(|&v| builder.constant(F::from_canonical_u64(v)))
            .collect();

        sponge.absorb(&mut builder, &input_targets);
        sponge.permute(&mut builder);

        // Squeeze 2 elements (16 bytes)
        let squeezed = sponge.squeeze(2);

        // Register as public inputs for verification
        builder.register_public_input(squeezed[0]);
        builder.register_public_input(squeezed[1]);

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof generation failed");

        // Verify proof
        circuit.verify(proof.clone()).expect("verification failed");

        // Check outputs match native
        let mut expected_gl = [0u64; 2];
        bytes_to_gl(&mut expected_gl, &native_out);

        assert_eq!(
            proof.public_inputs[0],
            F::from_canonical_u64(expected_gl[0]),
            "first element mismatch"
        );
        assert_eq!(
            proof.public_inputs[1],
            F::from_canonical_u64(expected_gl[1]),
            "second element mismatch"
        );
    }

    #[test]
    fn test_sponge_multi_block_absorb() {
        // Test multi-block absorption (more than POSEIDON_RATE elements)
        let domain_tag = 4u64;
        let input_vals: Vec<u64> = (1..=12).collect(); // 12 elements = 1.5 blocks

        // Native
        let mut native_out = [0u8; 16];
        poseidon_sponge(&mut native_out, &input_vals, domain_tag);

        // Circuit
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let mut sponge = PoseidonSpongeTarget::new(&mut builder, domain_tag);
        let input_targets: Vec<Target> = input_vals
            .iter()
            .map(|&v| builder.constant(F::from_canonical_u64(v)))
            .collect();

        sponge.absorb_and_permute(&mut builder, &input_targets);

        let squeezed = sponge.squeeze(2);
        builder.register_public_input(squeezed[0]);
        builder.register_public_input(squeezed[1]);

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof generation failed");
        circuit.verify(proof.clone()).expect("verification failed");

        let mut expected_gl = [0u64; 2];
        bytes_to_gl(&mut expected_gl, &native_out);

        assert_eq!(
            proof.public_inputs[0],
            F::from_canonical_u64(expected_gl[0])
        );
        assert_eq!(
            proof.public_inputs[1],
            F::from_canonical_u64(expected_gl[1])
        );
    }

    #[test]
    fn test_permute_circuit_matches_native() {
        // Direct permutation test: all zeros
        let mut native_state = [0u64; 12];
        poseidon_permute(&mut native_state);

        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let zero = builder.zero();
        let mut sponge = PoseidonSpongeTarget {
            state: [zero; POSEIDON_WIDTH],
        };
        sponge.permute(&mut builder);

        for i in 0..POSEIDON_WIDTH {
            builder.register_public_input(sponge.state[i]);
        }

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof generation failed");
        circuit.verify(proof.clone()).expect("verification failed");

        for i in 0..POSEIDON_WIDTH {
            assert_eq!(
                proof.public_inputs[i],
                F::from_canonical_u64(native_state[i]),
                "state[{}] mismatch: circuit={:?}, native={:016x}",
                i,
                proof.public_inputs[i],
                native_state[i]
            );
        }
    }
}
