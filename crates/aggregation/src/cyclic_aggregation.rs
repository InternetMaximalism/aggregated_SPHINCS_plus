//! Cyclic recursion circuit for aggregating SPHINCS+ signature verifications.
//!
//! This circuit verifies an "inner proof" (a proof that a SPHINCS+ signature
//! was valid) and optionally a "previous aggregation proof" (cyclic recursion).
//! It maintains a running hash accumulator and a count of verified signatures.
//!
//! The inner proof's public inputs contain:
//! - pk_hash[0..4]: Poseidon hash of the signer's public key
//! - msg_hash[0..4]: Poseidon hash of the signed message
//!
//! The aggregation proof's public inputs contain:
//! - acc_hash[0..4]: Running hash accumulator = H(prev_acc, pk_hash, msg_hash)
//! - count: Number of signatures aggregated so far
//! - [verifier_data]: Appended automatically by Plonky2 for cyclic recursion

use anyhow::Result;
use hashbrown::HashMap;
use plonky2::field::extension::Extendable;
use plonky2::gates::constant::ConstantGate;
use plonky2::gates::noop::NoopGate;
use plonky2::hash::hash_types::{HashOutTarget, RichField, NUM_HASH_OUT_ELTS};
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::{BoolTarget, Target};
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::circuit_data::{
    CircuitConfig, CircuitData, CommonCircuitData, VerifierCircuitData, VerifierCircuitTarget,
};
use plonky2::plonk::config::{AlgebraicHasher, GenericConfig};
use plonky2::plonk::proof::{ProofWithPublicInputs, ProofWithPublicInputsTarget};
use plonky2::recursion::cyclic_recursion::check_cyclic_proof_verifier_data;
use plonky2::recursion::dummy_circuit::cyclic_base_proof;

/// Number of user-defined public inputs (before verifier data).
/// - accumulated_hash: 4 elements (NUM_HASH_OUT_ELTS)
/// - count: 1 element
pub const USER_PI_COUNT: usize = NUM_HASH_OUT_ELTS + 1;

/// Indices into the public inputs
pub const ACC_HASH_START: usize = 0;
pub const ACC_HASH_END: usize = NUM_HASH_OUT_ELTS;
pub const COUNT_IDX: usize = NUM_HASH_OUT_ELTS;

/// Number of public inputs for the inner proof.
/// The inner proof outputs: pk_hash (4) + msg_hash (4) = 8 elements
pub const INNER_PI_COUNT: usize = 2 * NUM_HASH_OUT_ELTS;

/// The cyclic aggregation circuit.
pub struct CyclicAggregationCircuit<
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
    const D: usize,
> {
    pub data: CircuitData<F, C, D>,
    is_first_step: BoolTarget,
    inner_proof_target: ProofWithPublicInputsTarget<D>,
    prev_proof_target: ProofWithPublicInputsTarget<D>,
    verifier_data_target: VerifierCircuitTarget,
}

/// Compute the length of verifier data in public inputs.
fn vd_vec_len(config: &CircuitConfig) -> usize {
    NUM_HASH_OUT_ELTS + NUM_HASH_OUT_ELTS * config.fri_config.num_cap_elements()
}

/// Pre-compute the CommonCircuitData for the cyclic aggregation circuit.
/// Uses the 3-layer construction pattern to determine the correct gate count.
fn common_data_for_aggregation<
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    const D: usize,
>(
    inner_common: &CommonCircuitData<F, D>,
) -> CommonCircuitData<F, D>
where
    C::Hasher: AlgebraicHasher<F>,
{
    let config = CircuitConfig::standard_recursion_config();

    // Layer 0: minimal circuit
    let builder = CircuitBuilder::<F, D>::new(config.clone());
    let data = builder.build::<C>();

    // Layer 1: circuit that verifies a layer-0 proof
    let mut builder = CircuitBuilder::<F, D>::new(config.clone());
    let proof = builder.add_virtual_proof_with_pis(&data.common);
    let vd = VerifierCircuitTarget {
        constants_sigmas_cap: builder.add_virtual_cap(data.common.config.fri_config.cap_height),
        circuit_digest: builder.add_virtual_hash(),
    };
    builder.verify_proof::<C>(&proof, &vd, &data.common);
    let data = builder.build::<C>();

    // Layer 2: circuit that verifies a layer-1 proof + inner proof structure
    let mut builder = CircuitBuilder::<F, D>::new(config.clone());

    // Verify a layer-1-sized proof
    let proof = builder.add_virtual_proof_with_pis(&data.common);
    let vd = VerifierCircuitTarget {
        constants_sigmas_cap: builder.add_virtual_cap(data.common.config.fri_config.cap_height),
        circuit_digest: builder.add_virtual_hash(),
    };
    builder.verify_proof::<C>(&proof, &vd, &data.common);

    // Also verify an inner proof to account for its gates
    let inner_proof = builder.add_virtual_proof_with_pis(inner_common);
    let inner_vd = VerifierCircuitTarget {
        constants_sigmas_cap: builder
            .add_virtual_cap(inner_common.config.fri_config.cap_height),
        circuit_digest: builder.add_virtual_hash(),
    };
    builder.verify_proof::<C>(&inner_proof, &inner_vd, inner_common);

    // Add some hash computations to match the accumulator logic
    let hash_targets = builder.add_virtual_targets(12).to_vec();
    let _h = builder.hash_n_to_hash_no_pad::<PoseidonHash>(hash_targets);

    // Add ConstantGate to match cyclic_base_proof's dummy circuit
    // (cyclic_base_proof always uses builder.zero()/constant() which introduces ConstantGate)
    builder.add_gate(
        ConstantGate::new(config.num_constants),
        vec![],
    );

    // Pad to ensure sufficient degree
    while builder.num_gates() < 1 << 14 {
        builder.add_gate(NoopGate, vec![]);
    }

    let mut common = builder.build::<C>().common;
    common.num_public_inputs = USER_PI_COUNT + vd_vec_len(&config);
    common
}

impl<F, C, const D: usize> CyclicAggregationCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    C::Hasher: AlgebraicHasher<F>,
{
    /// Build the cyclic aggregation circuit.
    ///
    /// `inner_verifier_data`: The verifier data for the inner (SPHINCS+ verification) circuit.
    /// `inner_common`: The CommonCircuitData for the inner circuit.
    pub fn new(
        inner_verifier_data: &VerifierCircuitData<F, C, D>,
        inner_common: &CommonCircuitData<F, D>,
    ) -> Self {
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config.clone());

        // === Step 1: Add and verify the inner proof ===
        let is_first_step = builder.add_virtual_bool_target_safe();
        let is_not_first_step = builder.not(is_first_step);

        // Add the inner proof (SPHINCS+ verification proof)
        let inner_proof_target = builder.add_virtual_proof_with_pis(inner_common);
        let inner_vd_target = builder.constant_verifier_data(&inner_verifier_data.verifier_only);
        builder.verify_proof::<C>(&inner_proof_target, &inner_vd_target, inner_common);

        // Extract pk_hash and msg_hash from inner proof's public inputs
        let pk_hash = HashOutTarget::from_vec(
            inner_proof_target.public_inputs[0..NUM_HASH_OUT_ELTS].to_vec(),
        );
        let msg_hash = HashOutTarget::from_vec(
            inner_proof_target.public_inputs[NUM_HASH_OUT_ELTS..INNER_PI_COUNT].to_vec(),
        );

        // === Step 2: Compute new accumulator hash ===
        // new_acc = H(prev_acc || pk_hash || msg_hash)
        // For first step: prev_acc = 0

        // Get the pre-computed CommonCircuitData for cyclic recursion
        let common_data = common_data_for_aggregation::<F, C, D>(inner_common);

        // === Step 3: Register user public inputs BEFORE verifier data ===
        // The accumulator hash (will be computed below)
        let acc_hash_targets: Vec<Target> = (0..NUM_HASH_OUT_ELTS)
            .map(|_| builder.add_virtual_target())
            .collect();
        for &t in &acc_hash_targets {
            builder.register_public_input(t);
        }

        // The count
        let count_target = builder.add_virtual_target();
        builder.register_public_input(count_target);

        // === Step 4: Add verifier data as public inputs ===
        let verifier_data_target = builder.add_verifier_data_public_inputs();

        // === Step 5: Add previous proof and conditionally verify ===
        let prev_proof_target = builder.add_virtual_proof_with_pis(&common_data);
        builder
            .conditionally_verify_cyclic_proof_or_dummy::<C>(
                is_not_first_step,
                &prev_proof_target,
                &common_data,
            )
            .expect("Failed to set up cyclic verification");

        // === Step 6: Extract previous accumulator and count ===
        let prev_acc = HashOutTarget::from_vec(
            prev_proof_target.public_inputs[ACC_HASH_START..ACC_HASH_END].to_vec(),
        );
        let prev_count = prev_proof_target.public_inputs[COUNT_IDX];

        // === Step 7: Compute new accumulator ===
        // For first step: prev_acc must be zero hash, prev_count must be 0
        let zero_hash = HashOutTarget {
            elements: [builder.zero(); NUM_HASH_OUT_ELTS],
        };
        let zero_count = builder.zero();

        // Select: if first step, use zero; else use previous
        let effective_prev_acc = HashOutTarget {
            elements: std::array::from_fn(|i| {
                builder._if(is_first_step, zero_hash.elements[i], prev_acc.elements[i])
            }),
        };
        let effective_prev_count =
            builder._if(is_first_step, zero_count, prev_count);

        // Concatenate: [prev_acc (4) || pk_hash (4) || msg_hash (4)] = 12 elements
        let mut hash_input = Vec::with_capacity(12);
        hash_input.extend_from_slice(&effective_prev_acc.elements);
        hash_input.extend_from_slice(&pk_hash.elements);
        hash_input.extend_from_slice(&msg_hash.elements);

        let new_acc = builder.hash_n_to_hash_no_pad::<PoseidonHash>(hash_input);

        // Connect new_acc to the registered public input targets
        for i in 0..NUM_HASH_OUT_ELTS {
            builder.connect(acc_hash_targets[i], new_acc.elements[i]);
        }

        // Count = prev_count + 1
        let one = builder.one();
        let new_count = builder.add(effective_prev_count, one);
        builder.connect(count_target, new_count);

        // === Step 8: Enforce first-step constraints on previous proof ===
        // When is_first_step, the previous proof's acc must be zero and count must be 0.
        // This is already handled by the `_if` selection above.

        // === Step 9: Pad to match CommonCircuitData ===
        // Note: ConstantGate type is already in the builder's gate set via
        // conditionally_verify_cyclic_proof_or_dummy reading from common_data.
        while builder.num_gates() < 1 << 14 {
            builder.add_gate(NoopGate, vec![]);
        }

        // === Step 10: Build with cyclic matching ===
        let (data, success) = builder.try_build_with_options::<C>(true);
        assert!(
            success,
            "Cyclic circuit CommonCircuitData mismatch - \
             common_data_for_aggregation may need adjustment"
        );

        Self {
            data,
            is_first_step,
            inner_proof_target,
            prev_proof_target,
            verifier_data_target,
        }
    }

    /// Generate a proof for the first signature (no previous aggregation proof).
    pub fn prove_first(
        &self,
        inner_proof: &ProofWithPublicInputs<F, C, D>,
    ) -> Result<ProofWithPublicInputs<F, C, D>> {
        let mut pw = PartialWitness::<F>::new();

        // Set own verifier data
        pw.set_verifier_data_target(&self.verifier_data_target, &self.data.verifier_only);

        // Set the inner proof
        pw.set_proof_with_pis_target(&self.inner_proof_target, inner_proof);

        // First step: create a dummy previous proof
        pw.set_bool_target(self.is_first_step, true);

        let dummy_proof = cyclic_base_proof(
            &self.data.common,
            &self.data.verifier_only,
            HashMap::new(),
        );
        pw.set_proof_with_pis_target(&self.prev_proof_target, &dummy_proof);

        self.data.prove(pw)
    }

    /// Generate a proof for subsequent signatures (with a previous aggregation proof).
    pub fn prove_next(
        &self,
        inner_proof: &ProofWithPublicInputs<F, C, D>,
        prev_agg_proof: &ProofWithPublicInputs<F, C, D>,
    ) -> Result<ProofWithPublicInputs<F, C, D>> {
        let mut pw = PartialWitness::<F>::new();

        // Set own verifier data
        pw.set_verifier_data_target(&self.verifier_data_target, &self.data.verifier_only);

        // Set the inner proof
        pw.set_proof_with_pis_target(&self.inner_proof_target, inner_proof);

        // Not first step: use the previous proof
        pw.set_bool_target(self.is_first_step, false);
        pw.set_proof_with_pis_target(&self.prev_proof_target, prev_agg_proof);

        self.data.prove(pw)
    }

    /// Verify an aggregation proof.
    pub fn verify(
        &self,
        proof: &ProofWithPublicInputs<F, C, D>,
    ) -> Result<()> {
        check_cyclic_proof_verifier_data(
            proof,
            &self.data.verifier_only,
            &self.data.common,
        )?;
        self.data.verify(proof.clone())
    }

    /// Extract the accumulated hash from a proof's public inputs.
    pub fn get_accumulated_hash(
        proof: &ProofWithPublicInputs<F, C, D>,
    ) -> [F; NUM_HASH_OUT_ELTS] {
        let mut hash = [F::ZERO; NUM_HASH_OUT_ELTS];
        for i in 0..NUM_HASH_OUT_ELTS {
            hash[i] = proof.public_inputs[ACC_HASH_START + i];
        }
        hash
    }

    /// Extract the count from a proof's public inputs.
    pub fn get_count(proof: &ProofWithPublicInputs<F, C, D>) -> u64 {
        proof.public_inputs[COUNT_IDX].to_canonical_u64()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plonky2::field::goldilocks_field::GoldilocksField;
    use plonky2::field::types::Field;
    use plonky2::plonk::config::PoseidonGoldilocksConfig;

    type F = GoldilocksField;
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;

    /// Build a simple "inner circuit" for testing.
    /// It just takes pk_hash and msg_hash as public inputs (no actual signature verification).
    fn build_test_inner_circuit() -> CircuitData<F, C, D> {
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        // pk_hash (4 elements) + msg_hash (4 elements) = 8 public inputs
        for _ in 0..INNER_PI_COUNT {
            let t = builder.add_virtual_target();
            builder.register_public_input(t);
        }

        // Add some constraints to make it non-trivial (use constants so no witness needed)
        let hash_targets: Vec<Target> = (0..8)
            .map(|i| builder.constant(F::from_canonical_u64(i as u64)))
            .collect();
        let _h = builder.hash_n_to_hash_no_pad::<PoseidonHash>(hash_targets);

        builder.build::<C>()
    }

    /// Create a test inner proof with given pk_hash and msg_hash values.
    fn prove_test_inner(
        circuit: &CircuitData<F, C, D>,
        pk_hash: [u64; 4],
        msg_hash: [u64; 4],
    ) -> ProofWithPublicInputs<F, C, D> {
        let mut pw = PartialWitness::<F>::new();

        // Set public inputs
        for (i, &v) in pk_hash.iter().enumerate() {
            pw.set_target(
                circuit.prover_only.public_inputs[i],
                F::from_canonical_u64(v),
            );
        }
        for (i, &v) in msg_hash.iter().enumerate() {
            pw.set_target(
                circuit.prover_only.public_inputs[NUM_HASH_OUT_ELTS + i],
                F::from_canonical_u64(v),
            );
        }

        circuit.prove(pw).expect("inner proof failed")
    }

    #[test]
    fn test_cyclic_aggregation_single() {
        // Build inner circuit
        let inner_circuit = build_test_inner_circuit();

        // Build aggregation circuit
        let agg_circuit = CyclicAggregationCircuit::<F, C, D>::new(
            &inner_circuit.verifier_data(),
            &inner_circuit.common,
        );

        // Create inner proof
        let inner_proof = prove_test_inner(
            &inner_circuit,
            [1, 2, 3, 4],
            [5, 6, 7, 8],
        );
        inner_circuit
            .verify(inner_proof.clone())
            .expect("inner verify failed");

        // Create first aggregation proof
        let agg_proof = agg_circuit
            .prove_first(&inner_proof)
            .expect("first agg proof failed");

        // Verify
        agg_circuit
            .verify(&agg_proof)
            .expect("first agg verify failed");

        // Check count
        assert_eq!(
            CyclicAggregationCircuit::<F, C, D>::get_count(&agg_proof),
            1,
            "count should be 1"
        );

        println!("✓ Single signature aggregation: count = 1");
    }

    #[test]
    fn test_cyclic_aggregation_two_signatures() {
        // Build inner circuit
        let inner_circuit = build_test_inner_circuit();

        // Build aggregation circuit
        let agg_circuit = CyclicAggregationCircuit::<F, C, D>::new(
            &inner_circuit.verifier_data(),
            &inner_circuit.common,
        );

        // First signature
        let inner_proof_1 = prove_test_inner(
            &inner_circuit,
            [1, 2, 3, 4],
            [5, 6, 7, 8],
        );
        let agg_proof_1 = agg_circuit
            .prove_first(&inner_proof_1)
            .expect("first agg proof failed");
        agg_circuit
            .verify(&agg_proof_1)
            .expect("first verify failed");

        // Second signature
        let inner_proof_2 = prove_test_inner(
            &inner_circuit,
            [10, 20, 30, 40],
            [50, 60, 70, 80],
        );
        let agg_proof_2 = agg_circuit
            .prove_next(&inner_proof_2, &agg_proof_1)
            .expect("second agg proof failed");
        agg_circuit
            .verify(&agg_proof_2)
            .expect("second verify failed");

        // Check count
        assert_eq!(
            CyclicAggregationCircuit::<F, C, D>::get_count(&agg_proof_2),
            2,
            "count should be 2"
        );

        // Verify accumulated hash changed
        let hash1 = CyclicAggregationCircuit::<F, C, D>::get_accumulated_hash(&agg_proof_1);
        let hash2 = CyclicAggregationCircuit::<F, C, D>::get_accumulated_hash(&agg_proof_2);
        assert_ne!(hash1, hash2, "accumulated hash should change");

        println!("✓ Two signature aggregation: count = 2");
    }
}
