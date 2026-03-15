//! Cyclic recursion aggregation for SPHINCS+ signatures.
//!
//! Architecture:
//! - Inner circuit: Verifies a single SPHINCS+ signature, outputs (pk_hash, msg_hash)
//! - Aggregation circuit (cyclic): Verifies inner proofs incrementally,
//!   maintaining a running hash accumulator: acc = H(acc_prev, pk_hash, msg_hash)
//!
//! Public inputs of aggregation proof:
//! - accumulated_hash[0..4]: Poseidon hash accumulator of all verified (pk, msg) pairs
//! - count: Number of signatures verified
//! - verifier_data: Circuit digest + constants_sigmas_cap (appended by Plonky2)

pub mod cyclic_aggregation;
