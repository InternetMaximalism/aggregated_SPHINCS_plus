//! WOTS+ chain verification circuit for SPHINCS+.
//!
//! Given a WOTS signature (35 chain values) and a message (16 bytes = root from FORS/previous layer),
//! computes the WOTS public key by running each chain forward.
//!
//! Each chain is unrolled to 15 steps with conditional application using `builder._if()`.

use plonky2::field::extension::Extendable;
use plonky2::hash::hash_types::RichField;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::config::AlgebraicHasher;
use sphincsplus_params::*;

use crate::address::SpxAddressTarget;
use crate::thash::thash_circuit;

/// Decompose a message (2 GL elements = SPX_N = 16 bytes) into base-w (w=16) digits.
/// Returns 32 targets, each representing a 4-bit value (0..15).
///
/// base_w extracts nibbles: for each byte, high nibble first, then low nibble.
pub fn base_w_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    msg_gl: &[Target; 2],
) -> Vec<Target> {
    let mut nibbles = Vec::with_capacity(SPX_WOTS_LEN1); // 32

    for gl_idx in 0..2 {
        // Decompose each GL element into 64 bits
        let bits = builder.split_le(msg_gl[gl_idx], 64);

        // Extract 16 nibbles (2 per byte, high nibble first)
        for byte_idx in 0..8 {
            // High nibble: bits[8*byte_idx+4 .. 8*byte_idx+8]
            let high = compose_nibble(builder, &bits, byte_idx * 8 + 4);
            // Low nibble: bits[8*byte_idx .. 8*byte_idx+4]
            let low = compose_nibble(builder, &bits, byte_idx * 8);

            nibbles.push(high);
            nibbles.push(low);
        }
    }

    debug_assert_eq!(nibbles.len(), SPX_WOTS_LEN1); // 32
    nibbles
}

/// Compose 4 bits (starting at `bit_offset` in `bits`) into a nibble Target.
fn compose_nibble<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    bits: &[plonky2::iop::target::BoolTarget],
    bit_offset: usize,
) -> Target {
    let mut val = builder.zero();
    for i in 0..4 {
        let coeff = builder.constant(F::from_canonical_u64(1u64 << i));
        let term = builder.mul(bits[bit_offset + i].target, coeff);
        val = builder.add(val, term);
    }
    val
}

/// Compute WOTS checksum in-circuit and decompose into 3 base-16 digits.
/// csum = sum(15 - msg_digits[i]) for i in 0..32 = 480 - sum(msg_digits)
/// Returns [csum_nibble_0, csum_nibble_1, csum_nibble_2] (high to low).
pub fn wots_checksum_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    msg_digits: &[Target],
) -> [Target; SPX_WOTS_LEN2] {
    debug_assert_eq!(msg_digits.len(), SPX_WOTS_LEN1); // 32

    // Compute sum of digits
    let mut digit_sum = builder.zero();
    for &d in msg_digits {
        digit_sum = builder.add(digit_sum, d);
    }

    // csum = 480 - digit_sum
    let max_sum = builder.constant(F::from_canonical_u64(
        (SPX_WOTS_LEN1 as u64) * ((SPX_WOTS_W as u64) - 1),
    )); // 480
    let csum = builder.sub(max_sum, digit_sum);

    // Decompose csum into 3 nibbles (12 bits total, max value = 480 < 2^9)
    // Actually max is 480, which needs 9 bits, fitting in 3 nibbles (12 bits)
    let csum_bits = builder.split_le(csum, 12);

    // nibble[0] = csum >> 8 = bits[8..12]
    let n0 = compose_nibble_from_bool(builder, &csum_bits, 8);
    // nibble[1] = (csum >> 4) & 0xF = bits[4..8]
    let n1 = compose_nibble_from_bool(builder, &csum_bits, 4);
    // nibble[2] = csum & 0xF = bits[0..4]
    let n2 = compose_nibble_from_bool(builder, &csum_bits, 0);

    [n0, n1, n2]
}

fn compose_nibble_from_bool<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    bits: &[plonky2::iop::target::BoolTarget],
    bit_offset: usize,
) -> Target {
    let mut val = builder.zero();
    for i in 0..4 {
        if bit_offset + i < bits.len() {
            let coeff = builder.constant(F::from_canonical_u64(1u64 << i));
            let term = builder.mul(bits[bit_offset + i].target, coeff);
            val = builder.add(val, term);
        }
    }
    val
}

/// Compute full chain lengths (32 message digits + 3 checksum digits).
pub fn chain_lengths_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    msg_gl: &[Target; 2],
) -> [Target; SPX_WOTS_LEN] {
    let msg_digits = base_w_circuit(builder, msg_gl);
    let csum_digits = wots_checksum_circuit(builder, &msg_digits);

    let mut lengths = [builder.zero(); SPX_WOTS_LEN]; // 35
    for i in 0..SPX_WOTS_LEN1 {
        lengths[i] = msg_digits[i];
    }
    for i in 0..SPX_WOTS_LEN2 {
        lengths[SPX_WOTS_LEN1 + i] = csum_digits[i];
    }
    lengths
}

/// Single chain computation: run from position `start` to position W-1=15.
/// Unrolls all 15 steps, conditionally applying each.
///
/// `sig_chain`: 2 GL elements (the chain starting value from the signature).
/// `chain_length`: Target representing the starting position (0..15).
/// `chain_idx`: chain index (0..35), used to set address.
/// `pub_seed_gl`: 2 GL elements.
/// `addr`: address target (chain and hash_addr fields will be set).
///
/// Returns 2 GL elements for the chain endpoint (public key element).
pub fn gen_chain_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    sig_chain: &[Target; 2],
    chain_length: Target,
    chain_idx: usize,
    pub_seed_gl: &[Target; 2],
    addr: &mut SpxAddressTarget,
) -> [Target; 2]
where
    PoseidonHash: AlgebraicHasher<F>,
{
    let w_minus_1 = (SPX_WOTS_W - 1) as u32; // 15

    // Set chain index in address
    addr.set_chain_and_hash_const(builder, chain_idx as u32, 0);

    let mut current = [sig_chain[0], sig_chain[1]];

    // For each possible step j = 0..14:
    // is_active = (j >= chain_length)
    // if is_active: current = thash(current, ...)
    // else: current = current

    // Precompute is_active flags using equality checks
    // is_active[j] = (chain_length <= j)
    // Cumulative: starts_at[k] = (chain_length == k)
    // is_active[j] = OR(starts_at[0], ..., starts_at[j])
    //              = sum(starts_at[0..=j]) (since exactly one is 1)

    // Since chain_length is 0..15, compute one-hot encoding
    let mut starts_at = Vec::with_capacity(SPX_WOTS_W);
    for k in 0..SPX_WOTS_W {
        let k_const = builder.constant(F::from_canonical_u64(k as u64));
        let eq = builder.is_equal(chain_length, k_const);
        starts_at.push(eq);
    }

    // Cumulative sum gives is_active[j]
    let mut cumulative = builder.zero();
    let mut is_active = Vec::with_capacity(w_minus_1 as usize);
    for j in 0..w_minus_1 as usize {
        cumulative = builder.add(cumulative, starts_at[j].target);
        // cumulative is 0 or 1 (since exactly one starts_at is true)
        let one = builder.one();
        let is_active_j = builder.is_equal(cumulative, one);
        is_active.push(is_active_j);
    }

    for j in 0..w_minus_1 as usize {
        // Set hash_addr = j for this step
        addr.set_chain_and_hash_const(builder, chain_idx as u32, j as u32);

        // Compute thash unconditionally
        let thash_result = thash_circuit(builder, pub_seed_gl, addr, &current);

        // Conditionally apply: if is_active[j], use thash_result; else keep current
        current[0] = builder._if(is_active[j], thash_result[0], current[0]);
        current[1] = builder._if(is_active[j], thash_result[1], current[1]);
    }

    current
}

/// Compute WOTS public key from signature in-circuit.
///
/// `sig_gl`: 35 * 2 = 70 GL elements (35 chains × 2 GL elements each).
/// `msg_gl`: 2 GL elements (the message = root from previous layer).
/// `pub_seed_gl`: 2 GL elements.
/// `addr`: WOTS address (type should be WOTS, layer/tree/keypair pre-set).
///
/// Returns 35 * 2 = 70 GL elements (the full WOTS public key).
pub fn wots_pk_from_sig_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    sig_gl: &[Target],       // 70 elements
    msg_gl: &[Target; 2],    // message (root)
    pub_seed_gl: &[Target; 2],
    addr: &mut SpxAddressTarget,
) -> Vec<Target>
where
    PoseidonHash: AlgebraicHasher<F>,
{
    debug_assert_eq!(sig_gl.len(), SPX_WOTS_LEN * 2);

    let lengths = chain_lengths_circuit(builder, msg_gl);

    let mut pk = Vec::with_capacity(SPX_WOTS_LEN * 2);

    for i in 0..SPX_WOTS_LEN {
        let sig_chain = [sig_gl[2 * i], sig_gl[2 * i + 1]];
        let chain_result = gen_chain_circuit(
            builder,
            &sig_chain,
            lengths[i],
            i,
            pub_seed_gl,
            addr,
        );
        pk.push(chain_result[0]);
        pk.push(chain_result[1]);
    }

    pk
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
    use sphincsplus_poseidon::wots;

    type F = GoldilocksField;
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;

    #[test]
    fn test_base_w_circuit() {
        // Test base_w decomposition matches native
        let msg_bytes: [u8; SPX_N] = [
            0xAB, 0xCD, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11,
            0x22, 0x33, 0x44, 0x55, 0x66,
        ];

        let mut native_digits = [0u32; SPX_WOTS_LEN1];
        wots::base_w(&mut native_digits, &msg_bytes);

        let mut msg_gl = [0u64; 2];
        bytes_to_gl(&mut msg_gl, &msg_bytes);

        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let msg_t = [
            builder.constant(F::from_canonical_u64(msg_gl[0])),
            builder.constant(F::from_canonical_u64(msg_gl[1])),
        ];
        let digits = base_w_circuit(&mut builder, &msg_t);

        for i in 0..SPX_WOTS_LEN1 {
            builder.register_public_input(digits[i]);
        }

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        for i in 0..SPX_WOTS_LEN1 {
            assert_eq!(
                proof.public_inputs[i],
                F::from_canonical_u64(native_digits[i] as u64),
                "digit[{}] mismatch: got {:?}, expected {}",
                i,
                proof.public_inputs[i],
                native_digits[i]
            );
        }
    }

    #[test]
    fn test_chain_lengths_circuit() {
        let msg_bytes: [u8; SPX_N] = [
            0xAB, 0xCD, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11,
            0x22, 0x33, 0x44, 0x55, 0x66,
        ];

        let native_lengths = wots::chain_lengths(&msg_bytes);

        let mut msg_gl = [0u64; 2];
        bytes_to_gl(&mut msg_gl, &msg_bytes);

        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let msg_t = [
            builder.constant(F::from_canonical_u64(msg_gl[0])),
            builder.constant(F::from_canonical_u64(msg_gl[1])),
        ];
        let lengths = chain_lengths_circuit(&mut builder, &msg_t);

        for i in 0..SPX_WOTS_LEN {
            builder.register_public_input(lengths[i]);
        }

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        for i in 0..SPX_WOTS_LEN {
            assert_eq!(
                proof.public_inputs[i],
                F::from_canonical_u64(native_lengths[i] as u64),
                "length[{}] mismatch: got {:?}, expected {}",
                i,
                proof.public_inputs[i],
                native_lengths[i]
            );
        }
    }
}
