//! Tweakable hash (thash) circuit for SPHINCS+.
//!
//! thash(input, inblocks, ctx, addr) -> SPX_N bytes
//!
//! Sponge construction:
//! 1. state[0] = DOMAIN_THASH
//! 2. Absorb pub_seed (2 GL elements) into rate[0..2]
//! 3. Absorb addr (4 GL elements) into rate[2..6]
//! 4. Permute
//! 5. For each RATE-sized block of input: XOR-absorb + permute
//! 6. Squeeze 2 GL elements from rate

use plonky2::field::extension::Extendable;
use plonky2::hash::hash_types::RichField;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::config::AlgebraicHasher;
use sphincsplus_params::{POSEIDON_RATE, SPX_N};

use crate::address::SpxAddressTarget;
use crate::poseidon_sponge::PoseidonSpongeTarget;

/// Compute thash in-circuit.
///
/// `pub_seed_gl`: 2 Goldilocks elements representing the public seed.
/// `addr`: The address packed as 4 GL elements.
/// `input_gl`: The input data as Goldilocks elements (inblocks * 2 elements for SPX_N=16).
///
/// Returns 2 Goldilocks elements (= SPX_N = 16 bytes).
pub fn thash_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    pub_seed_gl: &[Target; 2],
    addr: &SpxAddressTarget,
    input_gl: &[Target],
) -> [Target; 2]
where
    PoseidonHash: AlgebraicHasher<F>,
{
    let n_gl = (SPX_N + 7) / 8; // = 2 for SPX_N=16
    debug_assert_eq!(n_gl, 2);

    let mut sponge =
        PoseidonSpongeTarget::new(builder, sphincsplus_params::DOMAIN_THASH);

    // Absorb pub_seed (2 elements) into rate[0..2]
    sponge.absorb(builder, pub_seed_gl);

    // Absorb addr (4 elements) into rate[2..6]
    // Offset = n_gl = 2, so we absorb at positions CAPACITY+2..CAPACITY+6
    let offset = n_gl;
    for i in 0..4 {
        debug_assert!(i + offset < POSEIDON_RATE);
        sponge.state[i + offset + sphincsplus_params::POSEIDON_CAPACITY] = builder.add(
            sponge.state[i + offset + sphincsplus_params::POSEIDON_CAPACITY],
            addr.gl[i],
        );
    }

    // Permute after absorbing pub_seed + addr
    sponge.permute(builder);

    // Absorb input data in RATE-sized chunks
    sponge.absorb_and_permute(builder, input_gl);

    // Squeeze 2 elements
    let out = sponge.squeeze(n_gl);
    [out[0], out[1]]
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
    use sphincsplus_poseidon::hash_functions;

    type F = GoldilocksField;
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;

    #[test]
    fn test_thash_single_block_circuit() {
        // Same test as cross_validation.rs: thash with 1 block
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

        let mut addr = SpxAddress::new();
        addr.bytes[0] = 0x00;
        addr.bytes[1] = 0x01;
        addr.bytes[2] = 0x00;
        addr.bytes[3] = 0x00;

        let mut input = [0u8; SPX_N];
        for i in 0..SPX_N {
            input[i] = (i as u8) + 0x20;
        }

        // Native result
        let native_result = hash_functions::thash(&input, 1, &ctx, &addr);

        // Convert to GL elements
        let mut ps_gl = [0u64; 2];
        bytes_to_gl(&mut ps_gl, &ctx.pub_seed);

        let mut addr_gl = [0u64; 4];
        bytes_to_gl(&mut addr_gl, &addr.bytes);

        let mut input_gl_buf = [0u64; 2];
        bytes_to_gl(&mut input_gl_buf, &input);

        let mut expected_gl = [0u64; 2];
        bytes_to_gl(&mut expected_gl, &native_result);

        // Build circuit
        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let ps_t: [Target; 2] = [
            builder.constant(F::from_canonical_u64(ps_gl[0])),
            builder.constant(F::from_canonical_u64(ps_gl[1])),
        ];

        let addr_t = SpxAddressTarget {
            gl: [
                builder.constant(F::from_canonical_u64(addr_gl[0])),
                builder.constant(F::from_canonical_u64(addr_gl[1])),
                builder.constant(F::from_canonical_u64(addr_gl[2])),
                builder.constant(F::from_canonical_u64(addr_gl[3])),
            ],
        };

        let input_t: Vec<Target> = input_gl_buf
            .iter()
            .map(|&v| builder.constant(F::from_canonical_u64(v)))
            .collect();

        let result = thash_circuit(&mut builder, &ps_t, &addr_t, &input_t);

        builder.register_public_input(result[0]);
        builder.register_public_input(result[1]);

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        assert_eq!(
            proof.public_inputs[0],
            F::from_canonical_u64(expected_gl[0]),
            "thash result[0] mismatch"
        );
        assert_eq!(
            proof.public_inputs[1],
            F::from_canonical_u64(expected_gl[1]),
            "thash result[1] mismatch"
        );
    }

    #[test]
    fn test_thash_two_blocks_circuit() {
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

        let mut addr = SpxAddress::new();
        addr.bytes[0] = 0x00;
        addr.bytes[1] = 0x01;
        addr.bytes[2] = 0x00;
        addr.bytes[3] = 0x00;

        let mut input = [0u8; 2 * SPX_N];
        for i in 0..2 * SPX_N {
            input[i] = (i as u8) + 0x30;
        }

        let native_result = hash_functions::thash(&input, 2, &ctx, &addr);

        let mut ps_gl = [0u64; 2];
        bytes_to_gl(&mut ps_gl, &ctx.pub_seed);
        let mut addr_gl = [0u64; 4];
        bytes_to_gl(&mut addr_gl, &addr.bytes);
        let mut input_gl_buf = [0u64; 4];
        bytes_to_gl(&mut input_gl_buf, &input);
        let mut expected_gl = [0u64; 2];
        bytes_to_gl(&mut expected_gl, &native_result);

        let config = CircuitConfig::standard_recursion_config();
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let ps_t: [Target; 2] = [
            builder.constant(F::from_canonical_u64(ps_gl[0])),
            builder.constant(F::from_canonical_u64(ps_gl[1])),
        ];
        let addr_t = SpxAddressTarget {
            gl: [
                builder.constant(F::from_canonical_u64(addr_gl[0])),
                builder.constant(F::from_canonical_u64(addr_gl[1])),
                builder.constant(F::from_canonical_u64(addr_gl[2])),
                builder.constant(F::from_canonical_u64(addr_gl[3])),
            ],
        };
        let input_t: Vec<Target> = input_gl_buf
            .iter()
            .map(|&v| builder.constant(F::from_canonical_u64(v)))
            .collect();

        let result = thash_circuit(&mut builder, &ps_t, &addr_t, &input_t);
        builder.register_public_input(result[0]);
        builder.register_public_input(result[1]);

        let circuit = builder.build::<C>();
        let pw = PartialWitness::new();
        let proof = circuit.prove(pw).expect("proof failed");
        circuit.verify(proof.clone()).expect("verify failed");

        assert_eq!(
            proof.public_inputs[0],
            F::from_canonical_u64(expected_gl[0])
        );
        assert_eq!(
            proof.public_inputs[1],
            F::from_canonical_u64(expected_gl[1])
        );
    }
}
