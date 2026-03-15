//! Full SPHINCS+ signature verification circuit.
//!
//! Combines hash_message, FORS, WOTS+, and Merkle tree verification
//! into a single circuit that verifies a SPHINCS+ signature.

use plonky2::field::extension::Extendable;
use plonky2::hash::hash_types::RichField;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::config::AlgebraicHasher;
use sphincsplus_params::*;

use crate::address::SpxAddressTarget;
use crate::fors::fors_pk_from_sig_circuit;
use crate::hash_message::hash_message_circuit;
use crate::merkle::{compute_root_circuit, rsh_target};
use crate::thash::thash_circuit;
use crate::wots::wots_pk_from_sig_circuit;

/// Witness data for SPHINCS+ signature verification circuit.
/// All values are provided as Goldilocks field element targets.
pub struct SpxVerifyWitness {
    /// Public seed: 2 GL elements
    pub pub_seed_gl: [Target; 2],
    /// Public root: 2 GL elements
    pub pub_root_gl: [Target; 2],
    /// Signature R value: 2 GL elements
    pub r_gl: [Target; 2],
    /// Full public key: 4 GL elements (pub_seed || root)
    pub pk_gl: Vec<Target>,
    /// Message: GL elements
    pub msg_gl: Vec<Target>,
    /// FORS signature: SPX_FORS_TREES * (2 + 2*SPX_FORS_HEIGHT) GL elements
    pub fors_sig_gl: Vec<Target>,
    /// Hypertree signatures: SPX_D layers, each with:
    ///   - WOTS sig: SPX_WOTS_LEN * 2 GL elements
    ///   - Auth path: SPX_TREE_HEIGHT * 2 GL elements
    pub ht_sig_gl: Vec<Vec<Target>>,
    pub ht_auth_gl: Vec<Vec<Target>>,
}

/// Build the SPHINCS+ verification circuit.
///
/// Returns the computed root as 2 GL elements. The caller should
/// connect these to the expected public root to enforce verification.
pub fn verify_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    witness: &SpxVerifyWitness,
) -> [Target; 2]
where
    PoseidonHash: AlgebraicHasher<F>,
{
    // 1. hash_message(R, pk, msg) -> (digest, tree, leaf_idx)
    let (digest_gl, mut tree, mut idx_leaf) =
        hash_message_circuit(builder, &witness.r_gl, &witness.pk_gl, &witness.msg_gl);

    // 2. FORS verification
    let mut wots_addr = SpxAddressTarget::new(builder);
    let mut tree_addr = SpxAddressTarget::new(builder);
    let mut wots_pk_addr = SpxAddressTarget::new(builder);

    // Set types
    wots_addr.set_type_const(builder, SPX_ADDR_TYPE_WOTS);
    tree_addr.set_type_const(builder, SPX_ADDR_TYPE_HASHTREE);
    wots_pk_addr.set_type_const(builder, SPX_ADDR_TYPE_WOTSPK);

    // Layer 0 defaults
    wots_addr.set_tree(builder, tree);
    wots_addr.set_type_and_keypair(builder, SPX_ADDR_TYPE_WOTS, idx_leaf);

    let mut root = fors_pk_from_sig_circuit(
        builder,
        &witness.fors_sig_gl,
        &digest_gl,
        &witness.pub_seed_gl,
        &wots_addr,
    );

    // 3. Hypertree verification: SPX_D layers
    for layer in 0..SPX_D {
        // Set tree_addr
        tree_addr.set_layer_const(builder, layer as u32);
        tree_addr.set_tree(builder, tree);

        // Copy subtree addr to wots_addr
        wots_addr.copy_subtree_addr(&tree_addr);
        wots_addr.set_type_and_keypair(builder, SPX_ADDR_TYPE_WOTS, idx_leaf);

        // Copy keypair addr to wots_pk_addr
        wots_pk_addr.copy_keypair_addr(&wots_addr);
        // Override type for wots_pk_addr
        let wotspk_type = builder.constant(
            F::from_canonical_u64((SPX_ADDR_TYPE_WOTSPK as u64) << 24),
        );
        // Since we copied gl[2] from wots_addr which has type=WOTS(0),
        // we can add the WOTSPK type
        wots_pk_addr.gl[2] = builder.add(wots_pk_addr.gl[2], wotspk_type);

        // WOTS pk from sig
        let wots_pk = wots_pk_from_sig_circuit(
            builder,
            &witness.ht_sig_gl[layer],
            &root,
            &witness.pub_seed_gl,
            &mut wots_addr,
        );

        // Compute leaf = thash(wots_pk, SPX_WOTS_LEN)
        let leaf = thash_circuit(builder, &witness.pub_seed_gl, &wots_pk_addr, &wots_pk);

        // Compute root via Merkle auth path
        let zero_offset = builder.zero();
        root = compute_root_circuit(
            builder,
            &leaf,
            idx_leaf,
            zero_offset,
            &witness.ht_auth_gl[layer],
            SPX_TREE_HEIGHT,
            &witness.pub_seed_gl,
            &mut tree_addr,
        );

        // Update indices for next layer
        // idx_leaf = (tree & ((1 << SPX_TREE_HEIGHT) - 1)) as u32
        let tree_bits = builder.split_le(tree, 64);
        let mut new_idx_leaf = builder.zero();
        for bit_i in 0..SPX_TREE_HEIGHT {
            let coeff = builder.constant(F::from_canonical_u64(1u64 << bit_i));
            let term = builder.mul(tree_bits[bit_i].target, coeff);
            new_idx_leaf = builder.add(new_idx_leaf, term);
        }
        idx_leaf = new_idx_leaf;

        // tree >>= SPX_TREE_HEIGHT
        tree = rsh_target(builder, tree, 64, SPX_TREE_HEIGHT);
    }

    root
}
