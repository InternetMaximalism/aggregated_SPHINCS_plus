use crate::fors::{compute_root, fors_pk_from_sig};
use crate::hash_functions::{hash_message, thash};
use crate::wots::wots_pk_from_sig;
use sphincsplus_params::*;

/// Verify a SPHINCS+ signature.
/// Returns Ok(()) if valid, Err with description if invalid.
pub fn crypto_sign_verify(sig: &[u8], m: &[u8], pk: &[u8]) -> Result<(), &'static str> {
    if sig.len() != SPX_BYTES {
        return Err("invalid signature length");
    }
    if pk.len() != SPX_PK_BYTES {
        return Err("invalid public key length");
    }

    let ctx = SpxCtx {
        pub_seed: {
            let mut s = [0u8; SPX_N];
            s.copy_from_slice(&pk[..SPX_N]);
            s
        },
        sk_seed: [0u8; SPX_N], // not needed for verification
    };

    let pub_root = &pk[SPX_N..];

    // Derive message digest and leaf index from R || PK || M
    let (mhash, mut tree, mut idx_leaf) = hash_message(&sig[..SPX_N], pk, m, &ctx);
    let mut sig_offset = SPX_N;

    let mut wots_addr = SpxAddress::new();
    let mut tree_addr = SpxAddress::new();
    let mut wots_pk_addr = SpxAddress::new();

    wots_addr.set_type(SPX_ADDR_TYPE_WOTS);
    tree_addr.set_type(SPX_ADDR_TYPE_HASHTREE);
    wots_pk_addr.set_type(SPX_ADDR_TYPE_WOTSPK);

    // Layer 0 defaults
    wots_addr.set_tree(tree);
    wots_addr.set_keypair(idx_leaf);

    // FORS verification
    let mut root = fors_pk_from_sig(&sig[sig_offset..], &mhash, &ctx, &wots_addr);
    sig_offset += SPX_FORS_BYTES;

    // Hypertree verification
    for i in 0..SPX_D {
        tree_addr.set_layer(i as u32);
        tree_addr.set_tree(tree);

        wots_addr.copy_subtree_addr(&tree_addr);
        wots_addr.set_keypair(idx_leaf);

        wots_pk_addr.copy_keypair_addr(&wots_addr);

        // Compute WOTS public key from signature
        let wots_pk = wots_pk_from_sig(
            &sig[sig_offset..],
            &root,
            &ctx,
            &mut wots_addr,
        );
        sig_offset += SPX_WOTS_BYTES;

        // Compute leaf node using WOTS public key
        let leaf = thash(&wots_pk, SPX_WOTS_LEN, &ctx, &wots_pk_addr);

        // Compute root of this subtree
        root = compute_root(
            &leaf,
            idx_leaf,
            0,
            &sig[sig_offset..],
            SPX_TREE_HEIGHT,
            &ctx,
            &mut tree_addr,
        );
        sig_offset += SPX_TREE_HEIGHT * SPX_N;

        // Update indices for next layer
        idx_leaf = (tree & ((1 << SPX_TREE_HEIGHT) - 1)) as u32;
        tree >>= SPX_TREE_HEIGHT;
    }

    // Check if root matches public key root
    if root[..] != pub_root[..SPX_N] {
        return Err("root mismatch");
    }

    Ok(())
}
