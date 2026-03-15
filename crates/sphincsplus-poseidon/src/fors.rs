use crate::hash_functions::thash;
use sphincsplus_params::*;

/// Interpret m as SPX_FORS_HEIGHT-bit unsigned integers.
pub fn message_to_indices(m: &[u8]) -> [u32; SPX_FORS_TREES] {
    let mut indices = [0u32; SPX_FORS_TREES];
    let mut offset = 0usize;

    for idx in indices.iter_mut() {
        *idx = 0;
        for j in 0..SPX_FORS_HEIGHT {
            *idx ^= (((m[offset >> 3] >> (offset & 0x7)) & 1) as u32) << j;
            offset += 1;
        }
    }

    indices
}

/// Compute a Merkle tree root from a leaf, leaf index, and authentication path.
pub fn compute_root(
    leaf: &[u8],
    leaf_idx: u32,
    idx_offset: u32,
    auth_path: &[u8],
    tree_height: usize,
    ctx: &SpxCtx,
    addr: &mut SpxAddress,
) -> [u8; SPX_N] {
    let mut buffer = [0u8; 2 * SPX_N];
    let mut leaf_idx = leaf_idx;
    let mut idx_offset = idx_offset;

    // First level: arrange leaf and first auth node
    if leaf_idx & 1 != 0 {
        buffer[SPX_N..2 * SPX_N].copy_from_slice(&leaf[..SPX_N]);
        buffer[..SPX_N].copy_from_slice(&auth_path[..SPX_N]);
    } else {
        buffer[..SPX_N].copy_from_slice(&leaf[..SPX_N]);
        buffer[SPX_N..2 * SPX_N].copy_from_slice(&auth_path[..SPX_N]);
    }
    let mut auth_offset = SPX_N;

    for i in 0..tree_height - 1 {
        leaf_idx >>= 1;
        idx_offset >>= 1;

        addr.set_tree_height((i + 1) as u32);
        addr.set_tree_index(leaf_idx + idx_offset);

        if leaf_idx & 1 != 0 {
            let hash = thash(&buffer, 2, ctx, addr);
            buffer[SPX_N..2 * SPX_N].copy_from_slice(&hash);
            buffer[..SPX_N].copy_from_slice(&auth_path[auth_offset..auth_offset + SPX_N]);
        } else {
            let hash = thash(&buffer, 2, ctx, addr);
            buffer[..SPX_N].copy_from_slice(&hash);
            buffer[SPX_N..2 * SPX_N]
                .copy_from_slice(&auth_path[auth_offset..auth_offset + SPX_N]);
        }
        auth_offset += SPX_N;
    }

    // Last iteration
    leaf_idx >>= 1;
    idx_offset >>= 1;
    addr.set_tree_height(tree_height as u32);
    addr.set_tree_index(leaf_idx + idx_offset);

    thash(&buffer, 2, ctx, addr)
}

/// Derive FORS public key from signature.
pub fn fors_pk_from_sig(
    sig: &[u8],
    m: &[u8],
    ctx: &SpxCtx,
    fors_addr: &SpxAddress,
) -> [u8; SPX_N] {
    let indices = message_to_indices(m);
    let mut roots = vec![0u8; SPX_FORS_TREES * SPX_N];
    let mut fors_tree_addr = SpxAddress::new();
    let mut fors_pk_addr = SpxAddress::new();

    fors_tree_addr.copy_keypair_addr(fors_addr);
    fors_pk_addr.copy_keypair_addr(fors_addr);

    fors_tree_addr.set_type(SPX_ADDR_TYPE_FORSTREE);
    fors_pk_addr.set_type(SPX_ADDR_TYPE_FORSPK);

    let mut sig_offset = 0usize;

    for i in 0..SPX_FORS_TREES {
        let idx_offset = (i as u32) * (1u32 << SPX_FORS_HEIGHT);

        fors_tree_addr.set_tree_height(0);
        fors_tree_addr.set_tree_index(indices[i] + idx_offset);

        // Derive leaf from the included secret key part
        let leaf = thash(&sig[sig_offset..], 1, ctx, &fors_tree_addr);
        sig_offset += SPX_N;

        // Derive the corresponding root
        let root = compute_root(
            &leaf,
            indices[i],
            idx_offset,
            &sig[sig_offset..],
            SPX_FORS_HEIGHT,
            ctx,
            &mut fors_tree_addr,
        );
        roots[i * SPX_N..(i + 1) * SPX_N].copy_from_slice(&root);
        sig_offset += SPX_N * SPX_FORS_HEIGHT;
    }

    // Hash horizontally across all tree roots
    thash(&roots, SPX_FORS_TREES, ctx, &fors_pk_addr)
}
