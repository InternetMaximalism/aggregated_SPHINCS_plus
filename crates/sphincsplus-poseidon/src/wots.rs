use crate::hash_functions::thash;
use sphincsplus_params::*;

/// base_w: Interprets bytes as integers in base w (w=16, logw=4).
pub fn base_w(output: &mut [u32], input: &[u8]) {
    let mut in_idx = 0;
    let mut bits = 0u32;
    let mut total = 0u8;

    for out in output.iter_mut() {
        if bits == 0 {
            total = input[in_idx];
            in_idx += 1;
            bits = 8;
        }
        bits -= SPX_WOTS_LOGW as u32;
        *out = ((total >> bits) & (SPX_WOTS_W as u8 - 1)) as u32;
    }
}

/// Compute WOTS+ checksum over message in base_w.
pub fn wots_checksum(msg_base_w: &[u32]) -> Vec<u32> {
    let mut csum: u32 = 0;
    for &val in &msg_base_w[..SPX_WOTS_LEN1] {
        csum += (SPX_WOTS_W as u32) - 1 - val;
    }

    // Convert checksum to base_w
    let csum_bytes_len = (SPX_WOTS_LEN2 * SPX_WOTS_LOGW + 7) / 8;
    csum <<= ((8 - ((SPX_WOTS_LEN2 * SPX_WOTS_LOGW) % 8)) % 8) as u32;

    let mut csum_bytes = vec![0u8; csum_bytes_len];
    crate::goldilocks::ull_to_bytes(&mut csum_bytes, csum as u64);

    let mut csum_base_w = vec![0u32; SPX_WOTS_LEN2];
    base_w(&mut csum_base_w, &csum_bytes);
    csum_base_w
}

/// Compute chain lengths from message.
pub fn chain_lengths(msg: &[u8]) -> [u32; SPX_WOTS_LEN] {
    let mut lengths = [0u32; SPX_WOTS_LEN];
    base_w(&mut lengths[..SPX_WOTS_LEN1], msg);
    let csum = wots_checksum(&lengths);
    lengths[SPX_WOTS_LEN1..].copy_from_slice(&csum);
    lengths
}

/// gen_chain: compute chain hash from position `start` for `steps` steps.
fn gen_chain(
    out: &mut [u8],
    input: &[u8],
    start: u32,
    steps: u32,
    ctx: &SpxCtx,
    addr: &mut SpxAddress,
) {
    out[..SPX_N].copy_from_slice(&input[..SPX_N]);

    let mut i = start;
    while i < start + steps && i < SPX_WOTS_W as u32 {
        addr.set_hash_addr(i);
        let result = thash(out, 1, ctx, addr);
        out[..SPX_N].copy_from_slice(&result);
        i += 1;
    }
}

/// Compute WOTS public key from signature and message.
pub fn wots_pk_from_sig(
    sig: &[u8],
    msg: &[u8],
    ctx: &SpxCtx,
    addr: &mut SpxAddress,
) -> Vec<u8> {
    let lengths = chain_lengths(msg);
    let mut pk = vec![0u8; SPX_WOTS_BYTES];

    for i in 0..SPX_WOTS_LEN {
        addr.set_chain(i as u32);
        gen_chain(
            &mut pk[i * SPX_N..],
            &sig[i * SPX_N..],
            lengths[i],
            (SPX_WOTS_W as u32) - 1 - lengths[i],
            ctx,
            addr,
        );
    }

    pk
}
