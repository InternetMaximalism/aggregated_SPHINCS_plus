use crate::goldilocks::{bytes_to_gl, bytes_to_ull, gl_add, gl_to_bytes};
use crate::poseidon::poseidon_permute;
use sphincsplus_params::*;

/// PRF(pub_seed, addr, sk_seed) -> SPX_N bytes
pub fn prf_addr(ctx: &SpxCtx, addr: &SpxAddress) -> [u8; SPX_N] {
    let mut gl_buf = [0u64; 256];
    let mut n_elems = 0;

    // pub_seed
    n_elems += bytes_to_gl(&mut gl_buf[n_elems..], &ctx.pub_seed);
    // address
    n_elems += bytes_to_gl(&mut gl_buf[n_elems..], &addr.bytes);
    // sk_seed
    n_elems += bytes_to_gl(&mut gl_buf[n_elems..], &ctx.sk_seed);

    let mut out = [0u8; SPX_N];
    crate::sponge::poseidon_sponge(&mut out, &gl_buf[..n_elems], DOMAIN_PRF_ADDR);
    out
}

/// Tweakable hash: hash inblocks*SPX_N bytes to SPX_N bytes.
/// Uses Poseidon sponge with domain separation.
/// Input format: domain_tag || pub_seed || addr || in
pub fn thash(input: &[u8], inblocks: usize, ctx: &SpxCtx, addr: &SpxAddress) -> [u8; SPX_N] {
    let mut state = [0u64; POSEIDON_WIDTH];
    state[0] = DOMAIN_THASH;

    // Convert pub_seed to GL elements and absorb
    {
        let mut tmp = [0u64; SPX_N / 8 + 1];
        let n = bytes_to_gl(&mut tmp, &ctx.pub_seed);
        for i in 0..n.min(POSEIDON_RATE) {
            state[i + POSEIDON_CAPACITY] = gl_add(state[i + POSEIDON_CAPACITY], tmp[i]);
        }
    }

    // Convert address to GL elements and absorb into remaining rate slots
    {
        let mut tmp = [0u64; SPX_ADDR_BYTES / 8 + 1];
        let n = bytes_to_gl(&mut tmp, &addr.bytes);
        let offset = (SPX_N + 7) / 8; // = 2 for SPX_N=16
        for i in 0..n {
            if i + offset < POSEIDON_RATE {
                state[i + offset + POSEIDON_CAPACITY] =
                    gl_add(state[i + offset + POSEIDON_CAPACITY], tmp[i]);
            }
        }
    }

    poseidon_permute(&mut state);

    // Absorb input data in chunks of POSEIDON_RATE GL elements
    {
        let total_in_bytes = inblocks * SPX_N;
        let mut in_offset = 0;

        while in_offset < total_in_bytes {
            let chunk = std::cmp::min(total_in_bytes - in_offset, POSEIDON_RATE * 8);
            let mut tmp = [0u64; POSEIDON_RATE];
            let n = bytes_to_gl(&mut tmp, &input[in_offset..in_offset + chunk]);
            for i in 0..n {
                state[i + POSEIDON_CAPACITY] =
                    gl_add(state[i + POSEIDON_CAPACITY], tmp[i]);
            }
            poseidon_permute(&mut state);
            in_offset += chunk;
        }
    }

    // Squeeze SPX_N bytes from rate portion
    let mut out = [0u8; SPX_N];
    gl_to_bytes(&mut out, &state[POSEIDON_CAPACITY..POSEIDON_CAPACITY + (SPX_N + 7) / 8]);
    out
}

/// Compute message-dependent randomness R.
pub fn gen_message_random(
    sk_prf: &[u8],
    optrand: &[u8],
    m: &[u8],
    _ctx: &SpxCtx,
) -> [u8; SPX_N] {
    let mut state = [0u64; POSEIDON_WIDTH];
    state[0] = DOMAIN_GEN_MSG_RANDOM;

    // Absorb sk_prf
    {
        let mut tmp = [0u64; SPX_N / 8 + 1];
        let n = bytes_to_gl(&mut tmp, sk_prf);
        let mut absorbed = 0;
        while absorbed < n {
            let block = std::cmp::min(n - absorbed, POSEIDON_RATE);
            for i in 0..block {
                state[i + POSEIDON_CAPACITY] =
                    gl_add(state[i + POSEIDON_CAPACITY], tmp[absorbed + i]);
            }
            absorbed += block;
            if absorbed < n || n >= POSEIDON_RATE {
                poseidon_permute(&mut state);
            }
        }
    }

    // Absorb optrand
    {
        let mut tmp = [0u64; SPX_N / 8 + 1];
        let n = bytes_to_gl(&mut tmp, optrand);
        let mut absorbed = 0;
        while absorbed < n {
            let block = std::cmp::min(n - absorbed, POSEIDON_RATE);
            for i in 0..block {
                state[i + POSEIDON_CAPACITY] =
                    gl_add(state[i + POSEIDON_CAPACITY], tmp[absorbed + i]);
            }
            absorbed += block;
            poseidon_permute(&mut state);
        }
    }

    // Absorb message in chunks
    {
        let mut offset = 0usize;
        while offset < m.len() {
            let chunk = std::cmp::min(64, m.len() - offset);
            let mut tmp = [0u64; 8];
            let n = bytes_to_gl(&mut tmp, &m[offset..offset + chunk]);
            for i in 0..n.min(POSEIDON_RATE) {
                state[i + POSEIDON_CAPACITY] =
                    gl_add(state[i + POSEIDON_CAPACITY], tmp[i]);
            }
            poseidon_permute(&mut state);
            offset += chunk;
        }
        if m.is_empty() {
            poseidon_permute(&mut state);
        }
    }

    // Squeeze SPX_N bytes
    let mut out = [0u8; SPX_N];
    gl_to_bytes(&mut out, &state[POSEIDON_CAPACITY..POSEIDON_CAPACITY + (SPX_N + 7) / 8]);
    out
}

/// Hash message to get FORS digest, tree index, and leaf index.
pub fn hash_message(
    r: &[u8],
    pk: &[u8],
    m: &[u8],
    _ctx: &SpxCtx,
) -> ([u8; SPX_FORS_MSG_BYTES], u64, u32) {
    let mut state = [0u64; POSEIDON_WIDTH];
    state[0] = DOMAIN_HASH_MESSAGE;

    // Absorb R
    {
        let mut tmp = [0u64; SPX_N / 8 + 1];
        let n = bytes_to_gl(&mut tmp, r);
        for i in 0..n.min(POSEIDON_RATE) {
            state[i + POSEIDON_CAPACITY] =
                gl_add(state[i + POSEIDON_CAPACITY], tmp[i]);
        }
        poseidon_permute(&mut state);
    }

    // Absorb pk
    {
        let mut tmp = [0u64; SPX_PK_BYTES / 8 + 1];
        let n = bytes_to_gl(&mut tmp, pk);
        for i in 0..n.min(POSEIDON_RATE) {
            state[i + POSEIDON_CAPACITY] =
                gl_add(state[i + POSEIDON_CAPACITY], tmp[i]);
        }
        poseidon_permute(&mut state);
    }

    // Absorb message in chunks
    {
        let mut offset = 0usize;
        while offset < m.len() {
            let chunk = std::cmp::min(64, m.len() - offset);
            let mut tmp = [0u64; 8];
            let n = bytes_to_gl(&mut tmp, &m[offset..offset + chunk]);
            for i in 0..n.min(POSEIDON_RATE) {
                state[i + POSEIDON_CAPACITY] =
                    gl_add(state[i + POSEIDON_CAPACITY], tmp[i]);
            }
            poseidon_permute(&mut state);
            offset += chunk;
        }
        if m.is_empty() {
            poseidon_permute(&mut state);
        }
    }

    // Squeeze enough bytes for the digest
    let mut buf = [0u8; SPX_DGST_BYTES];
    gl_to_bytes(
        &mut buf,
        &state[POSEIDON_CAPACITY..POSEIDON_CAPACITY + (SPX_DGST_BYTES + 7) / 8],
    );

    // Extract digest, tree, leaf_idx
    let mut digest = [0u8; SPX_FORS_MSG_BYTES];
    digest.copy_from_slice(&buf[..SPX_FORS_MSG_BYTES]);

    let tree = if SPX_D == 1 {
        0u64
    } else {
        let raw = bytes_to_ull(&buf[SPX_FORS_MSG_BYTES..SPX_FORS_MSG_BYTES + SPX_TREE_BYTES]);
        raw & ((!0u64) >> (64 - SPX_TREE_BITS))
    };

    let leaf_idx = {
        let raw = bytes_to_ull(
            &buf[SPX_FORS_MSG_BYTES + SPX_TREE_BYTES
                ..SPX_FORS_MSG_BYTES + SPX_TREE_BYTES + SPX_LEAF_BYTES],
        ) as u32;
        raw & ((!0u32) >> (32 - SPX_LEAF_BITS))
    };

    (digest, tree, leaf_idx)
}
