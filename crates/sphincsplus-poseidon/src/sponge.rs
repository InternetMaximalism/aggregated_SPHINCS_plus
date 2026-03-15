use crate::goldilocks::{gl_add, gl_to_bytes};
use crate::poseidon::poseidon_permute;
use sphincsplus_params::{POSEIDON_CAPACITY, POSEIDON_RATE, POSEIDON_WIDTH};

/// Sponge-based hash using Poseidon permutation.
/// Capacity = 4 elements (state[0..4]), Rate = 8 elements (state[4..12]).
/// Domain tag goes in state[0], input is XOR-absorbed into rate elements.
pub fn poseidon_sponge(out: &mut [u8], gl_input: &[u64], domain_tag: u64) {
    let mut state = [0u64; POSEIDON_WIDTH];
    state[0] = domain_tag;

    let mut absorbed = 0;

    // Absorb: XOR input into rate portion, permute when full
    while absorbed < gl_input.len() {
        let block = std::cmp::min(gl_input.len() - absorbed, POSEIDON_RATE);

        for i in 0..block {
            state[i + POSEIDON_CAPACITY] =
                gl_add(state[i + POSEIDON_CAPACITY], gl_input[absorbed + i]);
        }
        absorbed += block;
        poseidon_permute(&mut state);
    }

    // If no input was absorbed, still permute once
    if gl_input.is_empty() {
        poseidon_permute(&mut state);
    }

    // Squeeze: output from rate portion
    let n_squeeze = std::cmp::min(POSEIDON_RATE, (out.len() + 7) / 8);
    gl_to_bytes(out, &state[POSEIDON_CAPACITY..POSEIDON_CAPACITY + n_squeeze]);
}

/// Get the raw state after sponge absorption (for use in streaming mode).
/// Returns the full state after all absorptions and permutations.
pub fn poseidon_sponge_state(gl_input: &[u64], domain_tag: u64) -> [u64; POSEIDON_WIDTH] {
    let mut state = [0u64; POSEIDON_WIDTH];
    state[0] = domain_tag;

    let mut absorbed = 0;
    while absorbed < gl_input.len() {
        let block = std::cmp::min(gl_input.len() - absorbed, POSEIDON_RATE);
        for i in 0..block {
            state[i + POSEIDON_CAPACITY] =
                gl_add(state[i + POSEIDON_CAPACITY], gl_input[absorbed + i]);
        }
        absorbed += block;
        poseidon_permute(&mut state);
    }

    if gl_input.is_empty() {
        poseidon_permute(&mut state);
    }

    state
}
