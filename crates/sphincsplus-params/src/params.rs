/// Goldilocks prime: p = 2^64 - 2^32 + 1
pub const GL_PRIME: u64 = 0xFFFFFFFF00000001;

// --- Poseidon parameters (Plonky2 compatible) ---
pub const POSEIDON_WIDTH: usize = 12;
pub const POSEIDON_RATE: usize = 8;
pub const POSEIDON_CAPACITY: usize = 4;
pub const POSEIDON_HALF_FULL_ROUNDS: usize = 4;
pub const POSEIDON_FULL_ROUNDS: usize = 8;
pub const POSEIDON_PARTIAL_ROUNDS: usize = 22;
pub const POSEIDON_TOTAL_ROUNDS: usize = 30;

// --- SPHINCS+ Poseidon-128s parameters ---

/// Hash output length in bytes
pub const SPX_N: usize = 16;
/// Height of the hypertree
pub const SPX_FULL_HEIGHT: usize = 63;
/// Number of subtree layers
pub const SPX_D: usize = 7;
/// FORS tree height
pub const SPX_FORS_HEIGHT: usize = 12;
/// Number of FORS trees
pub const SPX_FORS_TREES: usize = 14;
/// Winternitz parameter
pub const SPX_WOTS_W: usize = 16;
/// Log2 of Winternitz parameter
pub const SPX_WOTS_LOGW: usize = 4;

/// Address size in bytes
pub const SPX_ADDR_BYTES: usize = 32;

// Derived WOTS parameters
/// WOTS chain count for message (8 * SPX_N / SPX_WOTS_LOGW)
pub const SPX_WOTS_LEN1: usize = 8 * SPX_N / SPX_WOTS_LOGW; // = 32
/// WOTS checksum chain count
pub const SPX_WOTS_LEN2: usize = 3; // precomputed for N=16, W=16
/// Total WOTS chain count
pub const SPX_WOTS_LEN: usize = SPX_WOTS_LEN1 + SPX_WOTS_LEN2; // = 35
/// WOTS signature size in bytes
pub const SPX_WOTS_BYTES: usize = SPX_WOTS_LEN * SPX_N; // = 560

// Derived tree parameters
/// Subtree height (FULL_HEIGHT / D)
pub const SPX_TREE_HEIGHT: usize = SPX_FULL_HEIGHT / SPX_D; // = 9

// Derived FORS parameters
/// FORS message bytes
pub const SPX_FORS_MSG_BYTES: usize = (SPX_FORS_HEIGHT * SPX_FORS_TREES + 7) / 8; // = 21
/// FORS signature size in bytes
pub const SPX_FORS_BYTES: usize = (SPX_FORS_HEIGHT + 1) * SPX_FORS_TREES * SPX_N; // = 2912
/// FORS public key size
pub const SPX_FORS_PK_BYTES: usize = SPX_N;

// Resulting sizes
/// Total signature size in bytes
pub const SPX_BYTES: usize =
    SPX_N + SPX_FORS_BYTES + SPX_D * SPX_WOTS_BYTES + SPX_FULL_HEIGHT * SPX_N;
/// Public key size in bytes
pub const SPX_PK_BYTES: usize = 2 * SPX_N;
/// Secret key size in bytes
pub const SPX_SK_BYTES: usize = 2 * SPX_N + SPX_PK_BYTES;

// Tree/leaf bits for hash_message
pub const SPX_TREE_BITS: usize = SPX_TREE_HEIGHT * (SPX_D - 1); // = 54
pub const SPX_TREE_BYTES: usize = (SPX_TREE_BITS + 7) / 8; // = 7
pub const SPX_LEAF_BITS: usize = SPX_TREE_HEIGHT; // = 9
pub const SPX_LEAF_BYTES: usize = (SPX_LEAF_BITS + 7) / 8; // = 2
pub const SPX_DGST_BYTES: usize = SPX_FORS_MSG_BYTES + SPX_TREE_BYTES + SPX_LEAF_BYTES; // = 30

// Domain separation tags
pub const DOMAIN_PRF_ADDR: u64 = 0x01;
pub const DOMAIN_GEN_MSG_RANDOM: u64 = 0x02;
pub const DOMAIN_HASH_MESSAGE: u64 = 0x03;
pub const DOMAIN_THASH: u64 = 0x04;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derived_params() {
        assert_eq!(SPX_WOTS_LEN1, 32);
        assert_eq!(SPX_WOTS_LEN, 35);
        assert_eq!(SPX_WOTS_BYTES, 560);
        assert_eq!(SPX_TREE_HEIGHT, 9);
        assert_eq!(SPX_FORS_MSG_BYTES, 21);
        assert_eq!(SPX_FORS_BYTES, 2912);
        // SPX_BYTES = 16 + 2912 + 7*560 + 63*16 = 16 + 2912 + 3920 + 1008 = 7856
        assert_eq!(SPX_BYTES, 7856);
        assert_eq!(SPX_PK_BYTES, 32);
        assert_eq!(SPX_SK_BYTES, 64);
        assert_eq!(SPX_TREE_BITS, 54);
        assert_eq!(SPX_DGST_BYTES, 30);
    }
}
