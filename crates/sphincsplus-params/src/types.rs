use crate::params::*;

/// SPHINCS+ public key: [pub_seed || root]
#[derive(Clone, Debug)]
pub struct SpxPublicKey {
    pub pub_seed: [u8; SPX_N],
    pub root: [u8; SPX_N],
}

impl SpxPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        assert!(bytes.len() >= SPX_PK_BYTES);
        let mut pub_seed = [0u8; SPX_N];
        let mut root = [0u8; SPX_N];
        pub_seed.copy_from_slice(&bytes[..SPX_N]);
        root.copy_from_slice(&bytes[SPX_N..2 * SPX_N]);
        Self { pub_seed, root }
    }

    pub fn to_bytes(&self) -> [u8; SPX_PK_BYTES] {
        let mut out = [0u8; SPX_PK_BYTES];
        out[..SPX_N].copy_from_slice(&self.pub_seed);
        out[SPX_N..].copy_from_slice(&self.root);
        out
    }
}

/// SPHINCS+ secret key: [sk_seed || sk_prf || pub_seed || root]
#[derive(Clone, Debug)]
pub struct SpxSecretKey {
    pub sk_seed: [u8; SPX_N],
    pub sk_prf: [u8; SPX_N],
    pub pub_seed: [u8; SPX_N],
    pub root: [u8; SPX_N],
}

impl SpxSecretKey {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        assert!(bytes.len() >= SPX_SK_BYTES);
        let mut sk_seed = [0u8; SPX_N];
        let mut sk_prf = [0u8; SPX_N];
        let mut pub_seed = [0u8; SPX_N];
        let mut root = [0u8; SPX_N];
        sk_seed.copy_from_slice(&bytes[..SPX_N]);
        sk_prf.copy_from_slice(&bytes[SPX_N..2 * SPX_N]);
        pub_seed.copy_from_slice(&bytes[2 * SPX_N..3 * SPX_N]);
        root.copy_from_slice(&bytes[3 * SPX_N..4 * SPX_N]);
        Self {
            sk_seed,
            sk_prf,
            pub_seed,
            root,
        }
    }

    pub fn public_key(&self) -> SpxPublicKey {
        SpxPublicKey {
            pub_seed: self.pub_seed,
            root: self.root,
        }
    }
}

/// SPHINCS+ context (pub_seed + sk_seed for hash function calls)
#[derive(Clone, Debug, Default)]
pub struct SpxCtx {
    pub pub_seed: [u8; SPX_N],
    pub sk_seed: [u8; SPX_N],
}

/// SPHINCS+ signature (raw bytes)
#[derive(Clone, Debug)]
pub struct SpxSignature {
    pub bytes: Vec<u8>,
}

impl SpxSignature {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), SPX_BYTES);
        Self {
            bytes: bytes.to_vec(),
        }
    }

    /// Randomizer R (first SPX_N bytes)
    pub fn r_value(&self) -> &[u8] {
        &self.bytes[..SPX_N]
    }

    /// FORS signature portion
    pub fn fors_sig(&self) -> &[u8] {
        &self.bytes[SPX_N..SPX_N + SPX_FORS_BYTES]
    }

    /// Get the WOTS signature + auth path for hypertree layer i
    pub fn ht_layer(&self, i: usize) -> (&[u8], &[u8]) {
        let base = SPX_N + SPX_FORS_BYTES + i * (SPX_WOTS_BYTES + SPX_TREE_HEIGHT * SPX_N);
        let wots_sig = &self.bytes[base..base + SPX_WOTS_BYTES];
        let auth_path =
            &self.bytes[base + SPX_WOTS_BYTES..base + SPX_WOTS_BYTES + SPX_TREE_HEIGHT * SPX_N];
        (wots_sig, auth_path)
    }
}
