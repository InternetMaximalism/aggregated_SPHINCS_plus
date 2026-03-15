use crate::params::*;

// Address byte offsets (big-endian, 32-byte structure)
pub const SPX_OFFSET_LAYER: usize = 3;
pub const SPX_OFFSET_TREE: usize = 8;
pub const SPX_OFFSET_TYPE: usize = 19;
pub const SPX_OFFSET_KP_ADDR: usize = 20;
pub const SPX_OFFSET_CHAIN_ADDR: usize = 27;
pub const SPX_OFFSET_HASH_ADDR: usize = 31;
pub const SPX_OFFSET_TREE_HGT: usize = 27;
pub const SPX_OFFSET_TREE_INDEX: usize = 28;

// Address types
pub const SPX_ADDR_TYPE_WOTS: u8 = 0;
pub const SPX_ADDR_TYPE_WOTSPK: u8 = 1;
pub const SPX_ADDR_TYPE_HASHTREE: u8 = 2;
pub const SPX_ADDR_TYPE_FORSTREE: u8 = 3;
pub const SPX_ADDR_TYPE_FORSPK: u8 = 4;
pub const SPX_ADDR_TYPE_WOTSPRF: u8 = 5;
pub const SPX_ADDR_TYPE_FORSPRF: u8 = 6;

/// 32-byte address structure used throughout SPHINCS+.
/// Stored as a raw byte array in big-endian format, matching the C implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct SpxAddress {
    pub bytes: [u8; SPX_ADDR_BYTES],
}

impl SpxAddress {
    pub fn new() -> Self {
        Self {
            bytes: [0u8; SPX_ADDR_BYTES],
        }
    }

    pub fn set_layer(&mut self, layer: u32) {
        self.bytes[SPX_OFFSET_LAYER] = layer as u8;
    }

    pub fn set_tree(&mut self, tree: u64) {
        // Store as 8-byte big-endian at SPX_OFFSET_TREE
        let be = tree.to_be_bytes();
        self.bytes[SPX_OFFSET_TREE..SPX_OFFSET_TREE + 8].copy_from_slice(&be);
    }

    pub fn set_type(&mut self, addr_type: u8) {
        self.bytes[SPX_OFFSET_TYPE] = addr_type;
    }

    pub fn set_keypair(&mut self, keypair: u32) {
        let be = keypair.to_be_bytes();
        self.bytes[SPX_OFFSET_KP_ADDR..SPX_OFFSET_KP_ADDR + 4].copy_from_slice(&be);
    }

    pub fn set_chain(&mut self, chain: u32) {
        self.bytes[SPX_OFFSET_CHAIN_ADDR] = chain as u8;
    }

    pub fn set_hash_addr(&mut self, hash: u32) {
        self.bytes[SPX_OFFSET_HASH_ADDR] = hash as u8;
    }

    pub fn set_tree_height(&mut self, height: u32) {
        self.bytes[SPX_OFFSET_TREE_HGT] = height as u8;
    }

    pub fn set_tree_index(&mut self, index: u32) {
        let be = index.to_be_bytes();
        self.bytes[SPX_OFFSET_TREE_INDEX..SPX_OFFSET_TREE_INDEX + 4].copy_from_slice(&be);
    }

    /// Copy layer and tree fields from another address
    pub fn copy_subtree_addr(&mut self, src: &SpxAddress) {
        self.bytes[..SPX_OFFSET_TREE + 8].copy_from_slice(&src.bytes[..SPX_OFFSET_TREE + 8]);
    }

    /// Copy layer, tree, and keypair fields from another address
    pub fn copy_keypair_addr(&mut self, src: &SpxAddress) {
        self.bytes[..SPX_OFFSET_TREE + 8].copy_from_slice(&src.bytes[..SPX_OFFSET_TREE + 8]);
        self.bytes[SPX_OFFSET_KP_ADDR..SPX_OFFSET_KP_ADDR + 4]
            .copy_from_slice(&src.bytes[SPX_OFFSET_KP_ADDR..SPX_OFFSET_KP_ADDR + 4]);
    }

    /// Get the raw u32[8] representation matching the C API
    pub fn as_u32_array(&self) -> [u32; 8] {
        let mut result = [0u32; 8];
        for i in 0..8 {
            result[i] = u32::from_be_bytes([
                self.bytes[4 * i],
                self.bytes[4 * i + 1],
                self.bytes[4 * i + 2],
                self.bytes[4 * i + 3],
            ]);
        }
        result
    }
}
