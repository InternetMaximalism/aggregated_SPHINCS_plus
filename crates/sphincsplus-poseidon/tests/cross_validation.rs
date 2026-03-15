use sphincsplus_params::*;
use sphincsplus_poseidon::goldilocks::*;
use sphincsplus_poseidon::hash_functions;
use sphincsplus_poseidon::poseidon::poseidon_permute;
use sphincsplus_poseidon::verify::crypto_sign_verify;

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn parse_u64_hex_be(hex: &str) -> Vec<u64> {
    // Parse as 16-char (8-byte) chunks, big-endian
    (0..hex.len())
        .step_by(16)
        .map(|i| u64::from_str_radix(&hex[i..i + 16], 16).unwrap())
        .collect()
}

#[test]
fn test_poseidon_permute_zeros() {
    // C output: PERM_ZEROS=3c18a9786cb0b359c4055e3364a246c3...
    let expected_hex = "3c18a9786cb0b359c4055e3364a246c37953db0ab48808f4c71603f33a1144cad7709673896996dc46a84e87642f44edd032648251ee0b3c1c687363b207df62df8565563e8045fe40f5b37ff4254daed070f637b431067c1792b1c4342109d7";
    let expected = parse_u64_hex_be(expected_hex);

    let mut state = [0u64; 12];
    poseidon_permute(&mut state);

    assert_eq!(state.len(), expected.len());
    for i in 0..12 {
        assert_eq!(
            state[i], expected[i],
            "Mismatch at state[{}]: got {:016x}, expected {:016x}",
            i, state[i], expected[i]
        );
    }
}

#[test]
fn test_poseidon_permute_sequential() {
    let expected_hex = "d64e1e3efc5b8e9e53666633020aaa47d40285597c6a8825613a4f81e81231d2414754bfebd051f0cb1f8980294a023f6eb2a9e4d54a9d0f1902bc3af467e056f045d5eafdc6021fe4150f77caaa3be5c9bfd01d39b50cce5c0a27fcb0e1459b";
    let expected = parse_u64_hex_be(expected_hex);

    let mut state = [0u64; 12];
    for i in 0..12 {
        state[i] = i as u64;
    }
    poseidon_permute(&mut state);

    for i in 0..12 {
        assert_eq!(
            state[i], expected[i],
            "Mismatch at state[{}]: got {:016x}, expected {:016x}",
            i, state[i], expected[i]
        );
    }
}

#[test]
fn test_thash_single_block() {
    // From C: THASH1=6ab2e5c4c79d008d0a97651cf469b02a
    let expected = hex_to_bytes("6ab2e5c4c79d008d0a97651cf469b02a");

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

    // Reconstruct the address: addr[0] = 0x00000100 in big-endian
    // This means byte 3 (SPX_OFFSET_LAYER=3) = 1 (since u32 big-endian 0x00000100 has byte[3]=0)
    // Wait, addr[0] = 0x00000100 as a uint32_t. In the C code, the address is uint32_t[8].
    // The bytes are: addr as (unsigned char*) viewed with offsets.
    // uint32_t addr[0] = 0x00000100 means bytes: [0x00, 0x00, 0x01, 0x00] (big-endian)
    // So byte at offset 2 = 0x01, byte at offset 3 (SPX_OFFSET_LAYER) = 0x00
    // Hmm, but that's the native endianness of the machine... Let me reconsider.
    //
    // Actually in the C code: uint32_t addr[8] = {0};
    // addr[0] = 0x00000100;
    // The bytes depend on machine endianness. On little-endian (macOS arm64):
    // addr[0] = 0x00000100 stores as bytes [0x00, 0x01, 0x00, 0x00]
    // But set_layer_addr uses: ((unsigned char *)addr)[SPX_OFFSET_LAYER] = layer;
    // SPX_OFFSET_LAYER = 3, so it sets byte 3.
    // In the test, addr[0] = 0x00000100 on little-endian means:
    //   byte 0: 0x00, byte 1: 0x01, byte 2: 0x00, byte 3: 0x00
    //
    // Actually the C test just does: addr[0] = 0x00000100;
    // That's NOT using set_layer_addr. It's directly setting the uint32.
    // On little-endian arm64: bytes = [00, 01, 00, 00, ...]

    // Let me just reconstruct the 32-byte address literally:
    // uint32_t addr[8] with addr[0] = 0x00000100, rest = 0
    // On little-endian: first 4 bytes are 0x00, 0x01, 0x00, 0x00
    let mut addr = SpxAddress::new();
    // Set the raw bytes matching what the C code produces on little-endian
    addr.bytes[0] = 0x00;
    addr.bytes[1] = 0x01;
    addr.bytes[2] = 0x00;
    addr.bytes[3] = 0x00;

    let mut input = [0u8; SPX_N];
    for i in 0..SPX_N {
        input[i] = (i as u8) + 0x20;
    }

    let result = hash_functions::thash(&input, 1, &ctx, &addr);

    assert_eq!(
        result[..],
        expected[..],
        "thash single block mismatch:\n  got:      {}\n  expected: {}",
        hex::encode(&result),
        hex::encode(&expected),
    );
}

#[test]
fn test_thash_two_blocks() {
    // From C: THASH2=b5db400c1ee19846340375087b9432e7
    let expected = hex_to_bytes("b5db400c1ee19846340375087b9432e7");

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

    let result = hash_functions::thash(&input, 2, &ctx, &addr);

    assert_eq!(
        result[..],
        expected[..],
        "thash two blocks mismatch:\n  got:      {}\n  expected: {}",
        hex::encode(&result),
        hex::encode(&expected),
    );
}

#[test]
fn test_full_sign_verify() {
    // Test vectors from C gen_vectors
    let pk_hex = "2122232425262728292a2b2c2d2e2f30f9fcb2b475e022acffc3ef0f7ad11c33";
    let msg_hex = "74657374206d65737361676520666f7220737068696e63732b";
    let sig_hex = include_str!("sig_vector.hex");

    let pk = hex_to_bytes(pk_hex);
    let msg = hex_to_bytes(msg_hex);
    let sig = hex_to_bytes(sig_hex.trim());

    assert_eq!(sig.len(), SPX_BYTES, "signature length mismatch");
    assert_eq!(pk.len(), SPX_PK_BYTES, "public key length mismatch");

    let result = crypto_sign_verify(&sig, &msg, &pk);
    assert!(
        result.is_ok(),
        "Signature verification failed: {:?}",
        result.err()
    );
}
