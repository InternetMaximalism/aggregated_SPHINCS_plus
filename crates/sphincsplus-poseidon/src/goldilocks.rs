use sphincsplus_params::GL_PRIME;

/// Goldilocks field addition: (a + b) mod p
#[inline]
pub fn gl_add(a: u64, b: u64) -> u64 {
    let (sum, overflow) = a.overflowing_add(b);
    if overflow {
        // true sum = sum + 2^64 ≡ sum + (2^32 - 1) (mod p)
        return sum.wrapping_add(0xFFFFFFFF);
    }
    if sum >= GL_PRIME {
        sum - GL_PRIME
    } else {
        sum
    }
}

/// Goldilocks field subtraction: (a - b) mod p
#[inline]
pub fn gl_sub(a: u64, b: u64) -> u64 {
    if a >= b {
        let diff = a - b;
        if diff >= GL_PRIME {
            diff - GL_PRIME
        } else {
            diff
        }
    } else {
        a.wrapping_sub(b).wrapping_add(GL_PRIME)
    }
}

/// Reduce a 128-bit value mod p using 2^64 ≡ 2^32 - 1 (mod p)
pub fn gl_reduce128(x: u128) -> u64 {
    // Iteration 1: ~128 bits -> ~97 bits
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    let x = lo as u128 + ((hi as u128) << 32) - hi as u128;

    // Iteration 2: ~97 bits -> ~66 bits
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    let x = lo as u128 + ((hi as u128) << 32) - hi as u128;

    // Iteration 3: ~66 bits -> ~65 bits
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    if hi > 0 {
        let t = lo as u128 + ((hi as u128) << 32) - hi as u128;
        let lo2 = t as u64;
        let hi2 = (t >> 64) as u64;
        let mut result = if hi2 > 0 {
            lo2.wrapping_add((hi2 << 32).wrapping_sub(hi2))
        } else {
            lo2
        };
        if result >= GL_PRIME {
            result -= GL_PRIME;
        }
        result
    } else {
        let mut result = lo;
        if result >= GL_PRIME {
            result -= GL_PRIME;
        }
        result
    }
}

/// Goldilocks field multiplication: (a * b) mod p
#[inline]
pub fn gl_mul(a: u64, b: u64) -> u64 {
    gl_reduce128(a as u128 * b as u128)
}

/// Goldilocks x^7 (S-box for Poseidon)
#[inline]
pub fn gl_pow7(x: u64) -> u64 {
    let x2 = gl_mul(x, x);
    let x3 = gl_mul(x, x2);
    let x4 = gl_mul(x2, x2);
    gl_mul(x3, x4)
}

/// Convert bytes to Goldilocks field elements (little-endian, 8 bytes per element).
/// Returns the number of elements written.
pub fn bytes_to_gl(out: &mut [u64], input: &[u8]) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < input.len() && count < out.len() {
        let mut val: u64 = 0;
        let chunk = std::cmp::min(8, input.len() - i);
        for j in 0..chunk {
            val |= (input[i + j] as u64) << (8 * j);
        }
        if val >= GL_PRIME {
            val -= GL_PRIME;
        }
        out[count] = val;
        count += 1;
        i += 8;
    }
    count
}

/// Convert Goldilocks field elements to bytes (little-endian).
/// Output is truncated to outlen bytes.
pub fn gl_to_bytes(out: &mut [u8], input: &[u64]) {
    let mut pos = 0;
    for &elem in input {
        for j in 0..8 {
            if pos >= out.len() {
                return;
            }
            out[pos] = (elem >> (8 * j)) as u8;
            pos += 1;
        }
    }
}

/// Convert bytes to big-endian unsigned integer
pub fn bytes_to_ull(input: &[u8]) -> u64 {
    let mut retval: u64 = 0;
    for (i, &byte) in input.iter().enumerate() {
        retval |= (byte as u64) << (8 * (input.len() - 1 - i));
    }
    retval
}

/// Convert u64 to big-endian bytes
pub fn ull_to_bytes(out: &mut [u8], val: u64) {
    for i in (0..out.len()).rev() {
        out[i] = (val >> (8 * (out.len() - 1 - i))) as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add() {
        assert_eq!(gl_add(0, 0), 0);
        assert_eq!(gl_add(1, 2), 3);
        assert_eq!(gl_add(GL_PRIME - 1, 1), 0);
        assert_eq!(gl_add(GL_PRIME - 1, 2), 1);
    }

    #[test]
    fn test_sub() {
        assert_eq!(gl_sub(3, 2), 1);
        assert_eq!(gl_sub(0, 1), GL_PRIME - 1);
        assert_eq!(gl_sub(GL_PRIME - 1, GL_PRIME - 1), 0);
    }

    #[test]
    fn test_mul() {
        assert_eq!(gl_mul(0, 123), 0);
        assert_eq!(gl_mul(1, 123), 123);
        assert_eq!(gl_mul(2, 3), 6);
        // (p-1) * (p-1) = 1 mod p (since (p-1)^2 ≡ 1 mod p)
        assert_eq!(gl_mul(GL_PRIME - 1, GL_PRIME - 1), 1);
    }

    #[test]
    fn test_pow7() {
        assert_eq!(gl_pow7(0), 0);
        assert_eq!(gl_pow7(1), 1);
        // 2^7 = 128
        assert_eq!(gl_pow7(2), 128);
    }

    #[test]
    fn test_bytes_to_gl_roundtrip() {
        let input = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A];
        let mut gl = [0u64; 2];
        let n = bytes_to_gl(&mut gl, &input);
        assert_eq!(n, 2);

        let mut output = [0u8; 10];
        gl_to_bytes(&mut output, &gl[..n]);
        assert_eq!(output, input);
    }
}
