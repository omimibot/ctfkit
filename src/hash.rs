//! Classic message digests for identifying challenge files.
use crate::hex::encode;
/// IEEE CRC-32.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = (c >> 1) ^ ((c & 1).wrapping_neg() & 0xedb88320)
        }
    }
    !c
}
// Feed full blocks directly, buffering only the final one or two blocks.
fn blocks(data: &[u8], little: bool, mut compress: impl FnMut([u32; 16])) {
    let mut feed = |b: &[u8]| {
        compress(std::array::from_fn(|i| {
            let word = b[i * 4..i * 4 + 4].try_into().unwrap();
            if little {
                u32::from_le_bytes(word)
            } else {
                u32::from_be_bytes(word)
            }
        }))
    };
    let mut chunks = data.chunks_exact(64);
    for b in &mut chunks {
        feed(b)
    }
    let rem = chunks.remainder();
    let mut tail = [0; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 128;
    let end = if rem.len() < 56 { 64 } else { 128 };
    let bits = (data.len() as u64).wrapping_mul(8);
    tail[end - 8..end].copy_from_slice(&if little {
        bits.to_le_bytes()
    } else {
        bits.to_be_bytes()
    });
    for b in tail[..end].chunks_exact(64) {
        feed(b)
    }
}
const IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
/// MD5 as lowercase hex.
pub fn md5(data: &[u8]) -> String {
    let mut state = [IV[0], IV[1], IV[2], IV[3]];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x2441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x4881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let shifts = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];
    blocks(data, true, |m| {
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, j) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), 7 * i % 16),
            };
            let x = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[j]);
            [a, b, c, d] = [
                d,
                b.wrapping_add(x.rotate_left(shifts[i / 16][i % 4])),
                b,
                c,
            ];
        }
        for (v, n) in state.iter_mut().zip([a, b, c, d]) {
            *v = v.wrapping_add(n)
        }
    });
    encode(&state.map(u32::to_le_bytes).concat())
}
/// SHA-1 as lowercase hex.
pub fn sha1(data: &[u8]) -> String {
    let mut state = IV;
    blocks(data, false, |m| {
        let mut w = [0u32; 80];
        w[..16].copy_from_slice(&m);
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1)
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, x) in w.into_iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(x);
            [a, b, c, d, e] = [t, a, b.rotate_left(30), c, d];
        }
        for (v, n) in state.iter_mut().zip([a, b, c, d, e]) {
            *v = v.wrapping_add(n)
        }
    });
    encode(&state.map(u32::to_be_bytes).concat())
}
/// SHA-256 as lowercase hex.
pub fn sha256(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0xfc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x6ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    blocks(data, false, |m| {
        let mut w = [0u32; 64];
        w[..16].copy_from_slice(&m);
        for i in 16..64 {
            let x = w[i - 15];
            let y = w[i - 2];
            let s = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let t = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s)
                .wrapping_add(w[i - 7])
                .wrapping_add(t)
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t = h
                .wrapping_add(s)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let r = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let u = r.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            [a, b, c, d, e, f, g, h] = [t.wrapping_add(u), a, b, c, d.wrapping_add(t), e, f, g];
        }
        for (v, n) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *v = v.wrapping_add(n)
        }
    });
    encode(&state.map(u32::to_be_bytes).concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc1321() {
        for (input, expected) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(md5(input.as_bytes()), expected)
        }
    }
    #[test]
    fn nist_short_and_two_block() {
        assert_eq!(sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let d = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(sha1(d), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        assert_eq!(
            sha256(d),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
    #[test]
    fn million_a() {
        let d = vec![b'a'; 1_000_000];
        assert_eq!(sha1(&d), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
        assert_eq!(
            sha256(&d),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
    #[test]
    fn ieee_check() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(crc32(b""), 0)
    }
}
