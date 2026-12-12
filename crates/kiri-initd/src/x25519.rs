//! Pure safe Rust RFC 7748 X25519 scalar multiplication on Curve25519 (`GF(2^255 - 19)`)
//! and standard WireGuard 44-character Base64 key encoding.
//!
//! Uses a constant-time Montgomery ladder with radix-2^51 field arithmetic so WireGuard keys
//! can be generated and derived natively in `kiri-initd` without shelling out to `wg`.
#![allow(dead_code)]

use ring::rand::{SecureRandom, SystemRandom};

const MASK51: u64 = (1u64 << 51) - 1;
const BASEPOINT_U: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// Element of `GF(2^255 - 19)` represented in radix 2^51 as 5 little-endian limbs.
#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    /// Curve25519 Montgomery constant `(A - 2) / 4 = (486662 - 2) / 4 = 121665`.
    const A24: Self = Self([121665, 0, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load8 = |offset: usize| -> u64 {
            u64::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ])
        };
        // RFC 7748 Section 5: bit 255 (MSB of byte 31) is masked off on decode.
        // Masking limb 4 with MASK51 extracts bits 204..255 and clears bit 255.
        Self([
            load8(0) & MASK51,
            (load8(6) >> 3) & MASK51,
            (load8(12) >> 6) & MASK51,
            (load8(19) >> 1) & MASK51,
            (load8(24) >> 12) & MASK51,
        ])
    }

    fn reduce(mut l: [u64; 5]) -> Self {
        let c0 = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c0;
        let c1 = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c1;
        let c2 = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c2;
        let c3 = l[3] >> 51;
        l[3] &= MASK51;
        l[4] += c3;
        let c4 = l[4] >> 51;
        l[4] &= MASK51;
        l[0] += c4 * 19;
        let c0 = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c0;
        Self(l)
    }

    fn add(self, rhs: Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(self, rhs: Self) -> Self {
        // Add 2*p before subtracting so each limb stays non-negative for inputs < 2^52.
        const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
        const TWO_PN: u64 = 2 * ((1u64 << 51) - 1);
        Self::reduce([
            (self.0[0] + TWO_P0) - rhs.0[0],
            (self.0[1] + TWO_PN) - rhs.0[1],
            (self.0[2] + TWO_PN) - rhs.0[2],
            (self.0[3] + TWO_PN) - rhs.0[3],
            (self.0[4] + TWO_PN) - rhs.0[4],
        ])
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0.map(u128::from);
        let b = rhs.0.map(u128::from);

        let b1_19 = b[1] * 19;
        let b2_19 = b[2] * 19;
        let b3_19 = b[3] * 19;
        let b4_19 = b[4] * 19;

        let t0 = a[0] * b[0] + a[1] * b4_19 + a[2] * b3_19 + a[3] * b2_19 + a[4] * b1_19;
        let mut t1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4_19 + a[3] * b3_19 + a[4] * b2_19;
        let mut t2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4_19 + a[4] * b3_19;
        let mut t3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4_19;
        let mut t4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];

        let r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        let carry = (t4 >> 51) as u64;

        let r0 = r0 + carry * 19;
        let c0 = r0 >> 51;
        Self([r0 & MASK51, r1 + c0, r2, r3, r4])
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn pow2k(mut self, k: usize) -> Self {
        for _ in 0..k {
            self = self.square();
        }
        self
    }

    /// Multiplicative inverse in `GF(2^255 - 19)` via `self^(p - 2) = self^(2^255 - 21)`.
    fn invert(self) -> Self {
        let z2 = self.square();
        let z9 = z2.pow2k(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.square().mul(z9);
        let z_10_0 = z_5_0.pow2k(5).mul(z_5_0);
        let z_20_0 = z_10_0.pow2k(10).mul(z_10_0);
        let z_40_0 = z_20_0.pow2k(20).mul(z_20_0);
        let z_50_0 = z_40_0.pow2k(10).mul(z_10_0);
        let z_100_0 = z_50_0.pow2k(50).mul(z_50_0);
        let z_200_0 = z_100_0.pow2k(100).mul(z_100_0);
        let z_250_0 = z_200_0.pow2k(50).mul(z_50_0);
        z_250_0.pow2k(5).mul(z11)
    }

    /// Constant-time conditional swap when `swap == 1` (no-op when `swap == 0`).
    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap);
        for i in 0..5 {
            let diff = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= diff;
            b.0[i] ^= diff;
        }
    }

    /// Canonical little-endian 32-byte encoding reduced modulo `2^255 - 19`.
    fn to_bytes(self) -> [u8; 32] {
        // Two reduction passes guarantee every limb fits in 51 bits (0 <= x < 2^255).
        let mut l = Self::reduce(Self::reduce(self.0).0).0;

        // Constant-time check for x >= 2^255 - 19: q = floor((x + 19) / 2^255) in {0, 1}.
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;

        l[0] += 19 * q;
        let c0 = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c0;
        let c1 = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c1;
        let c2 = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c2;
        let c3 = l[3] >> 51;
        l[3] &= MASK51;
        l[4] = (l[4] + c3) & MASK51;

        let w0 = l[0] | (l[1] << 51);
        let w1 = (l[1] >> 13) | (l[2] << 38);
        let w2 = (l[2] >> 26) | (l[3] << 25);
        let w3 = (l[3] >> 39) | (l[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }
}

/// Applies RFC 7748 scalar clamping to a 32-byte X25519 private key.
pub fn clamp_private_key(mut key: [u8; 32]) -> [u8; 32] {
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    key
}

/// RFC 7748 Section 5 X25519 scalar multiplication via the constant-time Montgomery ladder.
pub fn scalar_mult(scalar: [u8; 32], u_coord: [u8; 32]) -> [u8; 32] {
    let k = clamp_private_key(scalar);
    let x_1 = Fe::from_bytes(&u_coord);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.square();
        let b = x_2.sub(z_2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);

        x_3 = da.add(cb).square();
        z_3 = x_1.mul(da.sub(cb).square());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(Fe::A24.mul(e)));
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);
    x_2.mul(z_2.invert()).to_bytes()
}

/// Derives the 32-byte X25519 public key from `private_key` using the Curve25519 basepoint (`u = 9`).
pub fn public_key_from_private(private_key: [u8; 32]) -> [u8; 32] {
    scalar_mult(private_key, BASEPOINT_U)
}

/// Generates a fresh clamped X25519 `(private_key, public_key)` pair using OS randomness.
pub fn generate_keypair() -> Result<([u8; 32], [u8; 32]), String> {
    let mut raw = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| "failed to read OS randomness for X25519 keypair".to_string())?;
    let private_key = clamp_private_key(raw);
    let public_key = public_key_from_private(private_key);
    Ok((private_key, public_key))
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes a 32-byte WireGuard key into the standard 44-character Base64 string with `=` padding.
pub fn encode_base64(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(44);
    for chunk in bytes.as_chunks::<3>().0 {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(B64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[(n & 0x3f) as usize] as char);
    }
    // 32 = 10 * 3 + 2 remaining bytes.
    let n = (u32::from(bytes[30]) << 16) | (u32::from(bytes[31]) << 8);
    out.push(B64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
    out.push(B64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
    out.push(B64_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
    out.push('=');
    out
}

fn decode_b64_char(b: u8) -> Result<u8, String> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(format!("invalid base64 character '{}'", other as char)),
    }
}

/// Decodes a standard 44-character WireGuard Base64 key (with trailing `=` padding) into 32 bytes.
pub fn decode_base64(s: &str) -> Result<[u8; 32], String> {
    let raw = s.as_bytes();
    if raw.len() != 44 {
        return Err(format!("invalid WireGuard base64 key length {} (expected 44)", raw.len()));
    }
    if raw[43] != b'=' {
        return Err("invalid WireGuard base64 key: missing trailing '=' padding".to_string());
    }

    let mut out = [0u8; 32];
    for i in 0..10 {
        let c0 = u32::from(decode_b64_char(raw[i * 4])?);
        let c1 = u32::from(decode_b64_char(raw[i * 4 + 1])?);
        let c2 = u32::from(decode_b64_char(raw[i * 4 + 2])?);
        let c3 = u32::from(decode_b64_char(raw[i * 4 + 3])?);
        let n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
        out[i * 3] = ((n >> 16) & 0xff) as u8;
        out[i * 3 + 1] = ((n >> 8) & 0xff) as u8;
        out[i * 3 + 2] = (n & 0xff) as u8;
    }

    let c0 = u32::from(decode_b64_char(raw[40])?);
    let c1 = u32::from(decode_b64_char(raw[41])?);
    let c2 = u32::from(decode_b64_char(raw[42])?);
    if (c2 & 0x03) != 0 {
        return Err("invalid WireGuard base64 key: non-zero trailing padding bits".to_string());
    }
    let n = (c0 << 18) | (c1 << 12) | (c2 << 6);
    out[30] = ((n >> 16) & 0xff) as u8;
    out[31] = ((n >> 8) & 0xff) as u8;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex");
        }
        out
    }

    #[test]
    fn rfc7748_section_5_2_test_vector_1() {
        let scalar = hex_to_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = hex_to_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let expected = hex_to_32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(scalar_mult(scalar, u), expected);
    }

    #[test]
    fn rfc7748_section_5_2_test_vector_2() {
        let scalar = hex_to_32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u = hex_to_32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let expected = hex_to_32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        assert_eq!(scalar_mult(scalar, u), expected);
    }

    #[test]
    fn rfc7748_section_5_2_iterated_basepoint() {
        let mut k = BASEPOINT_U;
        let mut u = BASEPOINT_U;
        let after_1 = scalar_mult(k, u);
        assert_eq!(
            after_1,
            hex_to_32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        );
        for _ in 0..1000 {
            let next = scalar_mult(k, u);
            u = k;
            k = next;
        }
        assert_eq!(
            k,
            hex_to_32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    #[test]
    fn rfc7748_section_6_1_diffie_hellman_alice_and_bob() {
        let alice_priv = hex_to_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_expected = hex_to_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv = hex_to_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_expected = hex_to_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_expected = hex_to_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let alice_pub = public_key_from_private(alice_priv);
        let bob_pub = public_key_from_private(bob_priv);
        assert_eq!(alice_pub, alice_pub_expected);
        assert_eq!(bob_pub, bob_pub_expected);

        assert_eq!(scalar_mult(alice_priv, bob_pub), shared_expected);
        assert_eq!(scalar_mult(bob_priv, alice_pub), shared_expected);
    }

    #[test]
    fn generate_keypair_is_clamped_and_agrees_on_shared_secret() {
        let (a_priv, a_pub) = generate_keypair().expect("generate alice");
        let (b_priv, b_pub) = generate_keypair().expect("generate bob");

        assert_eq!(a_priv[0] & 7, 0);
        assert_eq!(a_priv[31] & 128, 0);
        assert_eq!(a_priv[31] & 64, 64);
        assert_eq!(public_key_from_private(a_priv), a_pub);
        assert_eq!(public_key_from_private(b_priv), b_pub);
        assert_ne!(a_pub, b_pub);
        assert_eq!(scalar_mult(a_priv, b_pub), scalar_mult(b_priv, a_pub));
    }

    #[test]
    fn base64_roundtrip_and_rejection() {
        let samples = [
            [0u8; 32],
            [0xffu8; 32],
            hex_to_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
            hex_to_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
        ];
        for key in samples {
            let encoded = encode_base64(&key);
            assert_eq!(encoded.len(), 44);
            assert!(encoded.ends_with('='));
            assert_eq!(decode_base64(&encoded).expect("decode"), key);
        }

        assert_eq!(encode_base64(&[0u8; 32]), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert_eq!(encode_base64(&[0xffu8; 32]), "//////////////////////////////////////////8=");

        // Invalid length
        assert!(decode_base64("").is_err());
        assert!(decode_base64("AAAA").is_err());
        assert!(decode_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==").is_err());
        // Missing trailing '='
        assert!(decode_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
        // Invalid character
        assert!(decode_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!=").is_err());
        // Non-zero trailing padding bits ('B' has low 2 bits = 1)
        assert!(decode_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=").is_err());
    }
}
