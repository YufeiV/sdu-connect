use base64::Engine;
use hmac::{Hmac, Mac};
use md5::Md5;
use num_bigint::BigUint;
use num_traits::Zero;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

type HmacSha256 = Hmac<Sha256>;

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

pub fn random_hex(n_bytes: usize) -> String {
    hex::encode(random_bytes(n_bytes))
}

pub fn random_hex_chars(n_chars: usize) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut rng = rand::thread_rng();
    (0..n_chars)
        .map(|_| HEX[(rng.next_u32() as usize) & 0x0f] as char)
        .collect()
}

pub fn random_uuid_v4() -> String {
    let mut b = random_bytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]),
        hex::encode(&b[4..6]),
        hex::encode(&b[6..8]),
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16])
    )
}

pub fn base64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn sha256_hex_upper(data: &[u8]) -> String {
    hex::encode_upper(Sha256::digest(data))
}

pub fn md5_hex_upper(data: &[u8]) -> String {
    hex::encode_upper(Md5::digest(data))
}

pub fn hmac_sha256_hex_upper(key: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    hex::encode_upper(mac.finalize().into_bytes())
}

/// RSA PKCS#1 v1.5 encryption, matching the portal's `password_antiReplayRand`
/// transport. Long inputs are split into `key_size - 11` byte chunks, as the
/// official desktop client does.
pub fn rsa_encrypt_pkcs1v15_chunks(
    pubkey_hex: &str,
    exponent: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let modulus = BigUint::parse_bytes(pubkey_hex.trim().as_bytes(), 16)
        .ok_or_else(|| Error::Protocol("invalid RSA modulus".into()))?;
    if modulus.is_zero() {
        return Err(Error::Protocol("RSA modulus is zero".into()));
    }
    let exp = exponent.trim().parse::<u32>().unwrap_or(65537);
    let exp = BigUint::from(exp);
    let key_len = (modulus.bits() as usize).div_ceil(8);
    if key_len < 12 {
        return Err(Error::Protocol("RSA key is too small".into()));
    }
    let max_chunk = key_len - 11;
    let mut out = Vec::with_capacity(key_len * plaintext.len().div_ceil(max_chunk).max(1));
    for chunk in plaintext.chunks(max_chunk) {
        let pad_len = key_len - chunk.len() - 3;
        let mut em = Vec::with_capacity(key_len);
        em.push(0x00);
        em.push(0x02);
        let mut rng = rand::thread_rng();
        while em.len() < 2 + pad_len {
            let b = rng.next_u32() as u8;
            if b != 0 {
                em.push(b);
            }
        }
        em.push(0x00);
        em.extend_from_slice(chunk);
        let m = BigUint::from_bytes_be(&em);
        let c = m.modpow(&exp, &modulus).to_bytes_be();
        out.extend(std::iter::repeat_n(0u8, key_len - c.len()));
        out.extend_from_slice(&c);
    }
    Ok(out)
}

pub fn rsa_encrypt_hex(pubkey_hex: &str, exponent: &str, plaintext: &[u8]) -> Result<String> {
    Ok(hex::encode(rsa_encrypt_pkcs1v15_chunks(
        pubkey_hex, exponent, plaintext,
    )?))
}

const SANGFOR_CHALLENGE_SALT: &str =
    "OrHWuJz7gku5awmVb5w1sKTmfeCWHmzokBxmn0sn0faIcv1G10PdrbbRGKBrrZ3m";
const SANGFOR_SIGNATURE_SALT: &str =
    "3uW5IEy8KwDaOMK8uw1TmNr50U3aK1Qdu8b6vopXxGstzan3AJXxVNR6piuKi5Nq";
const SANGFOR_CERT_SUFFIX: &str = "@~*&!()-";

/// Derive the request-signing key used by the portal and TCP tunnel from the
/// anti-MITM challenge block returned by `authConfig`.
pub fn sangfor_signature_key(
    device_pub_key_mod: &str,
    device_pub_key_exp: &str,
    challenge: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(device_pub_key_mod.as_bytes());
    h.update(device_pub_key_exp.as_bytes());
    h.update(SANGFOR_SIGNATURE_SALT.as_bytes());
    let first: [u8; 32] = h.finalize().into();
    let second_input = format!("{}{}", hex::encode_upper(first), challenge);
    let second: [u8; 32] = Sha256::digest(second_input.as_bytes()).into();
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = first[i] ^ second[i];
    }
    key
}

pub fn sangfor_certificate_digest(encoded_base64_cert: &str) -> String {
    hex::encode_upper(Sha256::digest(
        format!("{encoded_base64_cert}{SANGFOR_CERT_SUFFIX}").as_bytes(),
    ))
}

/// Verify the AES-CBC challenge block from `authConfig.antiMITMAttackData`.
pub fn verify_sangfor_challenge(
    device_pub_key_mod: &str,
    device_pub_key_exp: &str,
    challenge: &str,
    encrypted_challenge: &str,
) -> Result<()> {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
    type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

    let mut h = Sha256::new();
    h.update(device_pub_key_mod.as_bytes());
    h.update(device_pub_key_exp.as_bytes());
    h.update(SANGFOR_CHALLENGE_SALT.as_bytes());
    let material: [u8; 32] = h.finalize().into();
    let key: [u8; 16] = material[..16].try_into().expect("16-byte AES key");
    let iv: [u8; 16] = material[16..32].try_into().expect("16-byte AES IV");
    let enc = Aes128CbcEnc::new(&key.into(), &iv.into());
    let mut buf = vec![0u8; challenge.len() + 16];
    buf[..challenge.len()].copy_from_slice(challenge.as_bytes());
    let len = enc
        .encrypt_padded_mut::<Pkcs7>(&mut buf, challenge.len())
        .map_err(|_| Error::Protocol("anti-MITM challenge AES padding failed".into()))?
        .len();
    let actual = hex::encode_upper(&buf[..len]);
    if !actual.eq_ignore_ascii_case(encrypted_challenge) {
        return Err(Error::Protocol("anti-MITM challenge mismatch".into()));
    }
    Ok(())
}
