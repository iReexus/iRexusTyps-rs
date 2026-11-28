use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("aes-gcm authentication failed")]
pub struct AeadError;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyPair {
    #[serde(with = "crate::serde_b64")]
    pub private: [u8; 32],
    #[serde(with = "crate::serde_b64")]
    pub public: [u8; 32],
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("KeyPair").field("public", &self.public).finish_non_exhaustive()
    }
}

impl KeyPair {
    pub fn generate() -> Self {
        let mut private = [0u8; 32];
        OsRng.fill_bytes(&mut private);
        Self::from_private(private)
    }

    pub fn from_private(mut private: [u8; 32]) -> Self {
        private[0] &= 248;
        private[31] &= 127;
        private[31] |= 64;
        let public = MontgomeryPoint::mul_base_clamped(private).to_bytes();
        Self { private, public }
    }

    pub fn shared_key(&self, their_public: &[u8; 32]) -> [u8; 32] {
        MontgomeryPoint(*their_public).mul_clamped(self.private).to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let mut nonce = [0u8; 64];
        OsRng.fill_bytes(&mut nonce);
        xeddsa_sign(&self.private, message, &nonce)
    }
}

pub fn signal_public_key(public: &[u8; 32]) -> [u8; 33] {
    let mut prefixed = [0u8; 33];
    prefixed[0] = 5;
    prefixed[1..].copy_from_slice(public);
    prefixed
}

fn xeddsa_sign(private: &[u8; 32], message: &[u8], nonce: &[u8; 64]) -> [u8; 64] {
    let secret = Scalar::from_bytes_mod_order(*private);
    let public = (&secret * ED25519_BASEPOINT_TABLE).compress();
    let sign_bit = public.as_bytes()[31] & 0x80;

    let mut prefix = [0xffu8; 32];
    prefix[0] = 0xfe;
    let r = Scalar::from_hash(Sha512::new().chain_update(prefix).chain_update(private).chain_update(message).chain_update(nonce));
    let cap_r = (&r * ED25519_BASEPOINT_TABLE).compress();
    let h = Scalar::from_hash(Sha512::new().chain_update(cap_r.as_bytes()).chain_update(public.as_bytes()).chain_update(message));
    let s = h * secret + r;

    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(cap_r.as_bytes());
    signature[32..].copy_from_slice(s.as_bytes());
    signature[63] = (signature[63] & 0x7f) | sign_bit;
    signature
}

pub fn xeddsa_verify(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Ok(signature) = <&[u8; 64]>::try_from(signature) else {
        return false;
    };
    let Some(edwards) = MontgomeryPoint(*public).to_edwards((signature[63] & 0x80) >> 7) else {
        return false;
    };
    let mut s = [0u8; 32];
    s.copy_from_slice(&signature[32..]);
    s[31] &= 0x7f;
    if s[31] & 0xe0 != 0 {
        return false;
    }
    let h = Scalar::from_hash(
        Sha512::new()
            .chain_update(&signature[..32])
            .chain_update(edwards.compress().as_bytes())
            .chain_update(message),
    );
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&h, &-edwards, &Scalar::from_bytes_mod_order(s));
    check.compress().as_bytes() == &signature[..32]
}

pub fn aes_gcm_encrypt(key: &[u8; 32], iv: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    Aes256Gcm::new(key.into())
        .encrypt(Nonce::from_slice(iv), Payload { msg: plaintext, aad })
        .expect("aes-gcm encryption with valid key length cannot fail")
}

pub fn aes_gcm_decrypt(key: &[u8; 32], iv: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AeadError> {
    Aes256Gcm::new(key.into())
        .decrypt(Nonce::from_slice(iv), Payload { msg: ciphertext, aad })
        .map_err(|_| AeadError)
}

pub fn aes_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    cbc::Encryptor::<aes::Aes256>::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)
}

pub fn aes_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>, AeadError> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
    cbc::Decryptor::<aes::Aes256>::new(key.into(), iv.into()).decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| AeadError)
}

pub fn hkdf_sha256<const N: usize>(input: &[u8], salt: &[u8], info: &[u8]) -> [u8; N] {
    let mut output = [0u8; N];
    Hkdf::<Sha256>::new(Some(salt), input)
        .expand(info, &mut output)
        .expect("hkdf output length is within limits");
    output
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    parts.iter().fold(Sha256::new(), |hasher, part| hasher.chain_update(part)).finalize().into()
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

pub fn hmac_sha256_verify(key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(message);
    mac.verify_slice(tag).is_ok()
}

pub fn hmac_sha256_verify_truncated(key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(message);
    !tag.is_empty() && mac.verify_truncated_left(tag).is_ok()
}

pub fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xeddsa_roundtrip_and_tamper() {
        let pair = KeyPair::generate();
        let signature = pair.sign(b"hello");
        assert!(xeddsa_verify(&pair.public, b"hello", &signature));
        assert!(!xeddsa_verify(&pair.public, b"hellp", &signature));
        assert!(!xeddsa_verify(&KeyPair::generate().public, b"hello", &signature));
    }

    #[test]
    fn agreement_is_symmetric() {
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();
        assert_eq!(alice.shared_key(&bob.public), bob.shared_key(&alice.public));
    }
}
