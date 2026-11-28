use aes::cipher::{KeyIvInit, StreamCipher};
use sha2::Sha256;

use crate::crypto::{self, KeyPair};

const CROCKFORD: &[u8; 32] = b"123456789ABCDEFGHJKLMNPQRSTVWXYZ";
const PBKDF2_ITERATIONS: u32 = 2 << 16;

#[derive(Debug, thiserror::Error)]
pub enum PairingCodeError {
    #[error("pairing code payload is too short")]
    TooShort,
    #[error("phone number must contain 8 to 15 digits")]
    InvalidPhoneNumber,
}

#[derive(Debug, Clone)]
pub struct PairingCodeState {
    pub code: String,
    pub phone_jid: String,
    pub ephemeral: KeyPair,
}

pub fn crockford(bytes: &[u8]) -> String {
    let mut value: u32 = 0;
    let mut bits = 0;
    let mut out = String::new();
    for byte in bytes {
        value = (value << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            out.push(char::from(CROCKFORD[((value >> (bits - 5)) & 31) as usize]));
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(char::from(CROCKFORD[((value << (5 - bits)) & 31) as usize]));
    }
    out
}

pub fn phone_jid(phone_number: &str) -> Result<String, PairingCodeError> {
    let digits: String = phone_number.chars().filter(char::is_ascii_digit).collect();
    if !(8..=15).contains(&digits.len()) {
        return Err(PairingCodeError::InvalidPhoneNumber);
    }
    Ok(format!("{digits}@s.whatsapp.net"))
}

pub fn new_state(phone_number: &str) -> Result<PairingCodeState, PairingCodeError> {
    Ok(PairingCodeState { code: crockford(&crypto::random_bytes::<5>()), phone_jid: phone_jid(phone_number)?, ephemeral: KeyPair::generate() })
}

pub fn derive_key(code: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(code.as_bytes(), salt, PBKDF2_ITERATIONS, &mut key);
    key
}

fn aes_ctr(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut output = data.to_vec();
    ctr::Ctr128BE::<aes::Aes256>::new(key.into(), iv.into()).apply_keystream(&mut output);
    output
}

pub fn wrap_ephemeral(state: &PairingCodeState) -> Vec<u8> {
    let salt = crypto::random_bytes::<32>();
    let iv = crypto::random_bytes::<16>();
    let key = derive_key(&state.code, &salt);
    [&salt[..], &iv, &aes_ctr(&key, &iv, &state.ephemeral.public)].concat()
}

pub struct CompanionFinish {
    pub wrapped_key_bundle: Vec<u8>,
    pub adv_secret: [u8; 32],
}

pub fn companion_finish(
    state: &PairingCodeState,
    identity: &KeyPair,
    primary_identity: &[u8; 32],
    wrapped_primary_ephemeral: &[u8],
) -> Result<CompanionFinish, PairingCodeError> {
    if wrapped_primary_ephemeral.len() < 80 {
        return Err(PairingCodeError::TooShort);
    }
    let salt = &wrapped_primary_ephemeral[..32];
    let iv: [u8; 16] = wrapped_primary_ephemeral[32..48].try_into().expect("iv slice is 16 bytes");
    let primary_ephemeral: [u8; 32] =
        aes_ctr(&derive_key(&state.code, salt), &iv, &wrapped_primary_ephemeral[48..80]).try_into().expect("payload is 32 bytes");
    let companion_shared = state.ephemeral.shared_key(&primary_ephemeral);
    let random = crypto::random_bytes::<32>();
    let bundle_salt = crypto::random_bytes::<32>();
    let bundle_key = crypto::hkdf_sha256::<32>(&companion_shared, &bundle_salt, b"link_code_pairing_key_bundle_encryption_key");
    let bundle_iv = crypto::random_bytes::<12>();
    let payload = [&identity.public[..], primary_identity, &random].concat();
    let encrypted = crypto::aes_gcm_encrypt(&bundle_key, &bundle_iv, &payload, &[]);
    let identity_shared = identity.shared_key(primary_identity);
    let adv_secret = crypto::hkdf_sha256::<32>(&[&companion_shared[..], &identity_shared, &random].concat(), &[], b"adv_secret");
    Ok(CompanionFinish { wrapped_key_bundle: [&bundle_salt[..], &bundle_iv, &encrypted].concat(), adv_secret })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_baileys_crockford_pbkdf2_and_ctr() {
        assert_eq!(crockford(&[0x00, 0x11, 0x22, 0x33, 0x44]), "119K5DT5");
        assert_eq!(crockford(&[0xff; 5]), "ZZZZZZZZ");
        let salt: Vec<u8> = (0..32).collect();
        assert_eq!(hex::encode(derive_key("ABCD1234", &salt)), "b04d4d0e43ffa6d1a3b2226d4ee58ba2900a470c09bcf39fb5257512a55c08bc");
        assert_eq!(
            hex::encode(aes_ctr(&[1; 32], &[2; 16], &[7; 32])),
            "65a915f423b8ed0fd2f172b214056cb8a2aad753983e8e6a4c2f49cff3a1b571"
        );
    }

    #[test]
    fn companion_finish_roundtrips_with_simulated_primary() {
        let state = new_state("+62 812-0000-0000").unwrap();
        assert_eq!(state.phone_jid, "6281200000000@s.whatsapp.net");
        assert_eq!(state.code.len(), 8);
        let primary_ephemeral = KeyPair::generate();
        let primary_identity = KeyPair::generate();
        let salt = crypto::random_bytes::<32>();
        let iv = crypto::random_bytes::<16>();
        let wrapped = [&salt[..], &iv, &aes_ctr(&derive_key(&state.code, &salt), &iv, &primary_ephemeral.public)].concat();
        let identity = KeyPair::generate();
        let finish = companion_finish(&state, &identity, &primary_identity.public, &wrapped).unwrap();

        let wrapped_companion = wrap_ephemeral(&state);
        let (salt, rest) = wrapped_companion.split_at(32);
        let companion_ephemeral = aes_ctr(&derive_key(&state.code, salt), rest[..16].try_into().unwrap(), &rest[16..]);
        assert_eq!(companion_ephemeral, state.ephemeral.public);
        let shared = primary_ephemeral.shared_key(&state.ephemeral.public);
        let bundle = &finish.wrapped_key_bundle;
        let key = crypto::hkdf_sha256::<32>(&shared, &bundle[..32], b"link_code_pairing_key_bundle_encryption_key");
        let payload = crypto::aes_gcm_decrypt(&key, bundle[32..44].try_into().unwrap(), &bundle[44..], &[]).unwrap();
        assert_eq!(&payload[..32], &identity.public);
        assert_eq!(&payload[32..64], &primary_identity.public);
        let identity_shared = primary_identity.shared_key(&identity.public);
        let expected = crypto::hkdf_sha256::<32>(&[&shared[..], &identity_shared, &payload[64..]].concat(), &[], b"adv_secret");
        assert_eq!(finish.adv_secret, expected);
        assert!(companion_finish(&state, &identity, &primary_identity.public, &wrapped[..40]).is_err());
    }
}
