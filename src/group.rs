use prost::Message as _;
use serde::{Deserialize, Serialize};

use crate::crypto::{self, KeyPair};
use crate::proto::{SenderKeyDistributionMessage, SenderKeyMessage};
use crate::signal::{self, SignalError};

const VERSION_BYTE: u8 = (3 << 4) | 3;
const SIGNATURE_LENGTH: usize = 64;
const MAX_STATES: usize = 5;
const MAX_MESSAGE_KEYS: usize = 2000;
const MAX_FUTURE_MESSAGES: u32 = 2000;

type Key = [u8; 32];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SenderKeyRecord {
    states: Vec<SenderKeyState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SenderKeyState {
    key_id: u32,
    iteration: u32,
    chain_key: Key,
    signing_public: Key,
    signing_private: Option<Key>,
    message_keys: Vec<(u32, Key)>,
}

pub fn sender_key_name(group: &str, author: &str) -> Option<String> {
    let address = signal::address(author)?;
    let (user, device) = address.rsplit_once('.')?;
    Some(format!("{group}::{user}::{device}"))
}

struct MessageKey {
    cipher: Key,
    iv: [u8; 16],
}

impl MessageKey {
    fn derive(seed: &Key) -> Self {
        let material = crypto::hkdf_sha256::<64>(seed, &[0; 32], b"WhisperGroup");
        let mut cipher = [0u8; 32];
        cipher[..16].copy_from_slice(&material[16..32]);
        cipher[16..].copy_from_slice(&material[32..48]);
        Self { cipher, iv: material[..16].try_into().expect("derived material holds the iv") }
    }
}

impl SenderKeyState {
    fn message_key(&mut self, iteration: u32) -> Result<MessageKey, SignalError> {
        if self.iteration > iteration {
            let position =
                self.message_keys.iter().position(|(id, _)| *id == iteration).ok_or(SignalError::DuplicateMessage)?;
            return Ok(MessageKey::derive(&self.message_keys.remove(position).1));
        }
        if iteration - self.iteration > MAX_FUTURE_MESSAGES {
            return Err(SignalError::TooFarInFuture);
        }
        while self.iteration < iteration {
            self.message_keys.push((self.iteration, crypto::hmac_sha256(&self.chain_key, &[1])));
            if self.message_keys.len() > MAX_MESSAGE_KEYS {
                self.message_keys.remove(0);
            }
            self.advance();
        }
        let seed = crypto::hmac_sha256(&self.chain_key, &[1]);
        self.advance();
        Ok(MessageKey::derive(&seed))
    }

    fn advance(&mut self) {
        self.chain_key = crypto::hmac_sha256(&self.chain_key, &[2]);
        self.iteration += 1;
    }
}

impl SenderKeyRecord {
    pub fn process_distribution(&mut self, serialized: &[u8]) -> Result<(), SignalError> {
        let (_, body) = serialized.split_first().ok_or(SignalError::TooShort)?;
        let message = SenderKeyDistributionMessage::decode(body)?;
        self.states.push(SenderKeyState {
            key_id: message.id.unwrap_or_default(),
            iteration: message.iteration.unwrap_or_default(),
            chain_key: message.chain_key.as_deref().unwrap_or_default().try_into().map_err(|_| SignalError::InvalidKey)?,
            signing_public: signal::raw_key(message.signing_key.as_deref().unwrap_or_default())?,
            signing_private: None,
            message_keys: Vec::new(),
        });
        if self.states.len() > MAX_STATES {
            self.states.remove(0);
        }
        Ok(())
    }

    pub fn decrypt(&mut self, serialized: &[u8]) -> Result<Vec<u8>, SignalError> {
        if serialized.len() <= 1 + SIGNATURE_LENGTH {
            return Err(SignalError::TooShort);
        }
        let (signed, signature) = serialized.split_at(serialized.len() - SIGNATURE_LENGTH);
        let message = SenderKeyMessage::decode(&signed[1..])?;
        let key_id = message.id.unwrap_or_default();
        let mut state = self.states.iter().find(|state| state.key_id == key_id).cloned().ok_or(SignalError::NoSession)?;
        if !crypto::xeddsa_verify(&state.signing_public, signed, signature) {
            return Err(SignalError::InvalidSignature);
        }
        let key = state.message_key(message.iteration.unwrap_or_default())?;
        let plaintext = crypto::aes_cbc_decrypt(&key.cipher, &key.iv, message.ciphertext.as_deref().unwrap_or_default())
            .map_err(|_| SignalError::Decrypt)?;
        if let Some(slot) = self.states.iter_mut().find(|existing| existing.key_id == key_id) {
            *slot = state;
        }
        Ok(plaintext)
    }

    pub fn distribution_message(&mut self) -> Vec<u8> {
        if self.states.is_empty() {
            let signing = KeyPair::generate();
            let key_id = u32::from_be_bytes(crypto::random_bytes()) & 0x7fff_ffff;
            self.states = vec![SenderKeyState {
                key_id,
                iteration: 0,
                chain_key: crypto::random_bytes(),
                signing_public: signing.public,
                signing_private: Some(signing.private),
                message_keys: Vec::new(),
            }];
        }
        let state = self.states.last().expect("record holds a state");
        let message = SenderKeyDistributionMessage {
            id: Some(state.key_id),
            iteration: Some(state.iteration),
            chain_key: Some(state.chain_key.to_vec()),
            signing_key: Some(crypto::signal_public_key(&state.signing_public).to_vec()),
        };
        [&[VERSION_BYTE][..], &message.encode_to_vec()].concat()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SignalError> {
        let state = self.states.last_mut().ok_or(SignalError::NoSession)?;
        let signing = KeyPair::from_private(state.signing_private.ok_or(SignalError::NoSession)?);
        let iteration = state.iteration;
        let key = state.message_key(iteration)?;
        let body = SenderKeyMessage {
            id: Some(state.key_id),
            iteration: Some(iteration),
            ciphertext: Some(crypto::aes_cbc_encrypt(&key.cipher, &key.iv, plaintext)),
        }
        .encode_to_vec();
        let signed = [&[VERSION_BYTE][..], &body].concat();
        let signature = signing.sign(&signed);
        Ok([signed, signature.to_vec()].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_key_roundtrip_out_of_order_and_tamper() {
        let mut sender = SenderKeyRecord::default();
        let distribution = sender.distribution_message();
        let mut receiver = SenderKeyRecord::default();
        receiver.process_distribution(&distribution).unwrap();
        let messages: Vec<Vec<u8>> = (0..4).map(|index| sender.encrypt(format!("m{index}").as_bytes()).unwrap()).collect();
        assert_eq!(receiver.decrypt(&messages[2]).unwrap(), b"m2");
        assert_eq!(receiver.decrypt(&messages[0]).unwrap(), b"m0");
        assert!(matches!(receiver.decrypt(&messages[0]), Err(SignalError::DuplicateMessage)));
        let mut tampered = messages[3].clone();
        tampered[5] ^= 1;
        assert!(receiver.decrypt(&tampered).is_err());
        assert_eq!(receiver.decrypt(&messages[3]).unwrap(), b"m3");
        assert_eq!(receiver.decrypt(&messages[1]).unwrap(), b"m1");
        assert_eq!(sender.distribution_message(), {
            let mut again = sender.clone();
            again.distribution_message()
        });
    }

    #[test]
    fn sender_key_names_follow_baileys() {
        assert_eq!(sender_key_name("1203@g.us", "111:5@lid").as_deref(), Some("1203@g.us::111_1::5"));
        assert_eq!(sender_key_name("1203@g.us", "6281@s.whatsapp.net").as_deref(), Some("1203@g.us::6281::0"));
    }
}
