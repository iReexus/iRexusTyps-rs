use prost::Message;

use crate::crypto::{self, AeadError, KeyPair};
use crate::proto::CertChain;
use crate::proto::cert_chain::noise_certificate::Details;
use crate::proto::handshake_message::ServerHello;

pub const NOISE_MODE: &[u8; 32] = b"Noise_XX_25519_AESGCM_SHA256\0\0\0\0";
pub const NOISE_WA_HEADER: [u8; 4] = [b'W', b'A', 6, 3];
pub const WA_CERT_PUBLIC_KEY: [u8; 32] = [
    0x14, 0x23, 0x75, 0x57, 0x4d, 0x0a, 0x58, 0x71, 0x66, 0xaa, 0xe7, 0x1e, 0xbe, 0x51, 0x64, 0x37, 0xc4, 0xa2, 0x8b, 0x73, 0xe3, 0x69,
    0x5c, 0x6c, 0xe1, 0xf7, 0xf9, 0x54, 0x5d, 0xa8, 0xee, 0x6b,
];
pub const WA_CERT_SERIAL: u32 = 0;
const MAX_FRAME_LENGTH: usize = (1 << 24) - 1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NoiseError {
    #[error(transparent)]
    Aead(#[from] AeadError),
    #[error("server hello is missing {0}")]
    MissingField(&'static str),
    #[error("invalid noise certificate: {0}")]
    InvalidCertificate(&'static str),
    #[error("frame of {0} bytes exceeds the 24-bit length limit")]
    FrameTooLarge(usize),
}

fn iv(counter: u32) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[8..].copy_from_slice(&counter.to_be_bytes());
    iv
}

#[derive(Clone)]
pub struct Handshake {
    hash: [u8; 32],
    salt: [u8; 32],
    key: [u8; 32],
    counter: u32,
}

impl Handshake {
    pub fn new(header: &[u8], ephemeral_public: &[u8; 32]) -> Self {
        let mut state = Self { hash: *NOISE_MODE, salt: *NOISE_MODE, key: *NOISE_MODE, counter: 0 };
        state.authenticate(header);
        state.authenticate(ephemeral_public);
        state
    }

    pub fn authenticate(&mut self, data: &[u8]) {
        self.hash = crypto::sha256(&[&self.hash, data]);
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let ciphertext = crypto::aes_gcm_encrypt(&self.key, &iv(self.counter), plaintext, &self.hash);
        self.counter += 1;
        self.authenticate(&ciphertext);
        ciphertext
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let plaintext = crypto::aes_gcm_decrypt(&self.key, &iv(self.counter), ciphertext, &self.hash)?;
        self.counter += 1;
        self.authenticate(ciphertext);
        Ok(plaintext)
    }

    pub fn mix_into_key(&mut self, data: &[u8]) {
        let derived: [u8; 64] = crypto::hkdf_sha256(data, &self.salt, b"");
        self.salt.copy_from_slice(&derived[..32]);
        self.key.copy_from_slice(&derived[32..]);
        self.counter = 0;
    }

    pub fn process_server_hello(
        &mut self,
        server_hello: &ServerHello,
        ephemeral: &KeyPair,
        noise_key: &KeyPair,
    ) -> Result<Vec<u8>, NoiseError> {
        let server_ephemeral: [u8; 32] = server_hello
            .ephemeral
            .as_deref()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(NoiseError::MissingField("ephemeral"))?;
        let server_static = server_hello.r#static.as_deref().ok_or(NoiseError::MissingField("static"))?;
        let payload = server_hello.payload.as_deref().ok_or(NoiseError::MissingField("payload"))?;

        self.authenticate(&server_ephemeral);
        self.mix_into_key(&ephemeral.shared_key(&server_ephemeral));
        let decrypted_static: [u8; 32] = self
            .decrypt(server_static)?
            .try_into()
            .map_err(|_| NoiseError::InvalidCertificate("server static key length"))?;
        self.mix_into_key(&ephemeral.shared_key(&decrypted_static));
        verify_certificate_chain(&self.decrypt(payload)?)?;

        let encrypted_noise_key = self.encrypt(&noise_key.public);
        self.mix_into_key(&noise_key.shared_key(&server_ephemeral));
        Ok(encrypted_noise_key)
    }

    pub fn finish(self) -> Transport {
        let derived: [u8; 64] = crypto::hkdf_sha256(b"", &self.salt, b"");
        let mut write_key = [0u8; 32];
        let mut read_key = [0u8; 32];
        write_key.copy_from_slice(&derived[..32]);
        read_key.copy_from_slice(&derived[32..]);
        Transport { write_key, read_key, write_counter: 0, read_counter: 0 }
    }
}

fn verify_certificate_chain(encoded: &[u8]) -> Result<(), NoiseError> {
    let chain = CertChain::decode(encoded).map_err(|_| NoiseError::InvalidCertificate("chain encoding"))?;
    let leaf = chain.leaf.ok_or(NoiseError::InvalidCertificate("missing leaf"))?;
    let intermediate = chain.intermediate.ok_or(NoiseError::InvalidCertificate("missing intermediate"))?;
    let (Some(leaf_details), Some(leaf_signature)) = (leaf.details, leaf.signature) else {
        return Err(NoiseError::InvalidCertificate("incomplete leaf"));
    };
    let (Some(intermediate_details), Some(intermediate_signature)) = (intermediate.details, intermediate.signature) else {
        return Err(NoiseError::InvalidCertificate("incomplete intermediate"));
    };
    let details = Details::decode(intermediate_details.as_slice()).map_err(|_| NoiseError::InvalidCertificate("details encoding"))?;
    let intermediate_key: [u8; 32] = details
        .key
        .as_deref()
        .and_then(|key| key.try_into().ok())
        .ok_or(NoiseError::InvalidCertificate("intermediate key"))?;

    if !crypto::xeddsa_verify(&intermediate_key, &leaf_details, &leaf_signature) {
        return Err(NoiseError::InvalidCertificate("leaf signature"));
    }
    if !crypto::xeddsa_verify(&WA_CERT_PUBLIC_KEY, &intermediate_details, &intermediate_signature) {
        return Err(NoiseError::InvalidCertificate("intermediate signature"));
    }
    if details.issuer_serial.unwrap_or_default() != WA_CERT_SERIAL {
        return Err(NoiseError::InvalidCertificate("issuer serial"));
    }
    Ok(())
}

pub struct Transport {
    write_key: [u8; 32],
    read_key: [u8; 32],
    write_counter: u32,
    read_counter: u32,
}

impl Transport {
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let ciphertext = crypto::aes_gcm_encrypt(&self.write_key, &iv(self.write_counter), plaintext, b"");
        self.write_counter = self.write_counter.wrapping_add(1);
        ciphertext
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let plaintext = crypto::aes_gcm_decrypt(&self.read_key, &iv(self.read_counter), ciphertext, b"")?;
        self.read_counter = self.read_counter.wrapping_add(1);
        Ok(plaintext)
    }
}

pub struct FrameCodec {
    intro: Option<Vec<u8>>,
    inbound: Vec<u8>,
}

impl FrameCodec {
    pub fn new(routing_info: Option<&[u8]>) -> Self {
        let intro = match routing_info {
            Some(routing) => {
                let length = routing.len();
                let mut intro = vec![b'E', b'D', 0, 1, (length >> 16) as u8, (length >> 8) as u8, length as u8];
                intro.extend_from_slice(routing);
                intro.extend_from_slice(&NOISE_WA_HEADER);
                intro
            }
            None => NOISE_WA_HEADER.to_vec(),
        };
        Self { intro: Some(intro), inbound: Vec::new() }
    }

    pub fn encode(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if payload.len() > MAX_FRAME_LENGTH {
            return Err(NoiseError::FrameTooLarge(payload.len()));
        }
        let mut frame = self.intro.take().unwrap_or_default();
        let length = payload.len();
        frame.extend_from_slice(&[(length >> 16) as u8, (length >> 8) as u8, length as u8]);
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    pub fn push(&mut self, data: &[u8]) {
        self.inbound.extend_from_slice(data);
    }

    pub fn next_frame(&mut self) -> Option<Vec<u8>> {
        let header = self.inbound.get(..3)?;
        let length = (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
        if self.inbound.len() < length + 3 {
            return None;
        }
        let frame = self.inbound[3..length + 3].to_vec();
        self.inbound.drain(..length + 3);
        Some(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_codec_splits_partial_and_joined_frames() {
        let mut sender = FrameCodec::new(None);
        let first = sender.encode(b"abc").unwrap();
        let second = sender.encode(b"de").unwrap();
        assert_eq!(&first[..4], &NOISE_WA_HEADER);

        let mut receiver = FrameCodec::new(None);
        receiver.push(&first[4..6]);
        assert_eq!(receiver.next_frame(), None);
        receiver.push(&first[6..]);
        receiver.push(&second);
        assert_eq!(receiver.next_frame().as_deref(), Some(&b"abc"[..]));
        assert_eq!(receiver.next_frame().as_deref(), Some(&b"de"[..]));
        assert_eq!(receiver.next_frame(), None);
    }

    #[test]
    fn handshake_decrypts_its_own_ciphertext() {
        let key = KeyPair::generate();
        let mut writer = Handshake::new(&NOISE_WA_HEADER, &key.public);
        writer.mix_into_key(b"shared");
        let mut reader = writer.clone();
        let ciphertext = writer.encrypt(b"payload");
        assert_eq!(reader.decrypt(&ciphertext).unwrap(), b"payload");
        assert!(reader.decrypt(&ciphertext).is_err());
    }
}
