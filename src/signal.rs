use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;
use serde::{Deserialize, Serialize};

use crate::binary::jid;
use crate::crypto::{self, KeyPair};

const VERSION_BYTE: u8 = (3 << 4) | 3;
const MAC_LENGTH: usize = 8;
const MAX_FUTURE_MESSAGES: i64 = 2000;
const MAX_SESSIONS: usize = 40;

type Key = [u8; 32];

#[derive(Debug, thiserror::Error)]
pub enum SignalError {
    #[error("unsupported message version")]
    Version,
    #[error("message is too short")]
    TooShort,
    #[error("protobuf: {0}")]
    Proto(#[from] prost::DecodeError),
    #[error("invalid public key")]
    InvalidKey,
    #[error("no session")]
    NoSession,
    #[error("pre-key {0} not found")]
    MissingPreKey(u32),
    #[error("message key already used or never created")]
    DuplicateMessage,
    #[error("message is more than 2000 messages into the future")]
    TooFarInFuture,
    #[error("chain closed")]
    ChainClosed,
    #[error("chain used in the wrong direction")]
    WrongChain,
    #[error("chain already exists")]
    ChainExists,
    #[error("bad mac")]
    BadMac,
    #[error("ciphertext padding is invalid")]
    Decrypt,
    #[error("signed pre-key signature is invalid")]
    InvalidSignature,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct WhisperMessage {
    #[prost(bytes = "vec", optional, tag = "1")]
    ephemeral_key: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "2")]
    counter: Option<u32>,
    #[prost(uint32, optional, tag = "3")]
    previous_counter: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "4")]
    ciphertext: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct PreKeyWhisperMessage {
    #[prost(uint32, optional, tag = "1")]
    pre_key_id: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    base_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    identity_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "4")]
    message: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "5")]
    registration_id: Option<u32>,
    #[prost(uint32, optional, tag = "6")]
    signed_pre_key_id: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionRecord {
    sessions: Vec<Session>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Session {
    registration_id: u32,
    root_key: Key,
    ratchet_key: KeyPair,
    last_remote_ratchet_key: Key,
    previous_counter: i64,
    remote_identity: Key,
    base_key: Key,
    base_key_ours: bool,
    closed: Option<u64>,
    used: u64,
    chains: Vec<Chain>,
    pending_pre_key: Option<PendingPreKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Chain {
    ratchet_key: Key,
    sending: bool,
    counter: i64,
    key: Option<Key>,
    message_keys: Vec<(u32, Key)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingPreKey {
    signed_pre_key_id: u32,
    pre_key_id: Option<u32>,
    base_key: Key,
}

pub struct LocalIdentity<'a> {
    pub identity: &'a KeyPair,
    pub registration_id: u32,
    pub signed_pre_key: &'a KeyPair,
}

#[derive(Debug, Clone)]
pub struct PreKeyBundle {
    pub registration_id: u32,
    pub identity_key: Key,
    pub signed_pre_key_id: u32,
    pub signed_pre_key: Key,
    pub signed_pre_key_signature: Vec<u8>,
    pub pre_key: Option<(u32, Key)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ciphertext {
    PreKey(Vec<u8>),
    Whisper(Vec<u8>),
}

impl Ciphertext {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::PreKey(_) => "pkmsg",
            Self::Whisper(_) => "msg",
        }
    }

    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::PreKey(bytes) | Self::Whisper(bytes) => bytes,
        }
    }
}

#[derive(Debug)]
pub struct Decrypted {
    pub plaintext: Vec<u8>,
    pub consumed_pre_key: Option<u32>,
    pub remote_identity: Key,
}

pub fn address(jid: &str) -> Option<String> {
    let parts = jid::parse(jid)?;
    if parts.user.is_empty() {
        return None;
    }
    let user = match parts.domain_type {
        jid::DOMAIN_WHATSAPP => parts.user.to_owned(),
        domain => format!("{}_{domain}", parts.user),
    };
    Some(format!("{user}.{}", parts.device.unwrap_or(0)))
}

pub fn raw_key(bytes: &[u8]) -> Result<Key, SignalError> {
    match bytes {
        [5, rest @ ..] if rest.len() == 32 => rest.try_into().map_err(|_| SignalError::InvalidKey),
        raw => raw.try_into().map_err(|_| SignalError::InvalidKey),
    }
}

pub fn pre_key_id(data: &[u8]) -> Result<Option<u32>, SignalError> {
    Ok(parse_pre_key_message(data)?.pre_key_id)
}

pub fn pre_key_message_identity(data: &[u8]) -> Result<Key, SignalError> {
    raw_key(parse_pre_key_message(data)?.identity_key.as_deref().unwrap_or_default())
}

fn parse_pre_key_message(data: &[u8]) -> Result<PreKeyWhisperMessage, SignalError> {
    let (&version, body) = data.split_first().ok_or(SignalError::TooShort)?;
    check_version(version)?;
    Ok(PreKeyWhisperMessage::decode(body)?)
}

fn check_version(byte: u8) -> Result<(), SignalError> {
    if (byte & 0x0f) > 3 || (byte >> 4) < 3 { Err(SignalError::Version) } else { Ok(()) }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

fn derive(input: &[u8], salt: &Key, info: &[u8]) -> [u8; 96] {
    crypto::hkdf_sha256::<96>(input, salt, info)
}

fn split_key(material: &[u8], offset: usize) -> Key {
    material[offset..offset + 32].try_into().expect("derived material holds three keys")
}

impl Chain {
    fn new(ratchet_key: Key, sending: bool, key: Key) -> Self {
        Self { ratchet_key, sending, counter: -1, key: Some(key), message_keys: Vec::new() }
    }

    fn fill(&mut self, counter: i64) -> Result<(), SignalError> {
        if self.counter >= counter {
            return Ok(());
        }
        if counter - self.counter > MAX_FUTURE_MESSAGES {
            return Err(SignalError::TooFarInFuture);
        }
        let mut key = self.key.ok_or(SignalError::ChainClosed)?;
        while self.counter < counter {
            let next = self.counter + 1;
            let id = u32::try_from(next).map_err(|_| SignalError::TooFarInFuture)?;
            self.message_keys.push((id, crypto::hmac_sha256(&key, &[1])));
            key = crypto::hmac_sha256(&key, &[2]);
            self.counter = next;
        }
        self.key = Some(key);
        Ok(())
    }

    fn take(&mut self, counter: u32) -> Option<Key> {
        let position = self.message_keys.iter().position(|(id, _)| *id == counter)?;
        Some(self.message_keys.swap_remove(position).1)
    }
}

struct MessageKeys {
    cipher: Key,
    mac: Key,
    iv: [u8; 16],
}

impl MessageKeys {
    fn derive(message_key: &Key) -> Self {
        let material = derive(message_key, &[0; 32], b"WhisperMessageKeys");
        Self {
            cipher: split_key(&material, 0),
            mac: split_key(&material, 32),
            iv: material[64..80].try_into().expect("derived material holds the iv"),
        }
    }

    fn mac(&self, sender_identity: &Key, receiver_identity: &Key, body: &[u8]) -> [u8; 32] {
        let input = [
            &crypto::signal_public_key(sender_identity)[..],
            &crypto::signal_public_key(receiver_identity),
            &[VERSION_BYTE],
            body,
        ]
        .concat();
        crypto::hmac_sha256(&self.mac, &input)
    }
}

impl Session {
    fn root(registration_id: u32, secret: &[u8], ratchet_key: KeyPair, remote: Key, remote_identity: Key, base_key: Key, ours: bool) -> Self {
        let master = derive(secret, &[0; 32], b"WhisperText");
        let now = now_ms();
        Self {
            registration_id,
            root_key: split_key(&master, 0),
            ratchet_key,
            last_remote_ratchet_key: remote,
            previous_counter: 0,
            remote_identity,
            base_key,
            base_key_ours: ours,
            closed: None,
            used: now,
            chains: Vec::new(),
            pending_pre_key: None,
        }
    }

    fn outgoing(identity: &KeyPair, base: &KeyPair, bundle: &PreKeyBundle) -> Result<Self, SignalError> {
        let mut secret = vec![0xff; 32];
        secret.extend(identity.shared_key(&bundle.signed_pre_key));
        secret.extend(base.shared_key(&bundle.identity_key));
        secret.extend(base.shared_key(&bundle.signed_pre_key));
        if let Some((_, pre_key)) = &bundle.pre_key {
            secret.extend(base.shared_key(pre_key));
        }
        let mut session = Self::root(
            bundle.registration_id,
            &secret,
            KeyPair::generate(),
            bundle.signed_pre_key,
            bundle.identity_key,
            base.public,
            true,
        );
        session.calculate_ratchet(&bundle.signed_pre_key, true)?;
        Ok(session)
    }

    fn incoming(
        identity: &KeyPair,
        signed_pre_key: &KeyPair,
        pre_key: Option<&KeyPair>,
        remote_identity: Key,
        remote_base: Key,
        registration_id: u32,
    ) -> Self {
        let mut secret = vec![0xff; 32];
        secret.extend(signed_pre_key.shared_key(&remote_identity));
        secret.extend(identity.shared_key(&remote_base));
        secret.extend(signed_pre_key.shared_key(&remote_base));
        if let Some(pre_key) = pre_key {
            secret.extend(pre_key.shared_key(&remote_base));
        }
        Self::root(registration_id, &secret, signed_pre_key.clone(), remote_base, remote_identity, remote_base, false)
    }

    fn chain_index(&self, ratchet_key: &Key) -> Option<usize> {
        self.chains.iter().position(|chain| chain.ratchet_key == *ratchet_key)
    }

    fn calculate_ratchet(&mut self, remote: &Key, sending: bool) -> Result<(), SignalError> {
        let shared = self.ratchet_key.shared_key(remote);
        let master = derive(&shared, &self.root_key, b"WhisperRatchet");
        let chain_key = if sending { self.ratchet_key.public } else { *remote };
        if self.chain_index(&chain_key).is_some() {
            return Err(SignalError::ChainExists);
        }
        self.chains.push(Chain::new(chain_key, sending, split_key(&master, 32)));
        self.root_key = split_key(&master, 0);
        Ok(())
    }

    fn maybe_step_ratchet(&mut self, remote: &Key, previous_counter: u32) -> Result<(), SignalError> {
        if self.chain_index(remote).is_some() {
            return Ok(());
        }
        if let Some(index) = self.chain_index(&self.last_remote_ratchet_key) {
            let previous = &mut self.chains[index];
            previous.fill(i64::from(previous_counter))?;
            previous.key = None;
        }
        self.calculate_ratchet(remote, false)?;
        if let Some(index) = self.chain_index(&self.ratchet_key.public) {
            self.previous_counter = self.chains.remove(index).counter;
        }
        self.ratchet_key = KeyPair::generate();
        self.calculate_ratchet(remote, true)?;
        self.last_remote_ratchet_key = *remote;
        Ok(())
    }

    fn decrypt(&mut self, data: &[u8], local_identity: &Key) -> Result<Vec<u8>, SignalError> {
        if data.len() <= 1 + MAC_LENGTH {
            return Err(SignalError::TooShort);
        }
        check_version(data[0])?;
        let (body, mac) = data[1..].split_at(data.len() - 1 - MAC_LENGTH);
        let message = WhisperMessage::decode(body)?;
        let remote = raw_key(message.ephemeral_key.as_deref().unwrap_or_default())?;
        let counter = message.counter.unwrap_or_default();
        self.maybe_step_ratchet(&remote, message.previous_counter.unwrap_or_default())?;
        let index = self.chain_index(&remote).ok_or(SignalError::NoSession)?;
        let chain = &mut self.chains[index];
        if chain.sending {
            return Err(SignalError::WrongChain);
        }
        chain.fill(i64::from(counter))?;
        let message_key = chain.take(counter).ok_or(SignalError::DuplicateMessage)?;
        let keys = MessageKeys::derive(&message_key);
        if !constant_time_eq(&keys.mac(&self.remote_identity, local_identity, body)[..MAC_LENGTH], mac) {
            return Err(SignalError::BadMac);
        }
        let plaintext = crypto::aes_cbc_decrypt(&keys.cipher, &keys.iv, message.ciphertext.as_deref().unwrap_or_default())
            .map_err(|_| SignalError::Decrypt)?;
        self.pending_pre_key = None;
        Ok(plaintext)
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.iter().zip(right).fold(0u8, |difference, (a, b)| difference | (a ^ b)) == 0
}

impl SessionRecord {
    pub fn has_open_session(&self) -> bool {
        self.sessions.iter().any(|session| session.closed.is_none())
    }

    pub fn remote_identity(&self) -> Option<Key> {
        self.sessions.iter().find(|session| session.closed.is_none()).map(|session| session.remote_identity)
    }

    fn close_open_session(&mut self) {
        let now = now_ms();
        for session in self.sessions.iter_mut().filter(|session| session.closed.is_none()) {
            session.closed = Some(now);
        }
    }

    fn insert(&mut self, session: Session) {
        match self.sessions.iter_mut().find(|existing| existing.base_key == session.base_key) {
            Some(existing) => *existing = session,
            None => self.sessions.push(session),
        }
    }

    fn prune(&mut self) {
        while self.sessions.len() > MAX_SESSIONS {
            let oldest = self
                .sessions
                .iter()
                .enumerate()
                .filter_map(|(index, session)| session.closed.map(|closed| (index, closed)))
                .min_by_key(|(_, closed)| *closed);
            match oldest {
                Some((index, _)) => {
                    self.sessions.remove(index);
                }
                None => break,
            }
        }
    }

    pub fn init_outgoing(&mut self, bundle: &PreKeyBundle, local: &LocalIdentity) -> Result<(), SignalError> {
        let signed = crypto::signal_public_key(&bundle.signed_pre_key);
        if !crypto::xeddsa_verify(&bundle.identity_key, &signed, &bundle.signed_pre_key_signature) {
            return Err(SignalError::InvalidSignature);
        }
        let base = KeyPair::generate();
        let mut session = Session::outgoing(local.identity, &base, bundle)?;
        session.pending_pre_key = Some(PendingPreKey {
            signed_pre_key_id: bundle.signed_pre_key_id,
            pre_key_id: bundle.pre_key.as_ref().map(|(id, _)| *id),
            base_key: base.public,
        });
        self.close_open_session();
        self.insert(session);
        Ok(())
    }

    pub fn decrypt_pre_key_message(
        &mut self,
        data: &[u8],
        local: &LocalIdentity,
        pre_key: Option<&KeyPair>,
    ) -> Result<Decrypted, SignalError> {
        let message = parse_pre_key_message(data)?;
        let base = raw_key(message.base_key.as_deref().unwrap_or_default())?;
        let remote_identity = raw_key(message.identity_key.as_deref().unwrap_or_default())?;
        let mut candidate = self.clone();
        let mut consumed_pre_key = None;
        let existing = candidate.sessions.iter().position(|session| session.base_key == base && !session.base_key_ours);
        let index = match existing {
            Some(index) => index,
            None => {
                let pre_key = match message.pre_key_id {
                    Some(id) => Some(pre_key.ok_or(SignalError::MissingPreKey(id))?),
                    None => None,
                };
                candidate.close_open_session();
                candidate.insert(Session::incoming(
                    local.identity,
                    local.signed_pre_key,
                    pre_key,
                    remote_identity,
                    base,
                    message.registration_id.unwrap_or_default(),
                ));
                consumed_pre_key = message.pre_key_id;
                candidate.sessions.iter().position(|session| session.base_key == base).ok_or(SignalError::NoSession)?
            }
        };
        let plaintext =
            candidate.sessions[index].decrypt(message.message.as_deref().unwrap_or_default(), &local.identity.public)?;
        candidate.prune();
        *self = candidate;
        Ok(Decrypted { plaintext, consumed_pre_key, remote_identity })
    }

    pub fn decrypt_message(&mut self, data: &[u8], local: &LocalIdentity) -> Result<Decrypted, SignalError> {
        let mut order: Vec<usize> = (0..self.sessions.len()).collect();
        order.sort_by_key(|index| std::cmp::Reverse(self.sessions[*index].used));
        let mut first_error = None;
        for index in order {
            let mut session = self.sessions[index].clone();
            match session.decrypt(data, &local.identity.public) {
                Ok(plaintext) => {
                    session.used = now_ms();
                    let remote_identity = session.remote_identity;
                    self.sessions[index] = session;
                    self.prune();
                    return Ok(Decrypted { plaintext, consumed_pre_key: None, remote_identity });
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        Err(first_error.unwrap_or(SignalError::NoSession))
    }

    pub fn encrypt(&mut self, plaintext: &[u8], local: &LocalIdentity) -> Result<Ciphertext, SignalError> {
        let session = self.sessions.iter_mut().find(|session| session.closed.is_none()).ok_or(SignalError::NoSession)?;
        let index = session.chain_index(&session.ratchet_key.public).ok_or(SignalError::NoSession)?;
        let chain = &mut session.chains[index];
        if !chain.sending {
            return Err(SignalError::WrongChain);
        }
        let counter = chain.counter + 1;
        chain.fill(counter)?;
        let counter = u32::try_from(counter).map_err(|_| SignalError::TooFarInFuture)?;
        let message_key = chain.take(counter).ok_or(SignalError::DuplicateMessage)?;
        let keys = MessageKeys::derive(&message_key);
        let body = WhisperMessage {
            ephemeral_key: Some(crypto::signal_public_key(&session.ratchet_key.public).to_vec()),
            counter: Some(counter),
            previous_counter: Some(session.previous_counter as u32),
            ciphertext: Some(crypto::aes_cbc_encrypt(&keys.cipher, &keys.iv, plaintext)),
        }
        .encode_to_vec();
        let mac = keys.mac(&local.identity.public, &session.remote_identity, &body);
        let whisper = [&[VERSION_BYTE][..], &body, &mac[..MAC_LENGTH]].concat();
        let ciphertext = match &session.pending_pre_key {
            Some(pending) => {
                let pre_key_message = PreKeyWhisperMessage {
                    pre_key_id: pending.pre_key_id,
                    base_key: Some(crypto::signal_public_key(&pending.base_key).to_vec()),
                    identity_key: Some(crypto::signal_public_key(&local.identity.public).to_vec()),
                    message: Some(whisper),
                    registration_id: Some(local.registration_id),
                    signed_pre_key_id: Some(pending.signed_pre_key_id),
                };
                Ciphertext::PreKey([&[VERSION_BYTE][..], &pre_key_message.encode_to_vec()].concat())
            }
            None => Ciphertext::Whisper(whisper),
        };
        self.prune();
        Ok(ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Party {
        identity: KeyPair,
        signed_pre_key: KeyPair,
        pre_key: KeyPair,
        registration_id: u32,
    }

    impl Party {
        fn new(registration_id: u32) -> Self {
            Self { identity: KeyPair::generate(), signed_pre_key: KeyPair::generate(), pre_key: KeyPair::generate(), registration_id }
        }

        fn local(&self) -> LocalIdentity<'_> {
            LocalIdentity { identity: &self.identity, registration_id: self.registration_id, signed_pre_key: &self.signed_pre_key }
        }

        fn bundle(&self) -> PreKeyBundle {
            PreKeyBundle {
                registration_id: self.registration_id,
                identity_key: self.identity.public,
                signed_pre_key_id: 1,
                signed_pre_key: self.signed_pre_key.public,
                signed_pre_key_signature: self.identity.sign(&crypto::signal_public_key(&self.signed_pre_key.public)).to_vec(),
                pre_key: Some((9, self.pre_key.public)),
            }
        }
    }

    fn receive(record: &mut SessionRecord, ciphertext: &Ciphertext, party: &Party) -> Decrypted {
        match ciphertext {
            Ciphertext::PreKey(bytes) => {
                assert_eq!(pre_key_id(bytes).unwrap(), Some(9));
                record.decrypt_pre_key_message(bytes, &party.local(), Some(&party.pre_key)).unwrap()
            }
            Ciphertext::Whisper(bytes) => record.decrypt_message(bytes, &party.local()).unwrap(),
        }
    }

    #[test]
    fn conversation_roundtrip_with_out_of_order_and_replay() {
        let alice = Party::new(11);
        let bob = Party::new(22);
        let mut alice_record = SessionRecord::default();
        let mut bob_record = SessionRecord::default();
        alice_record.init_outgoing(&bob.bundle(), &alice.local()).unwrap();

        let first = alice_record.encrypt(b"one", &alice.local()).unwrap();
        let second = alice_record.encrypt(b"two", &alice.local()).unwrap();
        assert_eq!(first.kind(), "pkmsg");
        let decrypted = receive(&mut bob_record, &second, &bob);
        assert_eq!(decrypted.plaintext, b"two");
        assert_eq!(decrypted.consumed_pre_key, Some(9));
        assert_eq!(receive(&mut bob_record, &first, &bob).plaintext, b"one");
        assert!(matches!(
            bob_record.decrypt_pre_key_message(first.bytes(), &bob.local(), Some(&bob.pre_key)),
            Err(SignalError::DuplicateMessage)
        ));

        let reply = bob_record.encrypt(b"three", &bob.local()).unwrap();
        assert_eq!(reply.kind(), "msg");
        assert_eq!(receive(&mut alice_record, &reply, &alice).plaintext, b"three");
        let after_reply = alice_record.encrypt(b"four", &alice.local()).unwrap();
        assert_eq!(after_reply.kind(), "msg");
        assert_eq!(receive(&mut bob_record, &after_reply, &bob).plaintext, b"four");

        let mut tampered = after_reply.bytes().to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(bob_record.decrypt_message(&tampered, &bob.local()).is_err());

        let json = serde_json::to_vec(&bob_record).unwrap();
        let mut restored: SessionRecord = serde_json::from_slice(&json).unwrap();
        let fifth = alice_record.encrypt(b"five", &alice.local()).unwrap();
        assert_eq!(receive(&mut restored, &fifth, &bob).plaintext, b"five");
    }

    #[test]
    fn addresses_follow_baileys() {
        assert_eq!(address("6281234567890:12@s.whatsapp.net").as_deref(), Some("6281234567890.12"));
        assert_eq!(address("123456789012345@lid").as_deref(), Some("123456789012345_1.0"));
        assert_eq!(address("@s.whatsapp.net"), None);
    }
}
