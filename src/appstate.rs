use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use prost::Message as _;
use serde::{Deserialize, Serialize};

use crate::crypto;
use crate::proto::syncd_mutation::SyncdOperation;
use crate::proto::{SyncActionData, SyncActionValue, SyncdPatch, SyncdRecord, SyncdSnapshot};

pub const COLLECTIONS: [&str; 5] = ["critical_block", "critical_unblock_low", "regular_high", "regular_low", "regular"];
const VALUE_MAC_LENGTH: usize = 32;
const LT_HASH_LENGTH: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum AppStateError {
    #[error("app state sync key {0} is missing")]
    MissingKey(String),
    #[error("protobuf: {0}")]
    Proto(#[from] prost::DecodeError),
    #[error("mutation index mac does not match")]
    BadIndexMac,
    #[error("patch mac does not match")]
    BadPatchMac,
}

#[derive(Debug, Clone)]
pub struct MutationKeys {
    pub index: [u8; 32],
    pub value_encryption: [u8; 32],
    pub value_mac: [u8; 32],
    pub snapshot_mac: [u8; 32],
    pub patch_mac: [u8; 32],
}

pub fn expand_keys(key_data: &[u8]) -> MutationKeys {
    let expanded = crypto::hkdf_sha256::<160>(key_data, &[], b"WhatsApp Mutation Keys");
    let part = |index: usize| -> [u8; 32] { expanded[index * 32..(index + 1) * 32].try_into().expect("expanded keys hold five parts") };
    MutationKeys { index: part(0), value_encryption: part(1), value_mac: part(2), snapshot_mac: part(3), patch_mac: part(4) }
}

pub type KeyRing = HashMap<Vec<u8>, MutationKeys>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectionState {
    pub version: u64,
    #[serde(with = "crate::serde_b64")]
    pub hash: Vec<u8>,
    pub index_value_map: HashMap<String, Vec<u8>>,
}

impl Default for CollectionState {
    fn default() -> Self {
        Self { version: 0, hash: vec![0; LT_HASH_LENGTH], index_value_map: HashMap::new() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Set,
    Remove,
}

#[derive(Debug, Clone)]
pub struct Mutation {
    pub collection: String,
    pub operation: Operation,
    pub index: Vec<String>,
    pub action: Option<SyncActionValue>,
}

fn lt_hash_apply(hash: &mut [u8], item: &[u8], add: bool) {
    let expanded = crypto::hkdf_sha256::<LT_HASH_LENGTH>(item, &[], b"WhatsApp Patch Integrity");
    for (pair, other) in hash.as_chunks_mut::<2>().0.iter_mut().zip(expanded.as_chunks::<2>().0) {
        let left = u16::from_le_bytes(*pair);
        let right = u16::from_le_bytes(*other);
        let result = if add { left.wrapping_add(right) } else { left.wrapping_sub(right) };
        pair.copy_from_slice(&result.to_le_bytes());
    }
}

pub fn lt_hash_subtract_then_add(hash: &[u8], subtract: &[&[u8]], add: &[&[u8]]) -> Vec<u8> {
    let mut result = hash.to_vec();
    for item in subtract {
        lt_hash_apply(&mut result, item, false);
    }
    for item in add {
        lt_hash_apply(&mut result, item, true);
    }
    result
}

fn value_mac(operation: Operation, data: &[u8], key_id: &[u8], key: &[u8; 32]) -> [u8; 32] {
    let op_byte = if operation == Operation::Set { 0x01 } else { 0x02 };
    let key_data_length = u8::try_from(1 + key_id.len()).unwrap_or(u8::MAX);
    let mut trailer = [0u8; 8];
    trailer[7] = key_data_length;
    let input = [&[op_byte][..], key_id, data, &trailer].concat();
    crypto::hmac_sha512(key, &input)[..32].try_into().expect("sha512 output holds 32 bytes")
}

fn version_bytes(version: u64) -> [u8; 8] {
    let mut bytes = [0u8; 8];
    bytes[4..].copy_from_slice(&(version as u32).to_be_bytes());
    bytes
}

fn snapshot_mac(hash: &[u8], version: u64, name: &str, key: &[u8; 32]) -> [u8; 32] {
    crypto::hmac_sha256(key, &[hash, &version_bytes(version), name.as_bytes()].concat())
}

fn patch_mac(snapshot: &[u8], value_macs: &[&[u8]], version: u64, name: &str, key: &[u8; 32]) -> [u8; 32] {
    let mut input = snapshot.to_vec();
    for mac in value_macs {
        input.extend_from_slice(mac);
    }
    input.extend_from_slice(&version_bytes(version));
    input.extend_from_slice(name.as_bytes());
    crypto::hmac_sha256(key, &input)
}

fn key_for<'a>(keys: &'a KeyRing, key_id: Option<&[u8]>) -> Result<&'a MutationKeys, AppStateError> {
    let key_id = key_id.unwrap_or_default();
    keys.get(key_id).ok_or_else(|| AppStateError::MissingKey(STANDARD.encode(key_id)))
}

fn operation_of(value: Option<i32>) -> Operation {
    if value == Some(SyncdOperation::Remove as i32) { Operation::Remove } else { Operation::Set }
}

fn decode_records<'a>(
    name: &str,
    records: impl Iterator<Item = (Operation, &'a SyncdRecord)>,
    state: &mut CollectionState,
    keys: &KeyRing,
) -> Result<Vec<Mutation>, AppStateError> {
    let mut mutations = Vec::new();
    let mut subtract: Vec<Vec<u8>> = Vec::new();
    let mut add: Vec<Vec<u8>> = Vec::new();
    for (operation, record) in records {
        let key_id = record.key_id.as_ref().and_then(|key| key.id.as_deref());
        let key = key_for(keys, key_id)?;
        let content = record.value.as_ref().and_then(|value| value.blob.as_deref()).unwrap_or_default();
        if content.len() < VALUE_MAC_LENGTH + 16 {
            continue;
        }
        let (encrypted, original_mac) = content.split_at(content.len() - VALUE_MAC_LENGTH);
        if value_mac(operation, encrypted, key_id.unwrap_or_default(), &key.value_mac) != original_mac {
            continue;
        }
        let (iv, ciphertext) = encrypted.split_at(16);
        let Ok(plaintext) = crypto::aes_cbc_decrypt(&key.value_encryption, iv.try_into().expect("iv is 16 bytes"), ciphertext) else {
            continue;
        };
        let Ok(data) = SyncActionData::decode(plaintext.as_slice()) else { continue };
        let index_bytes = data.index.clone().unwrap_or_default();
        let index_mac = record.index.as_ref().and_then(|index| index.blob.as_deref()).unwrap_or_default();
        if crypto::hmac_sha256(&key.index, &index_bytes) != index_mac {
            return Err(AppStateError::BadIndexMac);
        }
        let index = serde_json::from_slice::<Vec<serde_json::Value>>(&index_bytes)
            .map(|values| values.into_iter().map(|value| value.as_str().map_or_else(|| value.to_string(), str::to_owned)).collect())
            .unwrap_or_default();
        mutations.push(Mutation { collection: name.to_owned(), operation, index, action: data.value });

        let index_key = STANDARD.encode(index_mac);
        let previous = state.index_value_map.get(&index_key).cloned();
        if operation == Operation::Remove {
            if previous.is_none() {
                continue;
            }
            state.index_value_map.remove(&index_key);
        } else {
            add.push(original_mac.to_vec());
            state.index_value_map.insert(index_key, original_mac.to_vec());
        }
        if let Some(previous) = previous {
            subtract.push(previous);
        }
    }
    let subtract: Vec<&[u8]> = subtract.iter().map(Vec::as_slice).collect();
    let add: Vec<&[u8]> = add.iter().map(Vec::as_slice).collect();
    state.hash = lt_hash_subtract_then_add(&state.hash, &subtract, &add);
    Ok(mutations)
}

#[derive(Debug)]
pub struct Decoded {
    pub mutations: Vec<Mutation>,
    pub verified: bool,
}

pub fn decode_patch(name: &str, patch: &SyncdPatch, state: &mut CollectionState, keys: &KeyRing) -> Result<Decoded, AppStateError> {
    let version = patch.version.as_ref().and_then(|version| version.version).unwrap_or(state.version + 1);
    let key = key_for(keys, patch.key_id.as_ref().and_then(|key| key.id.as_deref()))?;
    let value_macs: Vec<&[u8]> = patch
        .mutations
        .iter()
        .filter_map(|mutation| mutation.record.as_ref()?.value.as_ref()?.blob.as_deref())
        .map(|blob| &blob[blob.len().saturating_sub(VALUE_MAC_LENGTH)..])
        .collect();
    let expected_patch_mac = patch_mac(patch.snapshot_mac.as_deref().unwrap_or_default(), &value_macs, version, name, &key.patch_mac);
    if patch.patch_mac.as_deref() != Some(expected_patch_mac.as_slice()) {
        return Err(AppStateError::BadPatchMac);
    }
    let mut next = state.clone();
    next.version = version;
    let records = patch.mutations.iter().filter_map(|mutation| Some((operation_of(mutation.operation), mutation.record.as_ref()?)));
    let mutations = decode_records(name, records, &mut next, keys)?;
    let verified = patch.snapshot_mac.as_deref() == Some(snapshot_mac(&next.hash, next.version, name, &key.snapshot_mac).as_slice());
    *state = next;
    Ok(Decoded { mutations, verified })
}

pub fn decode_snapshot(name: &str, snapshot: &SyncdSnapshot, keys: &KeyRing) -> Result<(CollectionState, Decoded), AppStateError> {
    let mut state = CollectionState { version: snapshot.version.as_ref().and_then(|version| version.version).unwrap_or_default(), ..Default::default() };
    let mutations = decode_records(name, snapshot.records.iter().map(|record| (Operation::Set, record)), &mut state, keys)?;
    let key = key_for(keys, snapshot.key_id.as_ref().and_then(|key| key.id.as_deref()))?;
    let verified = snapshot.mac.as_deref() == Some(snapshot_mac(&state.hash, state.version, name, &key.snapshot_mac).as_slice());
    Ok((state, Decoded { mutations, verified }))
}
