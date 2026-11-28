use irexustyps::appstate::{CollectionState, KeyRing, Operation, decode_patch, expand_keys, lt_hash_subtract_then_add};
use irexustyps::proto::SyncdPatch;
use prost::Message;
use serde_json::Value;

fn hex_of(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/appstate.json")).unwrap()
}

#[test]
fn key_expansion_and_lt_hash_match_bridge() {
    let vectors = vectors();
    let keys = expand_keys(&hex_of(&vectors["keyData"]));
    let expanded = &vectors["expanded"];
    assert_eq!(keys.index.to_vec(), hex_of(&expanded["indexKey"]));
    assert_eq!(keys.value_encryption.to_vec(), hex_of(&expanded["valueEncryptionKey"]));
    assert_eq!(keys.value_mac.to_vec(), hex_of(&expanded["valueMacKey"]));
    assert_eq!(keys.snapshot_mac.to_vec(), hex_of(&expanded["snapshotMacKey"]));
    assert_eq!(keys.patch_mac.to_vec(), hex_of(&expanded["patchMacKey"]));

    let lt = &vectors["ltHash"];
    let (first, second) = (hex_of(&lt["first"]), hex_of(&lt["second"]));
    let added = lt_hash_subtract_then_add(&[0; 128], &[], &[&first, &second]);
    assert_eq!(added, hex_of(&lt["added"]));
    assert_eq!(lt_hash_subtract_then_add(&added, &[&first], &[]), hex_of(&lt["subtracted"]));
}

#[test]
fn decodes_baileys_patches_with_matching_lt_hash() {
    let vectors = vectors();
    let mut keys = KeyRing::new();
    keys.insert(hex_of(&vectors["keyId"]), expand_keys(&hex_of(&vectors["keyData"])));
    let collection = vectors["collection"].as_str().unwrap();
    let mut state = CollectionState::default();
    for step in vectors["patches"].as_array().unwrap() {
        let patch = SyncdPatch::decode(hex_of(&step["patch"]).as_slice()).unwrap();
        let decoded = decode_patch(collection, &patch, &mut state, &keys).unwrap();
        assert!(decoded.verified);
        assert_eq!(state.version, step["version"].as_u64().unwrap());
        assert_eq!(state.hash, hex_of(&step["hash"]));
        let expected_map: std::collections::HashMap<String, Vec<u8>> =
            step["indexValueMap"].as_object().unwrap().iter().map(|(key, value)| (key.clone(), hex_of(value))).collect();
        let [mutation] = decoded.mutations.as_slice() else { panic!("expected one mutation") };
        let index: Vec<String> = step["index"].as_array().unwrap().iter().map(|value| value.as_str().unwrap().to_owned()).collect();
        assert_eq!(mutation.index, index);
        let removing = step["operation"].as_i64() == Some(1);
        assert_eq!(mutation.operation, if removing { Operation::Remove } else { Operation::Set });
        if removing {
            assert_eq!(state.index_value_map.len(), expected_map.len() - 1);
            assert!(state.index_value_map.iter().all(|(key, value)| expected_map.get(key) == Some(value)));
        } else {
            assert_eq!(state.index_value_map, expected_map);
        }
    }

    let mut tampered = SyncdPatch::decode(hex_of(&vectors["patches"][0]["patch"]).as_slice()).unwrap();
    tampered.patch_mac.as_mut().unwrap()[0] ^= 1;
    assert!(decode_patch(collection, &tampered, &mut CollectionState::default(), &keys).is_err());
    assert!(decode_patch(collection, &tampered, &mut CollectionState::default(), &KeyRing::new()).is_err());
}
