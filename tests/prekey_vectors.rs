use irexustyps::auth::{Creds, SignedPreKey};
use irexustyps::binary;
use irexustyps::crypto::KeyPair;
use irexustyps::prekeys::{plan, upload_node};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/prekeys.json")).unwrap()
}

fn hex_of(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn key_pair(value: &Value) -> KeyPair {
    let key_pair = KeyPair { private: hex_of(&value["private"]).try_into().unwrap(), public: hex_of(&value["public"]).try_into().unwrap() };
    assert_eq!(KeyPair::from_private(key_pair.private).public, key_pair.public);
    key_pair
}

fn number(value: &Value) -> u32 {
    u32::try_from(value.as_u64().unwrap()).unwrap()
}

fn creds(vectors: &Value, next: u32, first: u32) -> Creds {
    let mut creds = Creds::generate();
    creds.registration_id = u16::try_from(number(&vectors["registrationId"])).unwrap();
    creds.signed_identity_key = key_pair(&vectors["signedIdentityKey"]);
    let signed = &vectors["signedPreKey"];
    creds.signed_pre_key = SignedPreKey {
        key_id: number(&signed["keyId"]),
        key_pair: key_pair(&signed["keyPair"]),
        signature: hex_of(&signed["signature"]).try_into().unwrap(),
    };
    creds.next_pre_key_id = next;
    creds.first_unuploaded_pre_key_id = first;
    creds
}

#[test]
fn upload_node_matches_baileys() {
    let vectors = vectors();
    let creds = creds(&vectors, 6, 1);
    let planned = plan(&creds, 5);
    assert!(planned.new_keys.is_empty());
    assert_eq!(planned.upload_range, 1..6);
    assert_eq!(planned.next_pre_key_id, number(&vectors["fixedUpdate"]["nextPreKeyId"]));
    assert_eq!(planned.first_unuploaded_pre_key_id, number(&vectors["fixedUpdate"]["firstUnuploadedPreKeyId"]));

    let stored: Vec<(u32, KeyPair)> =
        planned.upload_range.clone().map(|id| (id, key_pair(&vectors["storedPreKeys"][id.to_string()]))).collect();
    assert_eq!(binary::encode(&upload_node(&creds, &stored)).unwrap(), hex_of(&vectors["fixedNode"]));
}

#[test]
fn counters_match_baileys() {
    let vectors = vectors();
    for case in vectors["counterCases"].as_array().unwrap() {
        let creds = creds(&vectors, number(&case["nextPreKeyId"]), number(&case["firstUnuploadedPreKeyId"]));
        let planned = plan(&creds, number(&case["count"]));
        assert_eq!(planned.new_keys.len(), usize::try_from(number(&case["generated"])).unwrap(), "{case}");
        assert_eq!(planned.next_pre_key_id, number(&case["update"]["nextPreKeyId"]), "{case}");
        assert_eq!(planned.first_unuploaded_pre_key_id, number(&case["update"]["firstUnuploadedPreKeyId"]), "{case}");
        let generated_ids: Vec<u32> = planned.new_keys.iter().map(|(id, _)| *id).collect();
        assert!(generated_ids.iter().all(|id| planned.upload_range.contains(id)), "{case}");
    }
}
