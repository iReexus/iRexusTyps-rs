use irexustyps::crypto::KeyPair;
use irexustyps::signal::{LocalIdentity, SessionRecord, pre_key_id, pre_key_message_identity};
use serde_json::Value;

fn hex_of(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn key_pair(value: &Value) -> KeyPair {
    let key_pair = KeyPair::from_private(hex_of(&value["private"]).try_into().unwrap());
    assert_eq!(key_pair.public.to_vec(), hex_of(&value["public"]));
    key_pair
}

#[test]
fn decrypts_libsignal_pre_key_messages() {
    let conversations: Value = serde_json::from_str(include_str!("vectors/signal.json")).unwrap();
    for conversation in conversations.as_array().unwrap() {
        let identity = key_pair(&conversation["bobIdentity"]);
        let signed_pre_key = key_pair(&conversation["bobSignedPreKey"]);
        let pre_key = key_pair(&conversation["bobPreKey"]);
        let with_pre_key = conversation["withPreKey"].as_bool().unwrap();
        let local = LocalIdentity { identity: &identity, registration_id: 2222, signed_pre_key: &signed_pre_key };

        let mut record = SessionRecord::default();
        let messages = conversation["messages"].as_array().unwrap();
        for (index, message) in messages.iter().enumerate().rev() {
            let body = hex_of(&message["body"]);
            assert_eq!(pre_key_id(&body).unwrap(), with_pre_key.then_some(44));
            assert_eq!(pre_key_message_identity(&body).unwrap().to_vec(), hex_of(&conversation["aliceIdentityPublic"]));
            let decrypted = record.decrypt_pre_key_message(&body, &local, with_pre_key.then_some(&pre_key)).unwrap();
            assert_eq!(decrypted.plaintext, message["text"].as_str().unwrap().as_bytes());
            let first_use = index == messages.len() - 1;
            assert_eq!(decrypted.consumed_pre_key, if first_use { with_pre_key.then_some(44) } else { None });
        }
        assert!(record.has_open_session());
    }
}
