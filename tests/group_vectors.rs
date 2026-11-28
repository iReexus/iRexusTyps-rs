use irexustyps::group::SenderKeyRecord;
use serde_json::Value;

fn hex_of(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn decrypts_baileys_sender_key_messages() {
    let vectors: Value = serde_json::from_str(include_str!("vectors/group.json")).unwrap();
    let mut record = SenderKeyRecord::default();
    record.process_distribution(&hex_of(&vectors["distribution"])).unwrap();
    let messages = vectors["messages"].as_array().unwrap();
    for index in [2, 0, 3, 1] {
        let message = &messages[index];
        assert_eq!(record.decrypt(&hex_of(&message["body"])).unwrap(), message["text"].as_str().unwrap().as_bytes());
    }
    assert!(record.decrypt(&hex_of(&messages[0]["body"])).is_err());
}
