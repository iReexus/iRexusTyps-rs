use irexustyps::media::{Expected, decrypt};
use serde_json::Value;

fn hex_of(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn decrypts_baileys_encrypted_media() {
    let cases: Value = serde_json::from_str(include_str!("vectors/media.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let media_type = case["mediaType"].as_str().unwrap();
        let (file_sha256, file_enc_sha256) = (hex_of(&case["fileSha256"]), hex_of(&case["fileEncSha256"]));
        let expected = Expected { file_sha256: Some(&file_sha256), file_enc_sha256: Some(&file_enc_sha256) };
        let plaintext = decrypt(&hex_of(&case["encrypted"]), &hex_of(&case["mediaKey"]), media_type, &expected).unwrap();
        assert_eq!(plaintext, hex_of(&case["plaintext"]), "{media_type}");
    }
}
