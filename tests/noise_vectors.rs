use irexustyps::crypto::{KeyPair, xeddsa_verify};
use irexustyps::noise::{FrameCodec, Handshake, NOISE_WA_HEADER};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/noise.json")).unwrap()
}

fn bytes32(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn hex_of(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn transcript(vectors: &Value) -> (Handshake, Vec<u8>, Vec<u8>) {
    let ephemeral = KeyPair::from_private(bytes32(&vectors["ephemeralPrivate"]));
    assert_eq!(ephemeral.public, bytes32(&vectors["ephemeralPublic"]));
    let shared = ephemeral.shared_key(&bytes32(&vectors["peerPublic"]));
    assert_eq!(shared, bytes32(&vectors["sharedKey"]));

    let mut handshake = Handshake::new(&NOISE_WA_HEADER, &ephemeral.public);
    handshake.authenticate(b"server-ephemeral");
    handshake.mix_into_key(&shared);
    let first = handshake.encrypt(b"static-key");
    handshake.mix_into_key(b"second-mix");
    let second = handshake.encrypt(b"client-payload");
    (handshake, first, second)
}

#[test]
fn handshake_and_transport_match_baileys() {
    let vectors = vectors();
    let (handshake, first, second) = transcript(&vectors);
    assert_eq!(first, hex_of(&vectors["first"]));
    assert_eq!(second, hex_of(&vectors["second"]));

    let mut codec = FrameCodec::new(None);
    assert_eq!(codec.encode(b"before-transport").unwrap(), hex_of(&vectors["plainFirstFrame"]));

    let mut transport = handshake.finish();
    for (payload, expected) in [&b"frame-one"[..], b"frame-two"].iter().zip(vectors["transportFrames"].as_array().unwrap()) {
        assert_eq!(codec.encode(&transport.encrypt(payload)).unwrap(), hex_of(expected));
    }
}

#[test]
fn routing_info_intro_matches_baileys() {
    let vectors = vectors();
    let mut codec = FrameCodec::new(Some(&[0x0a, 0x0b, 0x0c]));
    assert_eq!(codec.encode(b"hello").unwrap(), hex_of(&vectors["routedFirstFrame"]));
}

#[test]
fn verifies_libsignal_signature() {
    let vectors = vectors();
    let public = bytes32(&vectors["signerPublic"]);
    let message = hex_of(&vectors["message"]);
    let mut signature = hex_of(&vectors["signature"]);
    assert!(xeddsa_verify(&public, &message, &signature));
    signature[10] ^= 1;
    assert!(!xeddsa_verify(&public, &message, &signature));
}
