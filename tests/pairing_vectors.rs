use irexustyps::auth::Creds;
use irexustyps::binary::{self, Content, Node};
use irexustyps::crypto::{self, KeyPair};
use irexustyps::pairing::{PairingError, configure_successful_pairing};
use irexustyps::proto::AdvSignedDeviceIdentity;
use prost::Message;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/pairing.json")).unwrap()
}

fn hex_of(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn creds(vectors: &Value) -> Creds {
    let mut creds = Creds::generate();
    creds.signed_identity_key = KeyPair::from_private(hex_of(&vectors["identityPrivate"]).try_into().unwrap());
    assert_eq!(creds.signed_identity_key.public.to_vec(), hex_of(&vectors["identityPublic"]));
    creds.adv_secret_key = hex_of(&vectors["advSecret"]).try_into().unwrap();
    creds
}

fn stanza(vectors: &Value, device_identity: Vec<u8>) -> Node {
    Node::new(
        "iq",
        &[("id", "pair-1"), ("type", "set"), ("from", "s.whatsapp.net")],
        Content::Nodes(vec![Node::new(
            "pair-success",
            &[],
            Content::Nodes(vec![
                Node::new("device-identity", &[], Content::Bytes(device_identity)),
                Node::new("platform", &[("name", text(&vectors["platform"]))], Content::None),
                Node::new("device", &[("jid", text(&vectors["jid"])), ("lid", text(&vectors["lid"]))], Content::None),
                Node::new("biz", &[("name", text(&vectors["bizName"]))], Content::None),
            ]),
        )]),
    )
}

#[test]
fn pair_success_matches_baileys() {
    let vectors = vectors();
    let creds = creds(&vectors);
    let paired = configure_successful_pairing(&stanza(&vectors, hex_of(&vectors["deviceIdentity"])), &creds).unwrap();

    assert_eq!(paired.me.id, text(&vectors["jid"]));
    assert_eq!(paired.me.lid.as_deref(), Some(text(&vectors["lid"])));
    assert_eq!(paired.me.name.as_deref(), Some(text(&vectors["bizName"])));
    assert_eq!(paired.platform.as_deref(), Some(text(&vectors["platform"])));

    let mut stored = AdvSignedDeviceIdentity::decode(paired.account.as_slice()).unwrap();
    let device_signature: [u8; 64] = stored.device_signature.take().unwrap().try_into().unwrap();
    assert_eq!(stored.encode_to_vec(), hex_of(&vectors["storedAccount"]));

    let reply = &paired.reply;
    assert_eq!(reply.attr("type"), Some("result"));
    assert_eq!(reply.attr("id"), Some("pair-1"));
    let identity_node = reply.child("pair-device-sign").unwrap().child("device-identity").unwrap();
    assert_eq!(identity_node.attr("key-index"), Some(text(&vectors["replyKeyIndex"])));
    let replied = AdvSignedDeviceIdentity::decode(identity_node.content_bytes().unwrap()).unwrap();
    assert_eq!(replied.details.as_deref(), Some(hex_of(&vectors["replyDetails"]).as_slice()));
    assert_eq!(replied.account_signature.as_deref(), Some(hex_of(&vectors["replyAccountSignature"]).as_slice()));
    assert_eq!(replied.account_signature_key.is_some(), vectors["replyHasSignatureKey"].as_bool().unwrap());
    assert_eq!(replied.device_signature.as_deref(), Some(device_signature.as_slice()));

    let device_message =
        [&[6u8, 1][..], replied.details.as_deref().unwrap(), &creds.signed_identity_key.public, &hex_of(&vectors["accountPublic"])]
            .concat();
    assert!(crypto::xeddsa_verify(&creds.signed_identity_key.public, &device_message, &device_signature));
    assert!(binary::encode(reply).is_ok());
}

#[test]
fn pair_success_rejects_tampered_identity() {
    let vectors = vectors();
    let creds = creds(&vectors);
    let mut tampered = hex_of(&vectors["deviceIdentity"]);
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(configure_successful_pairing(&stanza(&vectors, tampered), &creds), Err(PairingError::InvalidHmac)));

    let mut other = creds.clone();
    other.adv_secret_key = crypto::random_bytes();
    let result = configure_successful_pairing(&stanza(&vectors, hex_of(&vectors["deviceIdentity"])), &other);
    assert!(matches!(result, Err(PairingError::InvalidHmac)));
}
