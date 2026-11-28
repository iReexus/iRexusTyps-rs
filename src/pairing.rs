use prost::Message;

use crate::auth::{Creds, Me};
use crate::binary::jid::S_WHATSAPP_NET;
use crate::binary::{Content, Node};
use crate::crypto;
use crate::proto::{AdvDeviceIdentity, AdvEncryptionType, AdvSignedDeviceIdentity, AdvSignedDeviceIdentityHmac};

const ACCOUNT_SIG_PREFIX: [u8; 2] = [6, 0];
const DEVICE_SIG_PREFIX: [u8; 2] = [6, 1];
const HOSTED_ACCOUNT_SIG_PREFIX: [u8; 2] = [6, 5];

#[derive(Debug, thiserror::Error)]
pub enum PairingError {
    #[error("pair-success is missing {0}")]
    MissingNode(&'static str),
    #[error("protobuf: {0}")]
    Proto(#[from] prost::DecodeError),
    #[error("device identity hmac does not match the adv secret")]
    InvalidHmac,
    #[error("account signature is invalid")]
    InvalidAccountSignature,
}

#[derive(Debug, Clone)]
pub struct Paired {
    pub me: Me,
    pub account: Vec<u8>,
    pub platform: Option<String>,
    pub reply: Node,
}

pub fn configure_successful_pairing(stanza: &Node, creds: &Creds) -> Result<Paired, PairingError> {
    let pair_success = stanza.child("pair-success").ok_or(PairingError::MissingNode("pair-success"))?;
    let device_identity = pair_success
        .child("device-identity")
        .and_then(Node::content_bytes)
        .ok_or(PairingError::MissingNode("device-identity"))?;
    let device = pair_success.child("device").ok_or(PairingError::MissingNode("device"))?;
    let jid = device.attr("jid").ok_or(PairingError::MissingNode("device jid"))?;

    let signed = AdvSignedDeviceIdentityHmac::decode(device_identity)?;
    let details = signed.details.unwrap_or_default();
    let hmac_prefix: &[u8] =
        if signed.account_type == Some(AdvEncryptionType::Hosted as i32) { &HOSTED_ACCOUNT_SIG_PREFIX } else { &[] };
    let hmac = signed.hmac.unwrap_or_default();
    if !crypto::hmac_sha256_verify(&creds.adv_secret_key, &[hmac_prefix, &details].concat(), &hmac) {
        return Err(PairingError::InvalidHmac);
    }

    let mut account = AdvSignedDeviceIdentity::decode(details.as_slice())?;
    let device_details = account.details.clone().unwrap_or_default();
    let identity = AdvDeviceIdentity::decode(device_details.as_slice())?;
    let account_key = account.account_signature_key.clone().unwrap_or_default();
    let account_key_raw: [u8; 32] = match account_key.as_slice() {
        [5, rest @ ..] if rest.len() == 32 => rest.try_into(),
        raw => raw.try_into(),
    }
    .map_err(|_| PairingError::InvalidAccountSignature)?;
    let account_prefix = if identity.device_type == Some(AdvEncryptionType::Hosted as i32) {
        HOSTED_ACCOUNT_SIG_PREFIX
    } else {
        ACCOUNT_SIG_PREFIX
    };
    let identity_public = &creds.signed_identity_key.public;
    let account_message = [&account_prefix[..], &device_details, identity_public].concat();
    if !crypto::xeddsa_verify(&account_key_raw, &account_message, account.account_signature.as_deref().unwrap_or_default()) {
        return Err(PairingError::InvalidAccountSignature);
    }

    let device_message = [&DEVICE_SIG_PREFIX[..], &device_details, identity_public, &account_key].concat();
    account.device_signature = Some(creds.signed_identity_key.sign(&device_message).to_vec());
    let reply_account = AdvSignedDeviceIdentity { account_signature_key: None, ..account.clone() }.encode_to_vec();
    let key_index = identity.key_index.unwrap_or_default().to_string();
    let id = stanza.attr("id").unwrap_or_default();
    let reply = Node::new(
        "iq",
        &[("to", S_WHATSAPP_NET), ("type", "result"), ("id", id)],
        Content::Nodes(vec![Node::new(
            "pair-device-sign",
            &[],
            Content::Nodes(vec![Node::new("device-identity", &[("key-index", key_index.as_str())], Content::Bytes(reply_account))]),
        )]),
    );

    Ok(Paired {
        me: Me {
            id: jid.to_owned(),
            lid: device.attr("lid").map(str::to_owned),
            name: pair_success.child("biz").and_then(|biz| biz.attr("name")).map(str::to_owned),
        },
        account: account.encode_to_vec(),
        platform: pair_success.child("platform").and_then(|platform| platform.attr("name")).map(str::to_owned),
        reply,
    })
}
