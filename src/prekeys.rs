use std::ops::Range;

use crate::auth::{Creds, SignedPreKey};
use crate::binary::jid::S_WHATSAPP_NET;
use crate::binary::{Content, Node};
use crate::crypto::KeyPair;

pub const MIN_PRE_KEY_COUNT: u32 = 5;
pub const INITIAL_PRE_KEY_COUNT: u32 = 812;
pub const STORE_KIND: &str = "pre-key";
const KEY_BUNDLE_TYPE: u8 = 5;

#[derive(Debug)]
pub struct PreKeyPlan {
    pub new_keys: Vec<(u32, KeyPair)>,
    pub upload_range: Range<u32>,
    pub next_pre_key_id: u32,
    pub first_unuploaded_pre_key_id: u32,
}

pub fn plan(creds: &Creds, count: u32) -> PreKeyPlan {
    let next = i64::from(creds.next_pre_key_id);
    let first = i64::from(creds.first_unuploaded_pre_key_id);
    let remaining = i64::from(count) - (next - first);
    let last = next + remaining - 1;
    let new_keys = (next..=last).map(|id| (to_id(id), KeyPair::generate())).collect();
    PreKeyPlan {
        new_keys,
        upload_range: creds.first_unuploaded_pre_key_id..creds.first_unuploaded_pre_key_id.saturating_add(count),
        next_pre_key_id: to_id((last + 1).max(next)),
        first_unuploaded_pre_key_id: to_id(first.max(last + 1)),
    }
}

fn to_id(value: i64) -> u32 {
    u32::try_from(value.clamp(0, i64::from(u32::MAX))).unwrap_or(u32::MAX)
}

pub fn upload_node(creds: &Creds, pre_keys: &[(u32, KeyPair)]) -> Node {
    let list = pre_keys
        .iter()
        .map(|(id, key_pair)| {
            Node::new(
                "key",
                &[],
                Content::Nodes(vec![
                    Node::new("id", &[], Content::Bytes(id.to_be_bytes()[1..].to_vec())),
                    Node::new("value", &[], Content::Bytes(key_pair.public.to_vec())),
                ]),
            )
        })
        .collect();
    Node::new(
        "iq",
        &[("xmlns", "encrypt"), ("type", "set"), ("to", S_WHATSAPP_NET)],
        Content::Nodes(vec![
            Node::new("registration", &[], Content::Bytes(u32::from(creds.registration_id).to_be_bytes().to_vec())),
            Node::new("type", &[], Content::Bytes(vec![KEY_BUNDLE_TYPE])),
            Node::new("identity", &[], Content::Bytes(creds.signed_identity_key.public.to_vec())),
            Node::new("list", &[], Content::Nodes(list)),
            signed_pre_key_node(&creds.signed_pre_key),
        ]),
    )
}

pub fn signed_pre_key_node(key: &SignedPreKey) -> Node {
    Node::new(
        "skey",
        &[],
        Content::Nodes(vec![
            Node::new("id", &[], Content::Bytes(key.key_id.to_be_bytes()[1..].to_vec())),
            Node::new("value", &[], Content::Bytes(key.key_pair.public.to_vec())),
            Node::new("signature", &[], Content::Bytes(key.signature.to_vec())),
        ]),
    )
}

pub fn count_query() -> Node {
    Node::new(
        "iq",
        &[("xmlns", "encrypt"), ("type", "get"), ("to", S_WHATSAPP_NET)],
        Content::Nodes(vec![Node::new("count", &[], Content::None)]),
    )
}

pub fn parse_count(node: &Node) -> Option<u32> {
    node.child("count")?.attr("value")?.parse().ok()
}
