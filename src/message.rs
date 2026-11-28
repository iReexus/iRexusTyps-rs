use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;

use crate::auth::Me;
use crate::binary::jid;
use crate::binary::{Content, Node};
use crate::crypto;
use crate::media::{Encrypted, Uploaded};
use crate::proto::message::{
    AudioMessage, DeviceSentMessage, DocumentMessage, ExtendedTextMessage, ImageMessage, ProtocolMessage, ReactionMessage, StickerMessage,
    VideoMessage, protocol_message,
};
use crate::proto::{ContextInfo, Message, MessageKey};

#[derive(Debug, Clone)]
pub struct IncomingMessage {
    pub id: String,
    pub chat: String,
    pub sender: String,
    pub from_me: bool,
    pub category: Option<String>,
    pub push_name: Option<String>,
    pub timestamp: u64,
    pub offline: bool,
    pub message: Message,
}

impl IncomingMessage {
    pub fn text(&self) -> Option<&str> {
        self.message
            .conversation
            .as_deref()
            .or_else(|| self.message.extended_text_message.as_ref().and_then(|extended| extended.text.as_deref()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub id: String,
    pub from: String,
    pub chat: String,
    pub author: String,
    pub from_me: bool,
    pub is_group: bool,
}

pub fn envelope(node: &Node, me: &Me) -> Option<Envelope> {
    let id = node.attr("id")?.to_owned();
    let from = node.attr("from")?;
    let server = jid::parse(from)?.server;
    let is_group = server == "g.us";
    let author = if is_group || server == "broadcast" { node.attr("participant")? } else { from };
    let from_me = is_me(author, me);
    let chat = match node.attr("recipient") {
        Some(recipient) if !is_group && from_me => recipient,
        _ => from,
    };
    let chat_parts = jid::parse(chat)?;
    let chat = jid::format(chat_parts.user, chat_parts.server, None);
    Some(Envelope { id, from: from.to_owned(), chat, author: author.to_owned(), from_me, is_group })
}

pub fn is_me(candidate: &str, me: &Me) -> bool {
    let Some(candidate) = jid::parse(candidate) else {
        return false;
    };
    [Some(me.id.as_str()), me.lid.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(jid::parse)
        .any(|own| own.user == candidate.user && own.server == candidate.server)
}

pub fn user_of(jid_text: &str) -> Option<String> {
    jid::parse(jid_text).map(|parts| parts.user.to_owned())
}

pub fn pad(message: &[u8]) -> Vec<u8> {
    let length = usize::from(crypto::random_bytes::<1>()[0] & 0x0f) + 1;
    let mut padded = message.to_vec();
    padded.resize(message.len() + length, u8::try_from(length).expect("pad length fits in a byte"));
    padded
}

pub fn unpad(message: &[u8]) -> Option<&[u8]> {
    let length = usize::from(*message.last()?);
    message.get(..message.len().checked_sub(length)?)
}

#[derive(Debug, thiserror::Error)]
pub enum PlaintextError {
    #[error("invalid message padding")]
    Padding,
    #[error("protobuf: {0}")]
    Proto(#[from] prost::DecodeError),
}

pub fn decode_plaintext(plaintext: &[u8]) -> Result<Message, PlaintextError> {
    let unpadded = unpad(plaintext).ok_or(PlaintextError::Padding)?;
    let message = Message::decode(unpadded)?;
    Ok(match message.device_sent_message {
        Some(sent) => sent.message.map_or_else(Message::default, |inner| *inner),
        None => message,
    })
}

pub fn generate_message_id(me_id: &str) -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
    let mut data = [0u8; 44];
    data[..8].copy_from_slice(&seconds.to_be_bytes());
    if let Some(user) = user_of(me_id) {
        let tagged = format!("{user}@c.us");
        let length = tagged.len().min(20);
        data[8..8 + length].copy_from_slice(&tagged.as_bytes()[..length]);
    }
    data[28..].copy_from_slice(&crypto::random_bytes::<16>());
    let digest = crypto::sha256(&[&data]);
    let hex: String = digest.iter().map(|byte| format!("{byte:02X}")).collect();
    format!("3EB0{}", &hex[..18])
}

pub fn quote_context(quoted: &IncomingMessage, me: &Me) -> ContextInfo {
    let mut quoted_message = quoted.message.clone();
    if let Some(extended) = quoted_message.extended_text_message.as_mut() {
        extended.context_info = None;
    }
    let participant = if quoted.from_me { me.id.clone() } else { quoted.sender.clone() };
    ContextInfo {
        stanza_id: Some(quoted.id.clone()),
        participant: Some(participant),
        quoted_message: Some(Box::new(quoted_message)),
        ..Default::default()
    }
}

pub fn text_message(text: &str, quoted: Option<&IncomingMessage>, me: &Me) -> Message {
    text_message_with_mentions(text, quoted, &[], me)
}

pub fn text_message_with_mentions(text: &str, quoted: Option<&IncomingMessage>, mentions: &[String], me: &Me) -> Message {
    if quoted.is_none() && mentions.is_empty() {
        return Message { conversation: Some(text.to_owned()), ..Default::default() };
    }
    let mut context = quoted.map(|quoted| quote_context(quoted, me)).unwrap_or_default();
    context.mentioned_jid = mentions.to_vec();
    Message {
        extended_text_message: Some(Box::new(ExtendedTextMessage {
            text: Some(text.to_owned()),
            context_info: Some(Box::new(context)),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn target_key(chat: &str, target: &IncomingMessage) -> MessageKey {
    let is_group = jid::parse(chat).is_some_and(|parts| parts.server == "g.us");
    MessageKey {
        remote_jid: Some(chat.to_owned()),
        from_me: Some(target.from_me),
        id: Some(target.id.clone()),
        participant: (is_group && !target.from_me).then(|| target.sender.clone()),
    }
}

pub fn reaction_message(chat: &str, target: &IncomingMessage, emoji: &str) -> Message {
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as i64);
    Message {
        reaction_message: Some(ReactionMessage {
            key: Some(target_key(chat, target)),
            text: Some(emoji.to_owned()),
            sender_timestamp_ms: Some(timestamp),
            ..Default::default()
        }),
        ..Default::default()
    }
}

pub fn edit_message(chat: &str, id: &str, text: &str) -> Message {
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as i64);
    Message {
        protocol_message: Some(Box::new(ProtocolMessage {
            key: Some(MessageKey { remote_jid: Some(chat.to_owned()), from_me: Some(true), id: Some(id.to_owned()), participant: None }),
            edited_message: Some(Box::new(Message { conversation: Some(text.to_owned()), ..Default::default() })),
            timestamp_ms: Some(timestamp),
            r#type: Some(protocol_message::Type::MessageEdit as i32),
            ..Default::default()
        })),
        ..Default::default()
    }
}

pub fn stanza_type(message: &Message) -> &'static str {
    if message.reaction_message.is_some() {
        return "reaction";
    }
    if media_type_of(message).is_some() {
        return "media";
    }
    "text"
}

pub fn enc_attrs(message: &Message) -> Vec<(&'static str, &'static str)> {
    let mut attrs = Vec::new();
    if let Some(mediatype) = media_type_of(message) {
        attrs.push(("mediatype", mediatype));
    }
    if message.reaction_message.is_some() {
        attrs.push(("decrypt-fail", "hide"));
    }
    attrs
}

pub fn revoke_message(chat: &str, target: &IncomingMessage) -> Message {
    let is_group = jid::parse(chat).is_some_and(|parts| parts.server == "g.us");
    Message {
        protocol_message: Some(Box::new(ProtocolMessage {
            key: Some(MessageKey {
                remote_jid: Some(chat.to_owned()),
                from_me: Some(target.from_me),
                id: Some(target.id.clone()),
                participant: (is_group && !target.from_me).then(|| target.sender.clone()),
            }),
            r#type: Some(protocol_message::Type::Revoke as i32),
            ..Default::default()
        })),
        ..Default::default()
    }
}

impl IncomingMessage {
    pub fn context_info(&self) -> Option<&ContextInfo> {
        let message = &self.message;
        message
            .extended_text_message
            .as_ref()
            .and_then(|inner| inner.context_info.as_deref())
            .or_else(|| message.image_message.as_ref().and_then(|inner| inner.context_info.as_deref()))
            .or_else(|| message.video_message.as_ref().and_then(|inner| inner.context_info.as_deref()))
            .or_else(|| message.sticker_message.as_ref().and_then(|inner| inner.context_info.as_deref()))
            .or_else(|| message.document_message.as_ref().and_then(|inner| inner.context_info.as_deref()))
            .or_else(|| message.audio_message.as_ref().and_then(|inner| inner.context_info.as_deref()))
    }

    pub fn mentions(&self) -> &[String] {
        self.context_info().map_or(&[], |context| context.mentioned_jid.as_slice())
    }

    pub fn quoted(&self) -> Option<IncomingMessage> {
        let context = self.context_info()?;
        Some(IncomingMessage {
            id: context.stanza_id.clone()?,
            chat: self.chat.clone(),
            sender: context.participant.clone().unwrap_or_else(|| self.chat.clone()),
            from_me: false,
            category: None,
            push_name: None,
            timestamp: 0,
            offline: false,
            message: context.quoted_message.as_deref().cloned()?,
        })
    }

    pub fn caption(&self) -> Option<&str> {
        let message = &self.message;
        message
            .image_message
            .as_ref()
            .and_then(|inner| inner.caption.as_deref())
            .or_else(|| message.video_message.as_ref().and_then(|inner| inner.caption.as_deref()))
            .or_else(|| message.document_message.as_ref().and_then(|inner| inner.caption.as_deref()))
    }
}

#[derive(Debug, Clone)]
pub enum OutgoingMedia {
    Image { data: Vec<u8>, mimetype: String, caption: Option<String> },
    Video { data: Vec<u8>, mimetype: String, caption: Option<String>, gif: bool },
    Audio { data: Vec<u8>, mimetype: String, ptt: bool },
    Document { data: Vec<u8>, mimetype: String, file_name: String, caption: Option<String> },
    Sticker { data: Vec<u8> },
}

impl OutgoingMedia {
    pub fn media_type(&self) -> &'static str {
        match self {
            Self::Image { .. } => "image",
            Self::Video { gif: true, .. } => "gif",
            Self::Video { .. } => "video",
            Self::Audio { ptt: true, .. } => "ptt",
            Self::Audio { .. } => "audio",
            Self::Document { .. } => "document",
            Self::Sticker { .. } => "sticker",
        }
    }

    pub fn data(&self) -> &[u8] {
        match self {
            Self::Image { data, .. }
            | Self::Video { data, .. }
            | Self::Audio { data, .. }
            | Self::Document { data, .. }
            | Self::Sticker { data } => data,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MediaExtras {
    pub jpeg_thumbnail: Option<Vec<u8>>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub seconds: Option<u32>,
    pub waveform: Option<Vec<u8>>,
    pub animated: bool,
}

pub fn media_message(
    media: &OutgoingMedia,
    uploaded: &Uploaded,
    encrypted: &Encrypted,
    context: Option<ContextInfo>,
    extras: &MediaExtras,
) -> Message {
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
    let context = context.map(Box::new);
    let file_length = Some(media.data().len() as u64);
    macro_rules! media_fields {
        ($kind:ident { $($field:ident: $value:expr),* $(,)? }) => {
            $kind {
                url: uploaded.url.clone(),
                direct_path: uploaded.direct_path.clone(),
                media_key: Some(encrypted.media_key.to_vec()),
                file_enc_sha256: Some(encrypted.file_enc_sha256.to_vec()),
                file_sha256: Some(encrypted.file_sha256.to_vec()),
                file_length,
                media_key_timestamp: Some(timestamp as i64),
                context_info: context.clone(),
                $($field: $value,)*
                ..Default::default()
            }
        };
    }
    match media {
        OutgoingMedia::Image { mimetype, caption, .. } => Message {
            image_message: Some(Box::new(media_fields!(ImageMessage {
                mimetype: Some(mimetype.clone()),
                caption: caption.clone(),
                jpeg_thumbnail: extras.jpeg_thumbnail.clone(),
                width: extras.width,
                height: extras.height,
            }))),
            ..Default::default()
        },
        OutgoingMedia::Video { mimetype, caption, gif, .. } => Message {
            video_message: Some(Box::new(media_fields!(VideoMessage {
                mimetype: Some(mimetype.clone()),
                caption: caption.clone(),
                gif_playback: Some(*gif),
                jpeg_thumbnail: extras.jpeg_thumbnail.clone(),
                width: extras.width,
                height: extras.height,
                seconds: extras.seconds,
            }))),
            ..Default::default()
        },
        OutgoingMedia::Audio { mimetype, ptt, .. } => Message {
            audio_message: Some(Box::new(media_fields!(AudioMessage {
                mimetype: Some(mimetype.clone()),
                ptt: Some(*ptt),
                seconds: extras.seconds,
                waveform: extras.waveform.clone(),
            }))),
            ..Default::default()
        },
        OutgoingMedia::Document { mimetype, file_name, caption, .. } => Message {
            document_message: Some(Box::new(media_fields!(DocumentMessage {
                mimetype: Some(mimetype.clone()),
                file_name: Some(file_name.clone()),
                caption: caption.clone(),
                jpeg_thumbnail: extras.jpeg_thumbnail.clone(),
            }))),
            ..Default::default()
        },
        OutgoingMedia::Sticker { .. } => Message {
            sticker_message: Some(Box::new(media_fields!(StickerMessage {
                mimetype: Some("image/webp".into()),
                width: extras.width,
                height: extras.height,
                is_animated: Some(extras.animated),
            }))),
            ..Default::default()
        },
    }
}

pub fn media_type_of(message: &Message) -> Option<&'static str> {
    if message.image_message.is_some() {
        return Some("image");
    }
    if let Some(video) = &message.video_message {
        return Some(if video.gif_playback == Some(true) { "gif" } else { "video" });
    }
    if let Some(audio) = &message.audio_message {
        return Some(if audio.ptt == Some(true) { "ptt" } else { "audio" });
    }
    if message.document_message.is_some() {
        return Some("document");
    }
    message.sticker_message.is_some().then_some("sticker")
}

pub fn device_sent(destination: &str, message: &Message) -> Message {
    Message {
        device_sent_message: Some(Box::new(DeviceSentMessage {
            destination_jid: Some(destination.to_owned()),
            message: Some(Box::new(message.clone())),
            ..Default::default()
        })),
        message_context_info: message.message_context_info.clone(),
        ..Default::default()
    }
}

pub fn receipt(envelope: &Envelope, category: Option<&str>) -> Node {
    let id = envelope.id.as_str();
    if category == Some("peer") {
        return Node::new("receipt", &[("id", id), ("to", &envelope.from), ("type", "peer_msg")], Content::None);
    }
    if envelope.from_me {
        if envelope.is_group {
            return Node::new(
                "receipt",
                &[("id", id), ("to", &envelope.chat), ("participant", &envelope.author), ("type", "sender")],
                Content::None,
            );
        }
        return Node::new(
            "receipt",
            &[("id", id), ("recipient", &envelope.chat), ("to", &envelope.author), ("type", "sender")],
            Content::None,
        );
    }
    if envelope.is_group {
        return Node::new(
            "receipt",
            &[("id", id), ("to", &envelope.chat), ("participant", &envelope.author), ("type", "inactive")],
            Content::None,
        );
    }
    Node::new("receipt", &[("id", id), ("to", &envelope.from), ("type", "inactive")], Content::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> Me {
        Me { id: "6281200000000:82@s.whatsapp.net".into(), lid: Some("100000000000001:82@lid".into()), name: None }
    }

    #[test]
    fn envelope_resolves_chat_author_and_sender() {
        let dm = Node::new("message", &[("id", "A"), ("from", "111:8@lid"), ("t", "1")], Content::None);
        let parsed = envelope(&dm, &me()).unwrap();
        assert_eq!((parsed.chat.as_str(), parsed.author.as_str(), parsed.from_me), ("111@lid", "111:8@lid", false));
        assert_eq!(receipt(&parsed, None).attr("to"), Some("111:8@lid"));

        let own = Node::new("message", &[("id", "B"), ("from", "100000000000001@lid"), ("recipient", "111@lid")], Content::None);
        let parsed = envelope(&own, &me()).unwrap();
        assert_eq!((parsed.chat.as_str(), parsed.from_me), ("111@lid", true));

        let group = Node::new("message", &[("id", "C"), ("from", "1203@g.us"), ("participant", "222@lid")], Content::None);
        let parsed = envelope(&group, &me()).unwrap();
        assert_eq!((parsed.chat.as_str(), parsed.author.as_str(), parsed.is_group), ("1203@g.us", "222@lid", true));
        assert_eq!(receipt(&parsed, None).attr("participant"), Some("222@lid"));
    }

    #[test]
    fn padding_roundtrip_and_message_id_shape() {
        for _ in 0..64 {
            let padded = pad(b"hello");
            assert!((6..=21).contains(&padded.len()));
            assert_eq!(unpad(&padded), Some(&b"hello"[..]));
        }
        assert_eq!(unpad(&[5]), None);
        let id = generate_message_id(&me().id);
        assert!(id.starts_with("3EB0") && id.len() == 22 && id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn reaction_and_edit_messages_carry_target_keys() {
        let target = IncomingMessage {
            id: "ABC".into(),
            chat: "1203@g.us".into(),
            sender: "222@lid".into(),
            from_me: false,
            category: None,
            push_name: None,
            timestamp: 0,
            offline: false,
            message: Message::default(),
        };
        let reaction = reaction_message("1203@g.us", &target, "ok");
        let key = reaction.reaction_message.as_ref().unwrap().key.as_ref().unwrap();
        assert_eq!((key.id.as_deref(), key.participant.as_deref(), key.from_me), (Some("ABC"), Some("222@lid"), Some(false)));
        assert_eq!(stanza_type(&reaction), "reaction");
        assert_eq!(enc_attrs(&reaction), [("decrypt-fail", "hide")]);

        let edit = edit_message("111@lid", "XYZ", "baru");
        let protocol = edit.protocol_message.as_ref().unwrap();
        assert_eq!(protocol.r#type, Some(protocol_message::Type::MessageEdit as i32));
        assert_eq!(protocol.edited_message.as_ref().unwrap().conversation.as_deref(), Some("baru"));
        assert_eq!(stanza_type(&edit), "text");
    }

    #[test]
    fn device_sent_wrapper_is_unwrapped_on_decode() {
        let inner = Message { conversation: Some(".resp".into()), ..Default::default() };
        let wrapped = device_sent("111@lid", &inner).encode_to_vec();
        assert_eq!(decode_plaintext(&pad(&wrapped)).unwrap().conversation.as_deref(), Some(".resp"));
    }
}
