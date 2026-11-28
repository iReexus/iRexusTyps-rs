use std::collections::HashMap;
use std::sync::OnceLock;

use super::tokens::{DOUBLE_BYTE_TOKENS, SINGLE_BYTE_TOKENS};
use super::{Content, Node, jid, tag};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EncodeError {
    #[error("node tag cannot be empty")]
    EmptyTag,
    #[error("payload too large to encode: {0} bytes")]
    TooLarge(usize),
}

#[derive(Clone, Copy)]
struct Token {
    dictionary: Option<u8>,
    index: u8,
}

fn token_map() -> &'static HashMap<&'static str, Token> {
    static MAP: OnceLock<HashMap<&'static str, Token>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = HashMap::new();
        for (index, token) in SINGLE_BYTE_TOKENS.iter().enumerate() {
            map.insert(*token, Token { dictionary: None, index: index as u8 });
        }
        for (dictionary, tokens) in DOUBLE_BYTE_TOKENS.iter().enumerate() {
            for (index, token) in tokens.iter().enumerate() {
                map.insert(*token, Token { dictionary: Some(dictionary as u8), index: index as u8 });
            }
        }
        map
    })
}

pub fn encode(node: &Node) -> Result<Vec<u8>, EncodeError> {
    let mut out = vec![0];
    write_node(&mut out, node)?;
    Ok(out)
}

fn write_node(out: &mut Vec<u8>, node: &Node) -> Result<(), EncodeError> {
    if node.tag.is_empty() {
        return Err(EncodeError::EmptyTag);
    }
    let has_content = !matches!(node.content, Content::None);
    write_list_start(out, 2 * node.attrs.len() + 1 + usize::from(has_content))?;
    write_string(out, &node.tag)?;
    for (key, value) in &node.attrs {
        write_string(out, key)?;
        write_string(out, value)?;
    }
    match &node.content {
        Content::None => {}
        Content::Text(text) => write_string(out, text)?,
        Content::Bytes(bytes) => {
            write_byte_length(out, bytes.len())?;
            out.extend_from_slice(bytes);
        }
        Content::Nodes(children) => {
            write_list_start(out, children.len())?;
            for child in children {
                write_node(out, child)?;
            }
        }
    }
    Ok(())
}

fn write_list_start(out: &mut Vec<u8>, size: usize) -> Result<(), EncodeError> {
    match size {
        0 => out.push(tag::LIST_EMPTY),
        1..=255 => out.extend_from_slice(&[tag::LIST_8, size as u8]),
        _ => {
            let size = u16::try_from(size).map_err(|_| EncodeError::TooLarge(size))?;
            out.push(tag::LIST_16);
            out.extend_from_slice(&size.to_be_bytes());
        }
    }
    Ok(())
}

fn write_byte_length(out: &mut Vec<u8>, length: usize) -> Result<(), EncodeError> {
    if length >= 1 << 20 {
        let length = u32::try_from(length).map_err(|_| EncodeError::TooLarge(length))?;
        out.push(tag::BINARY_32);
        out.extend_from_slice(&length.to_be_bytes());
    } else if length >= 256 {
        out.extend_from_slice(&[tag::BINARY_20, ((length >> 16) & 0x0f) as u8, (length >> 8) as u8, length as u8]);
    } else {
        out.extend_from_slice(&[tag::BINARY_8, length as u8]);
    }
    Ok(())
}

fn write_raw(out: &mut Vec<u8>, value: &str) -> Result<(), EncodeError> {
    write_byte_length(out, value.len())?;
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn write_string(out: &mut Vec<u8>, value: &str) -> Result<(), EncodeError> {
    if value.is_empty() {
        return write_raw(out, value);
    }
    if let Some(token) = token_map().get(value) {
        if let Some(dictionary) = token.dictionary {
            out.push(tag::DICTIONARY_0 + dictionary);
        }
        out.push(token.index);
        return Ok(());
    }
    if is_packable(value, is_nibble_char) {
        write_packed(out, value, tag::NIBBLE_8, pack_nibble);
        return Ok(());
    }
    if is_packable(value, is_hex_char) {
        write_packed(out, value, tag::HEX_8, pack_hex);
        return Ok(());
    }
    match jid::parse(value) {
        Some(parts) => write_jid(out, parts),
        None => write_raw(out, value),
    }
}

fn write_jid(out: &mut Vec<u8>, parts: jid::JidParts<'_>) -> Result<(), EncodeError> {
    match parts.device {
        Some(device) => {
            out.extend_from_slice(&[tag::AD_JID, parts.domain_type, device as u8]);
            write_string(out, parts.user)
        }
        None => {
            out.push(tag::JID_PAIR);
            if parts.user.is_empty() {
                out.push(tag::LIST_EMPTY);
            } else {
                write_string(out, parts.user)?;
            }
            write_string(out, parts.server)
        }
    }
}

fn is_nibble_char(byte: u8) -> bool {
    byte.is_ascii_digit() || byte == b'-' || byte == b'.'
}

fn is_hex_char(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte)
}

fn is_packable(value: &str, accepts: fn(u8) -> bool) -> bool {
    value.len() <= tag::PACKED_MAX && value.bytes().all(accepts)
}

fn pack_nibble(byte: u8) -> u8 {
    match byte {
        b'-' => 10,
        b'.' => 11,
        0 => 15,
        digit => digit - b'0',
    }
}

fn pack_hex(byte: u8) -> u8 {
    match byte {
        b'A'..=b'F' => byte - b'A' + 10,
        0 => 15,
        digit => digit - b'0',
    }
}

fn write_packed(out: &mut Vec<u8>, value: &str, packed_tag: u8, pack: fn(u8) -> u8) {
    let bytes = value.as_bytes();
    let odd = !bytes.len().is_multiple_of(2);
    out.push(packed_tag);
    out.push(bytes.len().div_ceil(2) as u8 | if odd { 0x80 } else { 0 });
    for pair in bytes.chunks(2) {
        let low = pair.get(1).copied().unwrap_or(0);
        out.push((pack(pair[0]) << 4) | pack(low));
    }
}
