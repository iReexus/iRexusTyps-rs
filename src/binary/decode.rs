use std::io::Read;

use flate2::read::ZlibDecoder;

use super::tokens::{DOUBLE_BYTE_TOKENS, SINGLE_BYTE_TOKENS};
use super::{Content, Node, jid, tag};

const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("empty frame")]
    EmptyFrame,
    #[error("end of stream")]
    EndOfStream,
    #[error("invalid node")]
    InvalidNode,
    #[error("invalid tag for list size: {0}")]
    InvalidListTag(u8),
    #[error("invalid string with tag: {0}")]
    InvalidStringTag(u8),
    #[error("invalid packed value {0}")]
    InvalidPacked(u8),
    #[error("invalid jid pair")]
    InvalidJidPair,
    #[error("zlib inflate failed: {0}")]
    Inflate(String),
    #[error("decompressed frame exceeds limit")]
    TooLarge,
}

pub fn decode(frame: &[u8]) -> Result<Node, DecodeError> {
    let (&flags, body) = frame.split_first().ok_or(DecodeError::EmptyFrame)?;
    if flags & 2 == 0 {
        return decode_decompressed(body);
    }
    let mut inflated = Vec::new();
    ZlibDecoder::new(body)
        .take(MAX_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut inflated)
        .map_err(|error| DecodeError::Inflate(error.to_string()))?;
    if inflated.len() as u64 > MAX_DECOMPRESSED_BYTES {
        return Err(DecodeError::TooLarge);
    }
    decode_decompressed(&inflated)
}

pub fn decode_decompressed(buffer: &[u8]) -> Result<Node, DecodeError> {
    Reader { buffer, index: 0 }.read_node()
}

struct Reader<'a> {
    buffer: &'a [u8],
    index: usize,
}

impl<'a> Reader<'a> {
    fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.index.checked_add(length).ok_or(DecodeError::EndOfStream)?;
        let slice = self.buffer.get(self.index..end).ok_or(DecodeError::EndOfStream)?;
        self.index = end;
        Ok(slice)
    }

    fn read_byte(&mut self) -> Result<u8, DecodeError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_int(&mut self, width: usize) -> Result<usize, DecodeError> {
        Ok(self.read_bytes(width)?.iter().fold(0, |value, &byte| (value << 8) | usize::from(byte)))
    }

    fn read_int20(&mut self) -> Result<usize, DecodeError> {
        let bytes = self.read_bytes(3)?;
        Ok((usize::from(bytes[0] & 0x0f) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
    }

    fn read_text(&mut self, length: usize) -> Result<String, DecodeError> {
        Ok(String::from_utf8_lossy(self.read_bytes(length)?).into_owned())
    }

    fn read_list_size(&mut self, list_tag: u8) -> Result<usize, DecodeError> {
        match list_tag {
            tag::LIST_EMPTY => Ok(0),
            tag::LIST_8 => Ok(usize::from(self.read_byte()?)),
            tag::LIST_16 => self.read_int(2),
            other => Err(DecodeError::InvalidListTag(other)),
        }
    }

    fn read_packed(&mut self, packed_tag: u8) -> Result<String, DecodeError> {
        let start = self.read_byte()?;
        let mut value = String::with_capacity(usize::from(start & 0x7f) * 2);
        for _ in 0..(start & 0x7f) {
            let byte = self.read_byte()?;
            for half in [byte >> 4, byte & 0x0f] {
                value.push(unpack(packed_tag, half)?);
            }
        }
        if start >> 7 != 0 {
            value.pop();
        }
        Ok(value)
    }

    fn read_string_at(&mut self) -> Result<String, DecodeError> {
        let string_tag = self.read_byte()?;
        self.read_string(string_tag)
    }

    fn read_string(&mut self, string_tag: u8) -> Result<String, DecodeError> {
        if let Some(token) = SINGLE_BYTE_TOKENS.get(usize::from(string_tag)).filter(|_| string_tag >= 1) {
            return Ok((*token).to_owned());
        }
        match string_tag {
            tag::DICTIONARY_0..=tag::DICTIONARY_3 => {
                let dictionary = string_tag - tag::DICTIONARY_0;
                let index = self.read_byte()?;
                Ok(DOUBLE_BYTE_TOKENS[usize::from(dictionary)][usize::from(index)].to_owned())
            }
            tag::LIST_EMPTY => Ok(String::new()),
            tag::BINARY_8 => {
                let length = usize::from(self.read_byte()?);
                self.read_text(length)
            }
            tag::BINARY_20 => {
                let length = self.read_int20()?;
                self.read_text(length)
            }
            tag::BINARY_32 => {
                let length = self.read_int(4)?;
                self.read_text(length)
            }
            tag::JID_PAIR => {
                let user = self.read_string_at()?;
                let server = self.read_string_at()?;
                if server.is_empty() {
                    return Err(DecodeError::InvalidJidPair);
                }
                Ok(format!("{user}@{server}"))
            }
            tag::AD_JID => {
                let domain_type = self.read_byte()?;
                let device = self.read_byte()?;
                let user = self.read_string_at()?;
                Ok(jid::format(&user, jid::server_for_domain(domain_type), Some(u32::from(device))))
            }
            tag::FB_JID => {
                let user = self.read_string_at()?;
                let device = self.read_int(2)?;
                let server = self.read_string_at()?;
                Ok(format!("{user}:{device}@{server}"))
            }
            tag::INTEROP_JID => {
                let user = self.read_string_at()?;
                let device = self.read_int(2)?;
                let integrator = self.read_int(2)?;
                let before_server = self.index;
                let server = self.read_string_at().unwrap_or_else(|_| {
                    self.index = before_server;
                    "interop".to_owned()
                });
                Ok(format!("{integrator}-{user}:{device}@{server}"))
            }
            tag::HEX_8 | tag::NIBBLE_8 => self.read_packed(string_tag),
            other => Err(DecodeError::InvalidStringTag(other)),
        }
    }

    fn read_node(&mut self) -> Result<Node, DecodeError> {
        let list_tag = self.read_byte()?;
        let list_size = self.read_list_size(list_tag)?;
        let header = self.read_string_at()?;
        if list_size == 0 || header.is_empty() {
            return Err(DecodeError::InvalidNode);
        }

        let mut attrs: Vec<(String, String)> = Vec::with_capacity((list_size - 1) >> 1);
        for _ in 0..(list_size - 1) >> 1 {
            let key = self.read_string_at()?;
            let value = self.read_string_at()?;
            match attrs.iter_mut().find(|(existing, _)| *existing == key) {
                Some(slot) => slot.1 = value,
                None => attrs.push((key, value)),
            }
        }

        let content = if list_size % 2 == 0 {
            match self.read_byte()? {
                list @ (tag::LIST_EMPTY | tag::LIST_8 | tag::LIST_16) => {
                    let size = self.read_list_size(list)?;
                    let mut children = Vec::with_capacity(size.min(1024));
                    for _ in 0..size {
                        children.push(self.read_node()?);
                    }
                    Content::Nodes(children)
                }
                tag::BINARY_8 => {
                    let length = usize::from(self.read_byte()?);
                    Content::Bytes(self.read_bytes(length)?.to_vec())
                }
                tag::BINARY_20 => {
                    let length = self.read_int20()?;
                    Content::Bytes(self.read_bytes(length)?.to_vec())
                }
                tag::BINARY_32 => {
                    let length = self.read_int(4)?;
                    Content::Bytes(self.read_bytes(length)?.to_vec())
                }
                other => Content::Text(self.read_string(other)?),
            }
        } else {
            Content::None
        };

        Ok(Node { tag: header, attrs, content })
    }
}

fn unpack(packed_tag: u8, value: u8) -> Result<char, DecodeError> {
    let byte = match (packed_tag, value) {
        (_, 0..=9) => b'0' + value,
        (tag::NIBBLE_8, 10) => b'-',
        (tag::NIBBLE_8, 11) => b'.',
        (tag::NIBBLE_8, 15) => 0,
        (tag::HEX_8, 10..=15) => b'A' + value - 10,
        _ => return Err(DecodeError::InvalidPacked(value)),
    };
    Ok(char::from(byte))
}
