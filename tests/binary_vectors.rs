use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use irexustyps::binary::{Content, DecodeError, Node, decode, encode};
use serde_json::Value;

fn node_from_json(value: &Value) -> Node {
    let attrs = value["attrs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| (pair[0].as_str().unwrap().to_owned(), pair[1].as_str().unwrap().to_owned()))
        .collect();
    let content = match &value["content"] {
        Value::Null => Content::None,
        content if content.get("text").is_some() => Content::Text(content["text"].as_str().unwrap().to_owned()),
        content if content.get("bytes").is_some() => Content::Bytes(hex::decode(content["bytes"].as_str().unwrap()).unwrap()),
        content => Content::Nodes(content["nodes"].as_array().unwrap().iter().map(node_from_json).collect()),
    };
    Node { tag: value["tag"].as_str().unwrap().to_owned(), attrs, content }
}

fn vectors() -> Vec<Value> {
    serde_json::from_str(include_str!("vectors/binary.json")).unwrap()
}

#[test]
fn encoder_matches_baileys_bytes() {
    for vector in vectors() {
        let node = node_from_json(&vector["input"]);
        let encoded = hex::encode(encode(&node).unwrap());
        assert_eq!(encoded, vector["encoded"].as_str().unwrap(), "tag {}", node.tag);
    }
}

#[test]
fn decoder_matches_baileys_output() {
    for vector in vectors() {
        let frame = hex::decode(vector["encoded"].as_str().unwrap()).unwrap();
        let expected = node_from_json(&vector["decoded"]);
        assert_eq!(decode(&frame).unwrap(), expected, "tag {}", expected.tag);
    }
}

#[test]
fn binary_32_roundtrip() {
    let node = Node {
        tag: "enc".into(),
        attrs: vec![],
        content: Content::Bytes(vec![7; (1 << 20) + 5]),
    };
    let frame = encode(&node).unwrap();
    assert_eq!(frame[4], 254);
    assert_eq!(decode(&frame).unwrap(), node);
}

#[test]
fn decodes_compressed_frame() {
    let node = Node {
        tag: "iq".into(),
        attrs: vec![("id".into(), "abc.1-2".into())],
        content: Content::Text("hello".into()),
    };
    let plain = encode(&node).unwrap();
    let mut compressor = ZlibEncoder::new(Vec::new(), Compression::default());
    compressor.write_all(&plain[1..]).unwrap();
    let mut frame = vec![2];
    frame.extend(compressor.finish().unwrap());
    let expected = Node { content: Content::Bytes(b"hello".to_vec()), ..node };
    assert_eq!(decode(&frame).unwrap(), expected);
}

#[test]
fn rejects_truncated_and_empty_frames() {
    let frame = encode(&Node { tag: "iq".into(), attrs: vec![("id".into(), "x".repeat(50))], content: Content::None }).unwrap();
    assert_eq!(decode(&frame[..frame.len() - 3]), Err(DecodeError::EndOfStream));
    assert_eq!(decode(&[]), Err(DecodeError::EmptyFrame));
    assert_eq!(decode(&[0, 0, 1]), Err(DecodeError::InvalidNode));
}
