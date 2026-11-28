use std::io::Read;

use flate2::read::ZlibDecoder;
use prost::Message as _;

use crate::media::{self, MediaError, MediaRef};
use crate::proto::HistorySync;
use crate::proto::message::HistorySyncNotification;

pub const MAX_INFLATED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    #[error("media: {0}")]
    Media(#[from] MediaError),
    #[error("inflate: {0}")]
    Inflate(#[from] std::io::Error),
    #[error("history payload is larger than {MAX_INFLATED_BYTES} bytes")]
    TooLarge,
    #[error("protobuf: {0}")]
    Proto(#[from] prost::DecodeError),
}

pub fn inflate(compressed: &[u8]) -> Result<HistorySync, HistoryError> {
    let mut inflated = Vec::new();
    ZlibDecoder::new(compressed).take(MAX_INFLATED_BYTES + 1).read_to_end(&mut inflated)?;
    if inflated.len() as u64 > MAX_INFLATED_BYTES {
        return Err(HistoryError::TooLarge);
    }
    Ok(HistorySync::decode(inflated.as_slice())?)
}

pub async fn fetch(http: &reqwest::Client, notification: &HistorySyncNotification) -> Result<HistorySync, HistoryError> {
    if let Some(inline) = &notification.initial_hist_bootstrap_inline_payload {
        return inflate(inline);
    }
    let reference = MediaRef {
        media_type: "md-msg-hist",
        url: None,
        direct_path: notification.direct_path.clone(),
        media_key: notification.media_key.clone().unwrap_or_default(),
        file_sha256: notification.file_sha256.clone(),
        file_enc_sha256: notification.file_enc_sha256.clone(),
        mimetype: None,
    };
    inflate(&media::download(http, &reference).await?)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use super::*;

    #[test]
    fn inflates_history_sync_payload() {
        let history = HistorySync { sync_type: Some(1), chunk_order: Some(3), ..Default::default() };
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&history.encode_to_vec()).unwrap();
        let decoded = inflate(&encoder.finish().unwrap()).unwrap();
        assert_eq!((decoded.sync_type, decoded.chunk_order), (Some(1), Some(3)));
        assert!(inflate(b"not zlib").is_err());
    }
}
