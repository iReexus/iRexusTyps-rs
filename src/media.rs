use crate::crypto;
use crate::proto::Message;

const MAC_LENGTH: usize = 10;
const DEFAULT_HOST: &str = "mmg.whatsapp.net";
const ORIGIN: &str = "https://web.whatsapp.com";
pub const MAX_DOWNLOAD_BYTES: usize = 100 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error("unknown media type {0}")]
    UnknownType(String),
    #[error("media key must be 32 bytes")]
    InvalidKey,
    #[error("encrypted media is too short")]
    TooShort,
    #[error("media mac mismatch")]
    BadMac,
    #[error("media hash mismatch")]
    BadHash,
    #[error("media padding is invalid")]
    Decrypt,
    #[error("message has no downloadable media")]
    NoMedia,
    #[error("media is larger than {MAX_DOWNLOAD_BYTES} bytes")]
    TooLarge,
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("media server answered {0}")]
    Status(reqwest::StatusCode),
}

pub fn hkdf_info(media_type: &str) -> Option<&'static str> {
    Some(match media_type {
        "audio" | "ptt" => "WhatsApp Audio Keys",
        "document" => "WhatsApp Document Keys",
        "gif" | "video" | "ptv" => "WhatsApp Video Keys",
        "image" | "product" | "sticker" | "biz-cover-photo" => "WhatsApp Image Keys",
        "thumbnail-document" => "WhatsApp Document Thumbnail Keys",
        "thumbnail-image" => "WhatsApp Image Thumbnail Keys",
        "thumbnail-video" => "WhatsApp Video Thumbnail Keys",
        "thumbnail-link" => "WhatsApp Link Thumbnail Keys",
        "md-msg-hist" => "WhatsApp History Keys",
        "md-app-state" => "WhatsApp App State Keys",
        "payment-bg-image" => "WhatsApp Payment Background Keys",
        "ppic" | "product-catalog-image" => "WhatsApp  Keys",
        _ => return None,
    })
}

struct MediaKeys {
    iv: [u8; 16],
    cipher: [u8; 32],
    mac: [u8; 32],
}

fn media_keys(media_key: &[u8], media_type: &str) -> Result<MediaKeys, MediaError> {
    let info = hkdf_info(media_type).ok_or_else(|| MediaError::UnknownType(media_type.to_owned()))?;
    if media_key.len() != 32 {
        return Err(MediaError::InvalidKey);
    }
    let expanded = crypto::hkdf_sha256::<112>(media_key, &[], info.as_bytes());
    Ok(MediaKeys {
        iv: expanded[..16].try_into().expect("expanded key holds the iv"),
        cipher: expanded[16..48].try_into().expect("expanded key holds the cipher key"),
        mac: expanded[48..80].try_into().expect("expanded key holds the mac key"),
    })
}

#[derive(Debug, Clone, Default)]
pub struct Expected<'a> {
    pub file_sha256: Option<&'a [u8]>,
    pub file_enc_sha256: Option<&'a [u8]>,
}

pub fn decrypt(encrypted: &[u8], media_key: &[u8], media_type: &str, expected: &Expected) -> Result<Vec<u8>, MediaError> {
    let keys = media_keys(media_key, media_type)?;
    if encrypted.len() < MAC_LENGTH + 16 {
        return Err(MediaError::TooShort);
    }
    if expected.file_enc_sha256.is_some_and(|hash| hash != crypto::sha256(&[encrypted])) {
        return Err(MediaError::BadHash);
    }
    let (ciphertext, mac) = encrypted.split_at(encrypted.len() - MAC_LENGTH);
    if !crypto::hmac_sha256_verify_truncated(&keys.mac, &[&keys.iv[..], ciphertext].concat(), mac) {
        return Err(MediaError::BadMac);
    }
    let plaintext = crypto::aes_cbc_decrypt(&keys.cipher, &keys.iv, ciphertext).map_err(|_| MediaError::Decrypt)?;
    if expected.file_sha256.is_some_and(|hash| hash != crypto::sha256(&[&plaintext])) {
        return Err(MediaError::BadHash);
    }
    Ok(plaintext)
}

#[derive(Debug, Clone)]
pub struct Encrypted {
    pub media_key: [u8; 32],
    pub data: Vec<u8>,
    pub file_sha256: [u8; 32],
    pub file_enc_sha256: [u8; 32],
}

pub fn encrypt(plaintext: &[u8], media_type: &str) -> Result<Encrypted, MediaError> {
    let media_key = crypto::random_bytes::<32>();
    let keys = media_keys(&media_key, media_type)?;
    let mut data = crypto::aes_cbc_encrypt(&keys.cipher, &keys.iv, plaintext);
    let mac = crypto::hmac_sha256(&keys.mac, &[&keys.iv[..], &data].concat());
    data.extend_from_slice(&mac[..MAC_LENGTH]);
    Ok(Encrypted {
        media_key,
        file_enc_sha256: crypto::sha256(&[&data]),
        file_sha256: crypto::sha256(&[plaintext]),
        data,
    })
}

#[derive(Debug, Clone)]
pub struct MediaRef {
    pub media_type: &'static str,
    pub url: Option<String>,
    pub direct_path: Option<String>,
    pub media_key: Vec<u8>,
    pub file_sha256: Option<Vec<u8>>,
    pub file_enc_sha256: Option<Vec<u8>>,
    pub mimetype: Option<String>,
}

macro_rules! media_ref_from {
    ($inner:expr, $media_type:expr) => {
        MediaRef {
            media_type: $media_type,
            url: $inner.url.clone(),
            direct_path: $inner.direct_path.clone(),
            media_key: $inner.media_key.clone().unwrap_or_default(),
            file_sha256: $inner.file_sha256.clone(),
            file_enc_sha256: $inner.file_enc_sha256.clone(),
            mimetype: $inner.mimetype.clone(),
        }
    };
}

pub fn media_ref(message: &Message) -> Option<MediaRef> {
    if let Some(image) = &message.image_message {
        return Some(media_ref_from!(image, "image"));
    }
    if let Some(video) = &message.video_message {
        return Some(media_ref_from!(video, if video.gif_playback == Some(true) { "gif" } else { "video" }));
    }
    if let Some(audio) = &message.audio_message {
        return Some(media_ref_from!(audio, if audio.ptt == Some(true) { "ptt" } else { "audio" }));
    }
    if let Some(document) = &message.document_message {
        return Some(media_ref_from!(document, "document"));
    }
    if let Some(sticker) = &message.sticker_message {
        return Some(media_ref_from!(sticker, "sticker"));
    }
    None
}

pub fn download_url(url: Option<&str>, direct_path: Option<&str>) -> Option<String> {
    match direct_path {
        Some(path) => {
            let host = url
                .and_then(|url| url.strip_prefix("https://"))
                .and_then(|rest| rest.split('/').next())
                .filter(|host| !host.is_empty())
                .unwrap_or(DEFAULT_HOST);
            Some(format!("https://{host}{path}"))
        }
        None => url.map(str::to_owned),
    }
}

pub async fn fetch(http: &reqwest::Client, url: &str) -> Result<Vec<u8>, MediaError> {
    let mut response = http.get(url).header("Origin", ORIGIN).send().await?;
    if !response.status().is_success() {
        return Err(MediaError::Status(response.status()));
    }
    if response.content_length().is_some_and(|length| length > MAX_DOWNLOAD_BYTES as u64) {
        return Err(MediaError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_DOWNLOAD_BYTES {
            return Err(MediaError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub async fn download(http: &reqwest::Client, media: &MediaRef) -> Result<Vec<u8>, MediaError> {
    let url = download_url(media.url.as_deref(), media.direct_path.as_deref()).ok_or(MediaError::NoMedia)?;
    let encrypted = fetch(http, &url).await?;
    decrypt(
        &encrypted,
        &media.media_key,
        media.media_type,
        &Expected { file_sha256: media.file_sha256.as_deref(), file_enc_sha256: media.file_enc_sha256.as_deref() },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_tamper() {
        let encrypted = encrypt(b"sticker bytes", "sticker").unwrap();
        let expected = Expected { file_sha256: Some(&encrypted.file_sha256), file_enc_sha256: Some(&encrypted.file_enc_sha256) };
        assert_eq!(decrypt(&encrypted.data, &encrypted.media_key, "sticker", &expected).unwrap(), b"sticker bytes");
        let mut tampered = encrypted.data.clone();
        tampered[0] ^= 1;
        assert!(matches!(decrypt(&tampered, &encrypted.media_key, "sticker", &Expected::default()), Err(MediaError::BadMac)));
        assert!(matches!(decrypt(&tampered, &encrypted.media_key, "sticker", &expected), Err(MediaError::BadHash)));
        assert!(matches!(decrypt(&encrypted.data, &encrypted.media_key, "video", &Expected::default()), Err(MediaError::BadMac)));
    }

    #[test]
    fn download_url_prefers_direct_path_with_url_host() {
        assert_eq!(
            download_url(Some("https://mmg.whatsapp.net/o1/v/t62?x=1"), Some("/v/t62.7118-24/abc")).as_deref(),
            Some("https://mmg.whatsapp.net/v/t62.7118-24/abc")
        );
        assert_eq!(download_url(None, Some("/d/f")).as_deref(), Some("https://mmg.whatsapp.net/d/f"));
        assert_eq!(download_url(Some("https://x/y"), None).as_deref(), Some("https://x/y"));
    }
}
