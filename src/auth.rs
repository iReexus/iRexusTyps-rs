use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::crypto::{self, KeyPair};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPreKey {
    pub key_id: u32,
    pub key_pair: KeyPair,
    #[serde(with = "crate::serde_b64")]
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Me {
    pub id: String,
    pub lid: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Creds {
    pub noise_key: KeyPair,
    pub signed_identity_key: KeyPair,
    pub signed_pre_key: SignedPreKey,
    pub registration_id: u16,
    #[serde(with = "crate::serde_b64")]
    pub adv_secret_key: [u8; 32],
    pub me: Option<Me>,
    #[serde(default, with = "crate::serde_b64::option")]
    pub account: Option<Vec<u8>>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default = "first_pre_key_id")]
    pub next_pre_key_id: u32,
    #[serde(default = "first_pre_key_id")]
    pub first_unuploaded_pre_key_id: u32,
}

fn first_pre_key_id() -> u32 {
    1
}

impl Creds {
    pub fn generate() -> Self {
        let signed_identity_key = KeyPair::generate();
        let pre_key = KeyPair::generate();
        let signature = signed_identity_key.sign(&crypto::signal_public_key(&pre_key.public));
        let random: [u8; 2] = crypto::random_bytes();
        Self {
            noise_key: KeyPair::generate(),
            signed_identity_key,
            signed_pre_key: SignedPreKey { key_id: 1, key_pair: pre_key, signature },
            registration_id: u16::from_le_bytes(random) & 16383,
            adv_secret_key: crypto::random_bytes(),
            me: None,
            account: None,
            platform: None,
            next_pre_key_id: 1,
            first_unuploaded_pre_key_id: 1,
        }
    }

    pub async fn load_or_generate(path: &Path) -> io::Result<Self> {
        match tokio::fs::read(path).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let creds = Self::generate();
                creds.save(path).await?;
                Ok(creds)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let temporary = path.with_extension("json.tmp");
        tokio::fs::write(&temporary, serde_json::to_vec_pretty(self).map_err(io::Error::other)?).await?;
        tokio::fs::rename(&temporary, path).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_creds_have_valid_pre_key_signature_and_roundtrip() {
        let creds = Creds::generate();
        let prefixed = crypto::signal_public_key(&creds.signed_pre_key.key_pair.public);
        assert!(crypto::xeddsa_verify(&creds.signed_identity_key.public, &prefixed, &creds.signed_pre_key.signature));
        assert!(creds.registration_id < 16384);
        let json = serde_json::to_string(&creds).unwrap();
        assert_eq!(serde_json::from_str::<Creds>(&json).unwrap(), creds);
    }
}
