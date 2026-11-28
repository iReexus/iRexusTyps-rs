pub mod appstate;
pub mod auth;
pub mod binary;
pub mod client;
pub mod crypto;
pub mod group;
pub mod groups;
pub mod history;
pub mod media;
pub mod message;
pub mod noise;
pub mod pairing;
pub mod pairing_code;
pub mod signal;
pub mod payload;
pub mod prekeys;
pub mod socket;
pub mod store;
mod serde_b64;

#[allow(clippy::all, clippy::pedantic)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/proto.rs"));
}
