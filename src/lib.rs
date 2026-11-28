pub mod auth;
pub mod binary;
pub mod crypto;
pub mod noise;
pub mod pairing;
pub mod payload;
pub mod socket;
mod serde_b64;

#[allow(clippy::all, clippy::pedantic)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/proto.rs"));
}
