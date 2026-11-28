<p align="center">
  <img src="assets/banner.svg" alt="iRexusTyps-rs, a native Rust WhatsApp Web multi-device engine" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-25d366?style=flat-square"></a>
  <img alt="Rust edition 2024" src="https://img.shields.io/badge/rust-edition%202024-f74c00?style=flat-square&logo=rust">
  <img alt="Async with tokio" src="https://img.shields.io/badge/async-tokio-2f7fb3?style=flat-square">
  <img alt="No Node.js" src="https://img.shields.io/badge/runtime-no%20Node.js-7a5cc4?style=flat-square">
  <img alt="Status: experimental" src="https://img.shields.io/badge/status-experimental-c98a2c?style=flat-square">
</p>

# iRexusTyps-rs

**iRexusTyps-rs** is a native Rust implementation of the **WhatsApp Web multi-device protocol**: a
**Baileys alternative written in Rust** for building WhatsApp bots and automation without Node.js
or a JavaScript bridge.

Every layer of the stack is implemented in this crate on top of audited primitives
(curve25519-dalek, RustCrypto AES-GCM/AES-CBC/HKDF/HMAC/SHA-2, rustls): the Noise XX handshake,
the binary node codec, the Signal Protocol (X3DH, Double Ratchet, sender keys), media encryption
and the app state (syncd) LTHash. Each layer is checked byte for byte against vectors produced by
the original Baileys and libsignal code, then confirmed against the live WhatsApp servers.

## Features

- **Login**: QR pairing as a linked device, ADV account signature verification, device identity
  signing, session resume, automatic reconnect with exponential backoff.
- **End-to-end encryption**: Signal Protocol 1:1 sessions (pkmsg and msg), group sender keys
  (skmsg), pre-key generation and upload, retry receipts with key bundles.
- **Messaging**: text, quotes, mentions, revoke, delivery receipts, group and private chats,
  fan-out to every device of the recipient and to your own devices.
- **Media**: download and decrypt with MAC and SHA-256 verification, upload through
  `media_conn` with host fallback; image, video, GIF, audio, voice note, document and sticker.
- **Groups**: metadata with admin detection, add, remove, promote, demote, group settings,
  invite code, participant join and leave events.
- **Sync**: history sync download, app state sync (snapshots, patches, external mutations) with
  LTHash and MAC verification on every patch.
- **Storage**: SQLite key store (WAL) for pre-keys, Signal sessions, sender keys and app state;
  credentials written atomically.

## Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="Layered architecture of iRexusTyps-rs: client, Signal layer, binary codec, Noise transport, WebSocket over TLS, media and key store" width="85%">
</p>

| Module | Responsibility |
|---|---|
| `socket.rs` | WebSocket, Noise transport, QR rotation, keepalive, IQ queries |
| `noise.rs` | `Noise_XX_25519_AESGCM_SHA256` handshake, certificate chain, framing |
| `binary` | WhatsApp binary XML codec: token dictionaries, JID forms, nibble and hex packing |
| `signal.rs` | X3DH, Double Ratchet, session records |
| `group.rs` | Sender key distribution and group cipher |
| `groups.rs` | Group metadata, participants and notifications |
| `appstate.rs` | Syncd mutation keys, LTHash, snapshot and patch MACs |
| `media.rs` | Media keys, AES-CBC with HMAC, upload and download |
| `client.rs` | High level client: events, sending, receipts, retries, groups, sync |

## Quick start

Add the crate from GitHub:

```toml
[dependencies]
irexustyps = { git = "https://github.com/iReexus/iRexusTyps-rs" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

A complete ping bot ([`examples/ping.rs`](examples/ping.rs)):

```rust
use std::path::Path;

use irexustyps::client::{Client, ClientEvent};
use irexustyps::payload::DEFAULT_WA_VERSION;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (client, mut events, task) = Client::start(Path::new("session"), DEFAULT_WA_VERSION).await?;
    while let Some(event) = events.recv().await {
        match event {
            ClientEvent::Qr(qr) => println!("scan this QR with WhatsApp > Linked devices: {qr}"),
            ClientEvent::Connected(me) => println!("connected as {}", me.id),
            ClientEvent::Message { message, .. } if message.text() == Some("!ping") => {
                client.send_text(&message.chat, "pong", Some(&message)).await?;
            }
            _ => {}
        }
    }
    task.await??;
    Ok(())
}
```

The repository also ships a fuller example that renders the QR in the terminal and answers
`.resp` with respond time, server ping, CPU and RAM:

```sh
cargo run --release --example bot
```

Credentials and keys live in the session directory (`creds.json`, `keys.db`). Keep it private:
anyone with these files can act as your linked device.

## Verification status

| Layer | State | Verified against |
|---|---|---|
| Binary node codec (tokens, nibble/hex packing, JID forms, zlib frames) | done | byte-for-byte vectors from Baileys `encodeBinaryNode` / `decodeBinaryNode` |
| X25519, XEdDSA sign/verify | done | libsignal signatures and agreements from Baileys `Curve` |
| Noise XX handshake, transport, framing, routing intro | done | Baileys `makeNoiseHandler` transcript + live server |
| Server certificate chain verification | done | live server |
| Registration ClientPayload and QR generation | done | live server returns `pair-device` refs |
| Pair success, ADV HMAC and account signature checks, device identity signing | done | Baileys `configureSuccessfulPairing` vectors; Rust signatures verified by libsignal; live phone pairing |
| Login with stored session, pre-key upload | done | Baileys `getNextPreKeysNode` vectors; live server accepted 812 pre-keys |
| Signal 1:1 sessions (X3DH, Double Ratchet) | done | libsignal vectors; bidirectional ratchet exchange against libsignal; live |
| Sender keys, group send with key fan-out | done | Baileys `GroupCipher` vectors in both directions; live |
| Retry receipts | done | live: sender re-sent undecryptable group messages |
| Media encrypt, decrypt, upload, download | done | Baileys `encryptedStream` vectors for 7 media types; live upload delivered and read |
| History sync | done | live |
| App state sync (LTHash, MACs) | done | Baileys `encodeSyncdPatch` and whatsapp-rust-bridge LTHash vectors; live: 5 collections, 1244 mutations |
| Group management API, participant events, mentions, revoke | done, live check pending | unit tests |

| Presence, chat state, read receipts, reactions, edits | done, live check pending | unit tests |
| Media thumbnails, dimensions, duration, waveform, animated stickers (caller supplied) | done | unit tests |
| LID to phone number mapping (messages, group metadata, usync) | done | unit tests |
| Incoming calls (ack, event, reject), profile pictures, block and unblock | done, live check pending | unit tests |

| Pairing code login (phone number, 8 character code) | done, live check pending | Baileys crockford, PBKDF2 and AES-CTR values; simulated primary handshake |

| Privacy tokens: stored from notifications, attached to 1:1 messages within the 28 day window | done, live check pending | unit tests |
| Own sender key rotation when a member leaves or is removed | done | |

Not implemented yet: issuing our own privacy tokens, newsletters, polls.

## How parity is verified

`oracle/` holds development-only Node scripts that run the original Baileys and libsignal code to
produce the reference vectors under `tests/vectors/`. The runtime crate never needs Node.
`$BAILEYS` is a local checkout of Baileys with its dependencies installed.

```sh
node oracle/gen-tokens.mjs $BAILEYS/lib src/binary/tokens.rs
node oracle/gen-binary-vectors.mjs $BAILEYS/lib tests/vectors/binary.json
node oracle/gen-noise-vectors.mjs $BAILEYS/lib tests/vectors/noise.json
node oracle/gen-pairing-vectors.mjs $BAILEYS/lib tests/vectors/pairing.json
node oracle/gen-prekey-vectors.mjs $BAILEYS/lib tests/vectors/prekeys.json
node oracle/gen-signal-vectors.mjs $BAILEYS tests/vectors/signal.json
node oracle/gen-group-vectors.mjs $BAILEYS/lib tests/vectors/group.json
node oracle/gen-media-vectors.mjs $BAILEYS/lib tests/vectors/media.json
node oracle/gen-appstate-vectors.mjs $BAILEYS/lib tests/vectors/appstate.json
cargo test
```

Where Baileys is lenient, this crate is strict: media MACs and hashes, app state MACs and LTHash
are always verified.

## Protocol notes

- The WhatsApp Web version is passed to `Client::start`. `payload::DEFAULT_WA_VERSION` tracks
  the value published in Baileys master; a server `<failure reason="405">` means it must be bumped.
- `proto/WAProto.proto` is taken from Baileys and compiled at build time with prost and
  protox (no `protoc` needed). The upstream file declares `proto3` but its content is proto2
  (23 enums start at non-zero values), so this copy declares `proto2` and labels the 27
  previously unlabeled fields `optional`.

## Disclaimer

This project is not affiliated with, endorsed by or connected to WhatsApp or Meta. "WhatsApp" is
a trademark of its owner. The protocol was implemented through interoperability research for
educational and personal automation use. Automating a WhatsApp account may violate the WhatsApp
Terms of Service and can get the number banned. Do not use it for spam, bulk messaging or
stalkerware.

## License

[MIT](LICENSE). `proto/WAProto.proto` is derived from Baileys and keeps its original MIT license,
reproduced in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
