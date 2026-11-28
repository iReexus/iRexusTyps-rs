# iRexusTyps-rs

Native Rust implementation of the WhatsApp Web multi-device protocol, written as the
successor of [iRexusTyps](https://github.com/iReexus/iRexusTyps) (a Baileys v7 fork).
No Node.js, no JavaScript bridge: every protocol layer is implemented in this crate on
top of audited primitives (curve25519-dalek, RustCrypto AES-GCM/HKDF/SHA-2, rustls).

## Status

| Layer | State | Verified against |
|---|---|---|
| Binary node codec (tokens, nibble/hex packing, JID forms, zlib frames) | done | byte-for-byte vectors from Baileys `encodeBinaryNode` / `decodeBinaryNode` |
| X25519, XEdDSA sign/verify | done | libsignal signatures and agreements from Baileys `Curve` |
| Noise XX handshake, transport, framing, routing intro | done | Baileys `makeNoiseHandler` transcript + live server |
| Server certificate chain verification | done | live server |
| Registration ClientPayload and QR generation | done | live server returns `pair-device` refs |
| Keepalive | done | live server answers `w:p` ping |
| Pair success, ADV HMAC and account signature checks, device identity signing | done | Baileys `configureSuccessfulPairing` vectors; Rust signatures verified by libsignal |
| Restart after pairing, login with stored session, passive active | done | live phone pairing |
| IQ queries, pre-key generation and upload, notification acks | done | Baileys `getNextPreKeysNode` vectors; live server accepted 812 pre-keys |
| Reconnect with exponential backoff | done | |
| Key store (SQLite, `session-rs/keys.db`) | done | |
| Signal 1:1 sessions (X3DH, Double Ratchet), pkmsg/msg encrypt and decrypt | done | libsignal pkmsg vectors; bidirectional ratchet ping-pong against libsignal; live phone |
| Incoming messages: decrypt, receipts, acks, peer message storage | done | live |
| Sending 1:1 text: usync devices, pre-key bundles, device fan-out, own-device DSM | done, live reply delivered and read | |
| Sender keys: group decrypt, distribution processing, group send with key fan-out | done, live group reply delivered and read | Baileys `GroupCipher` vectors both directions |
| Retry receipts (with key bundle from the second retry), nack after retry | done | live: sender re-sent undecryptable group messages |
| Media download and decrypt (MAC and SHA-256 verified), media encrypt | done | Baileys `encryptedStream` vectors for 7 media types |
| History sync download and inflate, app state sync key storage, hist_sync receipt | done | live: 78 + 17 conversations |
| Media upload (media_conn, host fallback, conn refresh), image/video/audio/document/sticker messages | done | live: `.echo` image delivered and read |
| App state sync: snapshots, patches, external mutations, LTHash and MAC verification | done | Baileys `encodeSyncdPatch` + whatsapp-rust-bridge LTHash vectors; live: 5 collections, 1244 mutations, all MACs verified |
| Bot feature port (28 commands and services) | next | |
| Media upload/download, app state sync | planned | |

The example bot answers only `.resp` (respond time, WA server ping, CPU and RAM). Every other
message is decrypted, receipted and logged without a reply. Decrypted peer messages from the primary phone
(app state keys, history sync) are stored in the key store for later processing.

## Try it

```sh
cargo run --release --example bot
```

Set `RUST_LOG=debug` for more detail.

Credentials are generated in `session-rs/creds.json` (git-ignored). This never touches a
Baileys `session/` directory.

The WhatsApp Web version is passed to `Socket::connect`. `payload::DEFAULT_WA_VERSION`
tracks the value published in Baileys master; a server `<failure reason="405">` means it
must be bumped.

## Parity oracle

`oracle/` holds development-only Node scripts that run the original Baileys code to produce
the reference vectors under `tests/vectors/`. The runtime crate never needs Node.

```sh
node oracle/gen-tokens.mjs ../iRexusTyps/lib/WABinary/constants.js src/binary/tokens.rs
node oracle/gen-binary-vectors.mjs ../iRexusTyps/lib tests/vectors/binary.json
node oracle/gen-noise-vectors.mjs ../iRexusTyps/lib tests/vectors/noise.json
node oracle/gen-pairing-vectors.mjs ../iRexusTyps/lib tests/vectors/pairing.json
node oracle/gen-prekey-vectors.mjs ../iRexusTyps/lib tests/vectors/prekeys.json
node oracle/gen-signal-vectors.mjs ../iRexusTyps tests/vectors/signal.json
node oracle/gen-group-vectors.mjs ../iRexusTyps/lib tests/vectors/group.json
node oracle/gen-media-vectors.mjs ../iRexusTyps/lib tests/vectors/media.json
node oracle/gen-appstate-vectors.mjs ../iRexusTyps/lib tests/vectors/appstate.json
cargo test
```

## Protobuf

`proto/WAProto.proto` is copied from iRexusTyps and compiled at build time with
prost + protox (no `protoc` needed). The upstream file declares `proto3` but its content is
proto2 (23 enums start at non-zero values), so this copy declares `proto2` and labels the
27 previously unlabeled fields `optional`.
