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
| Pair success, device identity signing | next | |
| Login with stored session, pre-key upload | planned | |
| Signal sessions, message encrypt/decrypt, sender keys | planned | |
| Media upload/download, app state sync | planned | |

Do not scan the QR yet: pair-success handling is the next milestone, so the phone will
report a failed link.

## Try it

```sh
cargo run --example qr
```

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
cargo test
```

## Protobuf

`proto/WAProto.proto` is copied from iRexusTyps and compiled at build time with
prost + protox (no `protoc` needed). The upstream file declares `proto3` but its content is
proto2 (23 enums start at non-zero values), so this copy declares `proto2` and labels the
27 previously unlabeled fields `optional`.
