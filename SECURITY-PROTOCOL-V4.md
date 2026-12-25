# NATBeam Security Protocol v4 (Upgrade Specification)

NATBeam v4 builds directly on v3's pairwise P-256 ECDH + HKDF-SHA256 + AES-256-GCM architecture and resolves the remaining cryptographic, I/O, and memory-wall limitations identified in the v3 security review.

## 1. Role-Bound & Instance-Bound Ephemeral Signatures (`NATBeam-PeerKey-v4`)

Each endpoint signs:

```
NATBeam-PeerKey-v4
4
<UPPERCASE-ROOM>
<initiator|responder>
<INSTANCE-ID>
<IS-HOST: 1|0>
<IDENTITY-PUBLIC-KEY-B64U>
<EPHEMERAL-ECDH-PUBLIC-KEY-B64U>
<NONCE-B64U>
```

This eliminates role-confusion and cross-instance replay between devices sharing a room.

## 2. Capability-Mixed HKDF-SHA256 & Forward-Secrecy Epoch Ratchet

* **PSK Mixing:** `IKM = ecdhSharedSecret(32B) || roomKeyBytes(32B)` extracted with `salt = SHA-256("NATBeam-HKDF-Salt-v4")`. Session keys now cryptographically prove possession of *both* the ephemeral ECDH secret and the room invitation capability.
* **Canonical Transcript (`NATBeam-Session-Transcript-v4`):** Binds room, lexicographically ordered identity keys, ephemeral ECDH keys, nonces, device `instanceId`s, and `isHost` flags.
* **5 Derived Keys:** `low-to-high-control`, `high-to-low-control`, `low-to-high-data`, `high-to-low-data`, and `ratchet-chain`.
* **Automatic Epoch Rekeying (`session:rekey`):** Every 512 MiB or 15 minutes, both peers invoke `ratchetSessionKeysV4()` using `salt = SHA-256("NATBeam-Ratchet-v4|<epoch>|<transcriptHashB64u>")`, deriving fresh directional keys and a new `ratchet-chain` key, zeroing the old chain key, and resetting all nonce/replay windows.

## 3. Domain-Separated Chunk Merkle Tree & Authenticated Resume

* Leaf hash: `SHA-256(0x00 || chunkBytes)`
* Internal node hash: `SHA-256(0x01 || left || right)` (odd trailing node duplicated)
* Compact base64url chunk bitmaps (`file:resume`, `file:ack`) allow interrupted transfers to resume from verified chunks without restarting from 0%.

## 4. Platform Hardening

* **Android Hardware Keystore ECDSA:** `SecureSettingsStore.getOrCreateHardwareIdentityKeyPair()` generates P-256 ECDSA keys directly inside `AndroidKeyStore` (TEE/StrongBox) when available.
* **Browser Per-Room IndexedDB Identities:** Host identities are keyed by `room:<CODE>` (capped at 12 slots) so multi-tab sessions never overwrite active `seq` counters.
* **Android Direct LAN Lean Framing (`0x11` / `0x12`):** Eliminates redundant outer room-key AES-GCM encryption once pairwise AEAD keys are active, roughly halving LAN CPU overhead.
* **Android `LocalWebServer` Hardening & Zero-RAM `/dl/<token>` Bridge:** Enforces cumulative WebSocket fragmentation limits (mitigating heap-exhaustion DoS) and provides ephemeral 256-bit token-authenticated HTTP `Range` (206 Partial Content) streaming for multi-GB hotspot downloads.
* **Browser OPFS Zero-RAM Staging (`src/core/downloads.ts`):** Streams chunks to the Origin Private File System on Safari/Firefox/mobile HTTPS clients without holding multi-GB `Blob`s in RAM.
