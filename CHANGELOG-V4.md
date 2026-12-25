# NATBeam v4 — Architecture, Security & Performance Upgrade

## Cryptography & Protocol (Web + Android)
- Added NATBeam v4 session KDF (`derivePairSessionKeysV4`) with room-capability PSK mixing, device `instanceId` and `isHost` transcript binding, and explicit role-bound signatures (`NATBeam-PeerKey-v4`).
- Added forward-secrecy epoch ratcheting (`ratchetSessionKeysV4` + `session:rekey`) rotating directional keys every 512 MiB or 15 minutes with automatic chain-key zeroing and replay-window resets.
- Added RFC 6962 domain-separated SHA-256 Merkle tree (`src/core/merkle.ts` + `NatBeamCrypto.computeMerkleRootHex`) and compact chunk bitmaps (`file:resume`, `file:ack`) for resumable verified transfers.
- Added byte-for-byte cross-platform fixed test vectors in `src/core/v4Crypto.test.ts` and `NatBeamProtocolTest.kt`.

## Performance, Storage & Transport Hardening
- **Android `TempTransferStorage.kt`:** Replaced per-chunk `RandomAccessFile` open/close thrashing with a pooled writer map (~32,000 fewer syscalls on a 2 GB transfer).
- **Android `DirectLanTransport.kt`:** Added lean v4 framing (`0x11` / `0x12`) to eliminate redundant double AES-256-GCM encryption once pairwise AEAD is established.
- **Android `LocalWebServer.kt`:** Fixed cumulative WebSocket continuation-frame memory DoS and added ephemeral 256-bit token-authenticated HTTP `Range` (`206 Partial Content`) streaming at `/dl/<token>` for zero-RAM multi-GB hotspot downloads.
- **Android `SecureSettingsStore.kt`:** Added hardware-backed `AndroidKeyStore` ECDSA P-256 identity keypair support (`getOrCreateHardwareIdentityKeyPair`).
- **Browser `src/core/downloads.ts` & `src/core/settings.ts`:** Added Origin Private File System (OPFS) zero-RAM streaming sink and per-room IndexedDB host identity isolation for multi-tab safety.

## Build & Maintainability
- Added `scripts/sync-android-templates.mjs` (`npm run sync:android`) to deterministically generate `src/android/files/*.ts` from `android/**`, eliminating 540 KB of manual template drift.
- Pruned unused starter dependencies (`@google/genai`, `express`, `dotenv`, `@types/express`) from `package.json`.
