import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decryptControlMessage,
  decryptSessionDataChunk,
  deriveEcdhSharedX32,
  derivePairSessionKeysV4,
  encryptControlMessage,
  encryptSessionDataChunk,
  generateEcdhKeypair,
  generateIdentityKeypair,
  ratchetSessionKeysV4,
} from './crypto';
import { fromBase64Url } from './protocol';
import {
  computeMerkleRootHex,
  decodeChunkBitmap,
  encodeChunkBitmap,
  IncrementalMerkleTree,
} from './merkle';
import type { ControlMessage } from './types';

const ROOM = 'ABCD-2345';

test('v4 PSK-mixed HKDF produces matching directional keys, SAS, and epoch ratchet on both peers', async () => {
  const aId = await generateIdentityKeypair();
  const bId = await generateIdentityKeypair();
  const aEcdh = await generateEcdhKeypair();
  const bEcdh = await generateEcdhKeypair();
  const roomKey = Uint8Array.from({ length: 32 }, (_, i) => i + 32);
  const aShared = await deriveEcdhSharedX32(aEcdh.privateKey, bEcdh.pubB64u);
  const bShared = await deriveEcdhSharedX32(bEcdh.privateKey, aEcdh.pubB64u);

  const a0 = await derivePairSessionKeysV4(
    ROOM, aShared, roomKey, aId.pubB64u, bId.pubB64u,
    aEcdh.pubB64u, bEcdh.pubB64u, 'nonce-a', 'nonce-b',
    'inst-a', 'inst-b', true, false,
  );
  const b0 = await derivePairSessionKeysV4(
    ROOM, bShared, roomKey, bId.pubB64u, aId.pubB64u,
    bEcdh.pubB64u, aEcdh.pubB64u, 'nonce-b', 'nonce-a',
    'inst-b', 'inst-a', false, true,
  );

  assert.equal(a0.transcriptHashB64u, b0.transcriptHashB64u);
  assert.deepEqual(a0.sasWords, b0.sasWords);

  const msg0: ControlMessage = { kind: 'file:ack', id: 'xfer-1', contiguousChunks: 42 };
  const env0 = await encryptControlMessage(a0.sendControlKey, msg0, a0.sendControlNonces);
  const dec0 = await decryptControlMessage(b0.receiveControlKey, env0, b0.receiveControlReplay);
  assert.deepEqual(dec0, msg0);

  // Epoch 1 forward-secrecy ratchet
  const a1 = await ratchetSessionKeysV4(a0);
  const b1 = await ratchetSessionKeysV4(b0);
  assert.equal(a1.epoch, 1);
  assert.equal(b1.epoch, 1);

  const payload = new TextEncoder().encode('NATBeam v4 ratcheted chunk');
  const chunk = await encryptSessionDataChunk(a1.sendDataKey, a1.sendDataNonces, 'xfer-1', 7, payload);
  const opened = await decryptSessionDataChunk(
    b1.receiveDataKey, b1.receiveDataReplay, 'xfer-1', 7, chunk.iv, chunk.ciphertext,
  );
  assert.deepEqual(opened, payload);

  // Old epoch keys must reject new epoch ciphertext
  await assert.rejects(() =>
    decryptSessionDataChunk(b0.receiveDataKey, b0.receiveDataReplay, 'xfer-1', 7, chunk.iv, chunk.ciphertext),
  );
});

test('v4 HKDF and epoch ratchet match cross-platform Android fixed test vectors', async () => {
  const shared = Uint8Array.from({ length: 32 }, (_, i) => i);
  const roomKey = Uint8Array.from({ length: 32 }, (_, i) => i + 32);
  const keys = await derivePairSessionKeysV4(
    ROOM, shared, roomKey, 'A-Identity', 'B-Identity',
    'A-ECDH', 'B-ECDH', 'AAA', 'BBB', 'inst-A', 'inst-B', true, false,
  );

  assert.equal(keys.transcriptHashB64u, 'eY3xY3M7cdZ1MntldA8GVLgvMttiyMQ4VG76-AMDj14');

  const expectedCtrlKey = await crypto.subtle.importKey(
    'raw',
    fromBase64Url('XMy7CdmCeHdY9w9TUf9Y37VI3KJeaamiCzc572m3Ahs'),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  const iv = new Uint8Array(12);
  const aad = new TextEncoder().encode('NATBeam-Control-v3|0');
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    keys.sendControlKey,
    new TextEncoder().encode('v4-vector'),
  ));
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    expectedCtrlKey,
    ct,
  );
  assert.equal(new TextDecoder().decode(pt), 'v4-vector');

  const ratcheted = await ratchetSessionKeysV4(keys);
  const expectedR1Key = await crypto.subtle.importKey(
    'raw',
    fromBase64Url('tQgsw6NHiUOlw2OIxx8possXVuFpfdQR5JUpvK5KWX8'),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  const ct1 = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    ratcheted.sendControlKey,
    new TextEncoder().encode('v4-ratchet'),
  ));
  const pt1 = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    expectedR1Key,
    ct1,
  );
  assert.equal(new TextDecoder().decode(pt1), 'v4-ratchet');
});

test('v4 Merkle root and chunk bitmap round-trip match Android fixed vectors', () => {
  const enc = new TextEncoder();
  const chunks = [enc.encode('chunk-0'), enc.encode('chunk-1'), enc.encode('chunk-2')];
  const root = computeMerkleRootHex(chunks);
  assert.equal(root, 'ab4d61f602b0e4608a2b1d9a02258df848132ff759a1467747712d84e711e3c6');

  const tree = new IncrementalMerkleTree();
  chunks.forEach((c) => tree.addChunk(c));
  assert.equal(tree.digestHex(), root);

  const received = new Set([0, 2, 5, 19]);
  const encoded = encodeChunkBitmap(received, 24);
  const decoded = decodeChunkBitmap(encoded, 24);
  assert.deepEqual(decoded, received);
});
