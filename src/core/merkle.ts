import { Sha256, sha256Bytes } from './sha256';
import { fromBase64Url, toBase64Url } from './protocol';

const TEXT_ENCODER = new TextEncoder();
const EMPTY_MERKLE_SEED = TEXT_ENCODER.encode('NATBeam-Merkle-Empty-v4');

/**
 * Domain-separated leaf hash: SHA-256(0x00 || chunkBytes).
 * Prevents second-preimage attacks between leaf and internal nodes.
 */
export function hashMerkleLeaf(chunk: Uint8Array): Uint8Array {
  const hasher = new Sha256();
  hasher.update(new Uint8Array([0x00]));
  hasher.update(chunk);
  return hasher.digest();
}

/**
 * Domain-separated internal node hash: SHA-256(0x01 || left || right).
 */
export function hashMerkleNode(left: Uint8Array, right: Uint8Array): Uint8Array {
  const hasher = new Sha256();
  hasher.update(new Uint8Array([0x01]));
  hasher.update(left);
  hasher.update(right);
  return hasher.digest();
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Computes the NATBeam v4 SHA-256 Merkle root hex string from ordered chunk digests.
 * Odd levels duplicate the trailing node identically to NatBeamCrypto.computeMerkleRootHex on Android.
 */
export function computeMerkleRootFromLeaves(leaves: readonly Uint8Array[]): string {
  if (leaves.length === 0) {
    return bytesToHex(sha256Bytes(EMPTY_MERKLE_SEED));
  }
  let level: Uint8Array[] = leaves.slice();
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(hashMerkleNode(left, right));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

export function computeMerkleRootHex(chunks: readonly Uint8Array[]): string {
  return computeMerkleRootFromLeaves(chunks.map((c) => hashMerkleLeaf(c)));
}

/**
 * Incremental collector that stores only 32-byte chunk digests (O(N/chunkSize) RAM)
 * so multi-GB files can compute a Merkle root without keeping chunk payloads in memory.
 */
export class IncrementalMerkleTree {
  private readonly leaves: Uint8Array[] = [];

  addChunk(chunk: Uint8Array): Uint8Array {
    const leaf = hashMerkleLeaf(chunk);
    this.leaves.push(leaf);
    return leaf;
  }

  setLeaf(index: number, chunk: Uint8Array): Uint8Array {
    const leaf = hashMerkleLeaf(chunk);
    this.leaves[index] = leaf;
    return leaf;
  }

  get leafCount(): number {
    return this.leaves.length;
  }

  digestHex(): string {
    return computeMerkleRootFromLeaves(this.leaves);
  }
}

/**
 * Compact base64url chunk-completion bitmap for authenticated v4 transfer resume.
 */
export function encodeChunkBitmap(received: ReadonlySet<number>, totalChunks: number): string {
  if (totalChunks <= 0) return '';
  const byteLen = Math.ceil(totalChunks / 8);
  const buf = new Uint8Array(byteLen);
  for (const idx of received) {
    if (idx >= 0 && idx < totalChunks) {
      buf[idx >>> 3] |= 1 << (idx & 7);
    }
  }
  return toBase64Url(buf);
}

export function decodeChunkBitmap(encoded: string, totalChunks: number): Set<number> {
  const out = new Set<number>();
  if (!encoded || totalChunks <= 0) return out;
  const buf = fromBase64Url(encoded);
  const limit = Math.min(totalChunks, buf.byteLength * 8);
  for (let i = 0; i < limit; i++) {
    if ((buf[i >>> 3] & (1 << (i & 7))) !== 0) {
      out.add(i);
    }
  }
  return out;
}
