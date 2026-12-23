/**
 * CleanImage Pure-TypeScript Zero-Dependency BLAKE3 Cryptographic Hash Function
 * Conforms to the official BLAKE3 specification (IV, 7-round G compression, Merkle tree chaining, XOF).
 */
import type { HashFunction } from '../interfaces.ts';

const OUT_LEN = 32;
const BLOCK_LEN = 64;
const CHUNK_LEN = 1024;

const CHUNK_START = 1 << 0;
const CHUNK_END = 1 << 1;
const PARENT = 1 << 2;
const ROOT = 1 << 3;

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(state: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 16) >>> 0;
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 12) >>> 0;
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 8) >>> 0;
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 7) >>> 0;
}

function round(state: Uint32Array, m: Uint32Array): void {
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function permute(m: Uint32Array): Uint32Array {
  const out = new Uint32Array(16);
  for (let i = 0; i < 16; i++) out[i] = m[MSG_PERMUTATION[i]];
  return out;
}

function wordsFromLittleEndianBytes(bytes: Uint8Array): Uint32Array {
  const words = new Uint32Array(16);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = 0; i < 16; i++) {
    words[i] = view.getUint32(i * 4, true);
  }
  return words;
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: bigint,
  blockLen: number,
  flags: number,
): Uint32Array {
  const state = new Uint32Array([
    cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
    IV[0], IV[1], IV[2], IV[3],
    Number(counter & 0xffffffffn),
    Number((counter >> 32n) & 0xffffffffn),
    blockLen >>> 0,
    flags >>> 0,
  ]);

  let m = new Uint32Array(blockWords);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m);

  for (let i = 0; i < 8; i++) {
    state[i] = (state[i] ^ state[i + 8]) >>> 0;
    state[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }
  return state;
}

interface OutputNode {
  readonly inputCv: Uint32Array;
  readonly blockWords: Uint32Array;
  readonly counter: bigint;
  readonly blockLen: number;
  readonly flags: number;
}

function chainingValue(node: OutputNode): Uint32Array {
  return compress(node.inputCv, node.blockWords, node.counter, node.blockLen, node.flags).slice(0, 8);
}

function rootOutputBytes(node: OutputNode, outLen: number): Uint8Array {
  const out = new Uint8Array(outLen);
  let offset = 0;
  let blockCounter = 0n;
  while (offset < outLen) {
    const words = compress(
      node.inputCv,
      node.blockWords,
      blockCounter,
      node.blockLen,
      node.flags | ROOT,
    );
    const blockBytes = new Uint8Array(64);
    const view = new DataView(blockBytes.buffer);
    for (let i = 0; i < 16; i++) view.setUint32(i * 4, words[i], true);
    const take = Math.min(64, outLen - offset);
    out.set(blockBytes.subarray(0, take), offset);
    offset += take;
    blockCounter += 1n;
  }
  return out;
}

function parentOutput(leftCv: Uint32Array, rightCv: Uint32Array, keyWords: Uint32Array, flags: number): OutputNode {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv, 0);
  blockWords.set(rightCv, 8);
  return { inputCv: keyWords, blockWords, counter: 0n, blockLen: BLOCK_LEN, flags: flags | PARENT };
}

class ChunkState {
  public cv: Uint32Array;
  public readonly chunkCounter: bigint;
  public readonly block = new Uint8Array(BLOCK_LEN);
  public blockLen = 0;
  public blocksCompressed = 0;
  public readonly flags: number;

  constructor(keyWords: Uint32Array, chunkCounter: bigint, flags: number) {
    this.cv = new Uint32Array(keyWords);
    this.chunkCounter = chunkCounter;
    this.flags = flags;
  }

  public len(): number {
    return BLOCK_LEN * this.blocksCompressed + this.blockLen;
  }

  private startFlag(): number {
    return this.blocksCompressed === 0 ? CHUNK_START : 0;
  }

  public update(input: Uint8Array): void {
    let offset = 0;
    while (offset < input.length) {
      if (this.blockLen === BLOCK_LEN) {
        const blockWords = wordsFromLittleEndianBytes(this.block);
        this.cv = compress(
          this.cv,
          blockWords,
          this.chunkCounter,
          BLOCK_LEN,
          this.flags | this.startFlag(),
        ).slice(0, 8);
        this.blocksCompressed++;
        this.block.fill(0);
        this.blockLen = 0;
      }
      const take = Math.min(BLOCK_LEN - this.blockLen, input.length - offset);
      this.block.set(input.subarray(offset, offset + take), this.blockLen);
      this.blockLen += take;
      offset += take;
    }
  }

  public output(): OutputNode {
    return {
      inputCv: this.cv,
      blockWords: wordsFromLittleEndianBytes(this.block),
      counter: this.chunkCounter,
      blockLen: this.blockLen,
      flags: this.flags | this.startFlag() | CHUNK_END,
    };
  }
}

export function blake3(input: Uint8Array | string, outputLength = OUT_LEN): Uint8Array {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const keyWords = IV;
  const flags = 0;
  let chunkState = new ChunkState(keyWords, 0n, flags);
  const cvStack: Uint32Array[] = [];

  const addChunkChainingValue = (newCv: Uint32Array, totalChunks: bigint): void => {
    let cv = newCv;
    let tc = totalChunks;
    while ((tc & 1n) === 0n) {
      const left = cvStack.pop()!;
      cv = chainingValue(parentOutput(left, cv, keyWords, flags));
      tc >>= 1n;
    }
    cvStack.push(cv);
  };

  let offset = 0;
  while (offset < data.length) {
    if (chunkState.len() === CHUNK_LEN) {
      const chunkCv = chainingValue(chunkState.output());
      const totalChunks = chunkState.chunkCounter + 1n;
      addChunkChainingValue(chunkCv, totalChunks);
      chunkState = new ChunkState(keyWords, totalChunks, flags);
    }
    const take = Math.min(CHUNK_LEN - chunkState.len(), data.length - offset);
    chunkState.update(data.subarray(offset, offset + take));
    offset += take;
  }

  let output = chunkState.output();
  while (cvStack.length > 0) {
    const left = cvStack.pop()!;
    output = parentOutput(left, chainingValue(output), keyWords, flags);
  }
  return rootOutputBytes(output, outputLength);
}

export function blake3Hex(input: Uint8Array | string, outputLength = OUT_LEN): string {
  return Buffer.from(blake3(input, outputLength)).toString('hex');
}

export const blake3Provider: HashFunction = {
  algorithm: 'BLAKE3',
  hash(data: Uint8Array, outputLength = OUT_LEN): Uint8Array {
    return blake3(data, outputLength);
  },
  hashHex(data: Uint8Array | string, outputLength = OUT_LEN): string {
    return blake3Hex(data, outputLength);
  },
};
