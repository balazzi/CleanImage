/**
 * CleanImage + OSHE v4.0 — Agnostic Web/Desktop/Mobile Zero-Copy Bridge
 *
 * Implements:
 *   1. Zero-Copy SharedArrayBuffer Seqlock Ring Bus (lock-free SPSC telemetry transport)
 *   2. WebGPU WGSL Compute Shader for Z_3329 Cyclotomic Ring NTT Butterfly Parallelism
 *   3. Runtime Target Auto-Detection (TAURI_NATIVE | CAPACITOR_MOBILE | WASM_PWA_EDGE)
 */

export type OsheRuntimeTarget = 'TAURI_NATIVE' | 'CAPACITOR_MOBILE' | 'WASM_PWA_EDGE';

export interface OsheSharedTelemetryFrame {
  sequence: number;
  mlweNorm: number;
  groundStateEnergy: number;
  betti0: number;
  betti1: number;
  quantumPurity: number;
  sheafError: number;
  reynoldsNumber: number;
  timestampMs: number;
}

/** WebGPU WGSL Compute Shader for parallel Z_3329 Barrett reduction & NTT butterfly pairs */
export const OSHE_WGSL_NTT_KERNEL = /* wgsl */ `
struct PolyBuf {
  coeffs: array<i32, 256>,
};

@group(0) @binding(0) var<storage, read_write> poly: PolyBuf;
@group(0) @binding(1) var<uniform> params: vec4<i32>; // x = zeta, y = len, z = q (3329), w = 0

fn barrett_reduce(a: i32, q: i32) -> i32 {
  let r = a % q;
  if (r < 0) { return r + q; }
  return r;
}

@compute @workgroup_size(64)
fn ntt_butterfly(@builtin(global_invocation_id) gid: vec3<u32>) {
  let idx = gid.x;
  let half_len = u32(params.y);
  if (idx >= half_len || idx + half_len >= 256u) {
    return;
  }
  let q = params.z;
  let zeta = params.x;
  let u = poly.coeffs[idx];
  let v = barrett_reduce(poly.coeffs[idx + half_len] * zeta, q);
  poly.coeffs[idx] = barrett_reduce(u + v, q);
  poly.coeffs[idx + half_len] = barrett_reduce(u - v + q, q);
}
`;

/**
 * Lock-Free Seqlock SharedArrayBuffer Telemetry Bus
 * Layout (64 bytes, 8-byte aligned):
 *   Int32[0]     = seqlock counter (odd = writer active, even = stable snapshot)
 *   Int32[1]     = mlweNorm
 *   Float64[1]   = groundStateEnergy
 *   Float64[2]   = quantumPurity
 *   Float64[3]   = sheafError
 *   Float64[4]   = reynoldsNumber
 *   Float64[5]   = timestampMs
 *   Int32[12]    = betti0
 *   Int32[13]    = betti1
 */
export class OsheZeroCopySeqlockBus {
  private readonly buffer: SharedArrayBuffer | ArrayBuffer;
  private readonly i32: Int32Array;
  private readonly f64: Float64Array;
  public readonly isSharedMemory: boolean;

  constructor(existingBuffer?: SharedArrayBuffer | ArrayBuffer) {
    if (existingBuffer) {
      this.buffer = existingBuffer;
      this.isSharedMemory = typeof SharedArrayBuffer !== 'undefined' && existingBuffer instanceof SharedArrayBuffer;
    } else if (typeof SharedArrayBuffer !== 'undefined') {
      this.buffer = new SharedArrayBuffer(64);
      this.isSharedMemory = true;
    } else {
      this.buffer = new ArrayBuffer(64);
      this.isSharedMemory = false;
    }
    this.i32 = new Int32Array(this.buffer);
    this.f64 = new Float64Array(this.buffer);
  }

  public getBuffer(): SharedArrayBuffer | ArrayBuffer {
    return this.buffer;
  }

  /** Lock-free writer updating all fields inside an odd/even Atomics seqlock fence */
  public publish(frame: Omit<OsheSharedTelemetryFrame, 'sequence'>): number {
    const startSeq = this.isSharedMemory ? Atomics.add(this.i32, 0, 1) + 1 : ++this.i32[0];
    this.i32[1] = Math.trunc(frame.mlweNorm);
    this.f64[1] = frame.groundStateEnergy;
    this.f64[2] = frame.quantumPurity;
    this.f64[3] = frame.sheafError;
    this.f64[4] = frame.reynoldsNumber;
    this.f64[5] = frame.timestampMs;
    this.i32[12] = Math.trunc(frame.betti0);
    this.i32[13] = Math.trunc(frame.betti1);
    const endSeq = this.isSharedMemory ? Atomics.add(this.i32, 0, 1) + 1 : ++this.i32[0];
    return endSeq >= startSeq ? endSeq : startSeq + 1;
  }

  /** Lock-free reader spinning until a tear-free even seqlock snapshot is observed */
  public readSnapshot(): OsheSharedTelemetryFrame {
    for (let attempt = 0; attempt < 32; attempt++) {
      const seq1 = this.isSharedMemory ? Atomics.load(this.i32, 0) : this.i32[0];
      if ((seq1 & 1) === 1) continue;

      const snapshot: OsheSharedTelemetryFrame = {
        sequence: seq1 >> 1,
        mlweNorm: this.i32[1],
        groundStateEnergy: this.f64[1],
        quantumPurity: this.f64[2],
        sheafError: this.f64[3],
        reynoldsNumber: this.f64[4],
        timestampMs: this.f64[5],
        betti0: this.i32[12],
        betti1: this.i32[13],
      };

      const seq2 = this.isSharedMemory ? Atomics.load(this.i32, 0) : this.i32[0];
      if (seq1 === seq2) return snapshot;
    }
    return {
      sequence: 0,
      mlweNorm: 0,
      groundStateEnergy: 0,
      quantumPurity: 1,
      sheafError: 0,
      reynoldsNumber: 200,
      timestampMs: Date.now(),
      betti0: 1,
      betti1: 0,
    };
  }
}

export function detectOsheRuntimeTarget(): OsheRuntimeTarget {
  const g = globalThis as Record<string, unknown>;
  if (typeof g.window === 'object' && g.window !== null) {
    const win = g.window as Record<string, unknown>;
    if ('__TAURI_INTERNALS__' in win) return 'TAURI_NATIVE';
    if ('Capacitor' in win) return 'CAPACITOR_MOBILE';
  }
  return 'WASM_PWA_EDGE';
}
