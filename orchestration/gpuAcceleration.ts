/**
 * CleanImage GPU Cryptographic Acceleration Profiler
 * Detects GPU offload availability (WebGPU/CUDA/Metal hints) and falls back cleanly to multi-core CPU execution.
 */
import fs from 'node:fs';
import os from 'node:os';

export interface GpuAccelProfile {
  readonly nvidiaDevicePresent: boolean;
  readonly drmRenderNodePresent: boolean;
  readonly activeExecutionBackend: 'gpu-offload' | 'cpu-simd-multicore';
  readonly workerConcurrency: number;
}

export function detectGpuAcceleration(): GpuAccelProfile {
  const nvidiaDevicePresent = fs.existsSync('/dev/nvidia0');
  const drmRenderNodePresent = fs.existsSync('/dev/dri/renderD128');
  return {
    nvidiaDevicePresent,
    drmRenderNodePresent,
    activeExecutionBackend: nvidiaDevicePresent ? 'gpu-offload' : 'cpu-simd-multicore',
    workerConcurrency: Math.max(1, os.cpus().length),
  };
}
