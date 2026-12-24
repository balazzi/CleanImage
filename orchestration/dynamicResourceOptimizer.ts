/**
 * CleanImage DynamicResourceOptimizer
 * Closed-loop PID (Proportional-Integral-Derivative) Compute, Memory, PQC Batch
 * & 4K/8K Vulkan/WebGPU LOD Resource Optimizer (Zero External Dependencies).
 */
import os from 'node:os';

export type GpuQualityTier = '8K-Ultra' | '4K-High' | '2K-Balanced' | 'Power-Saver';

export interface ResourceOptimizationSnapshot {
  readonly timestamp: string;
  readonly hostMetrics: {
    readonly cpuCores: number;
    readonly loadAvg1m: number;
    readonly cpuUtilizationPercent: number;
    readonly memoryTotalMb: number;
    readonly memoryFreeMb: number;
    readonly memoryUsedPercent: number;
    readonly heapUsedMb: number;
    readonly rssMb: number;
    readonly uptimeSeconds: number;
  };
  readonly pidControl: {
    readonly targetUtilizationPercent: number;
    readonly error: number;
    readonly integral: number;
    readonly derivative: number;
    readonly controlSignal: number;
  };
  readonly allocations: {
    readonly workerConcurrency: number;
    readonly pqcBatchSize: number;
    readonly cacheEvictionThresholdMb: number;
    readonly vulkanRenderPreset: GpuQualityTier;
    readonly renderScaleFactor: number;
    readonly thermalGuardActive: boolean;
    readonly energyEfficiencyScore: number; // 0..100
  };
  readonly recommendations: readonly string[];
}

export class DynamicResourceOptimizer {
  private readonly targetUtil = 65;
  private integralError = 0;
  private prevError = 0;
  private lastSnapshot: ResourceOptimizationSnapshot | null = null;

  public sampleAndOptimize(overrides?: {
    simulatedCpuPercent?: number;
    simulatedMemoryPercent?: number;
    batteryPercent?: number;
  }): ResourceOptimizationSnapshot {
    const cpus = os.cpus();
    const cpuCores = Math.max(1, cpus.length);
    const load1m = os.loadavg()[0] ?? 0;
    const rawCpuPct = Math.min(100, Math.max(2, (load1m / cpuCores) * 100));
    const cpuUtilizationPercent = Number(
      Math.max(0, Math.min(100, overrides?.simulatedCpuPercent ?? rawCpuPct)).toFixed(1),
    );

    const totalMemBytes = os.totalmem();
    const freeMemBytes = os.freemem();
    const memoryTotalMb = Math.round(totalMemBytes / (1024 * 1024));
    const memoryFreeMb = Math.round(freeMemBytes / (1024 * 1024));
    const rawMemPct = totalMemBytes > 0 ? ((totalMemBytes - freeMemBytes) / totalMemBytes) * 100 : 35;
    const memoryUsedPercent = Number(
      Math.max(0, Math.min(100, overrides?.simulatedMemoryPercent ?? rawMemPct)).toFixed(1),
    );

    const procMem = process.memoryUsage();
    const heapUsedMb = Number((procMem.heapUsed / (1024 * 1024)).toFixed(1));
    const rssMb = Number((procMem.rss / (1024 * 1024)).toFixed(1));

    // Composite pressure & PID closed-loop calculation
    const compositePressure = cpuUtilizationPercent * 0.6 + memoryUsedPercent * 0.4;
    const error = this.targetUtil - compositePressure;
    this.integralError = Math.max(-120, Math.min(120, this.integralError + error * 0.25));
    const derivative = error - this.prevError;
    this.prevError = error;

    const controlSignal = Number((0.55 * error + 0.12 * this.integralError + 0.18 * derivative).toFixed(3));
    const battery = overrides?.batteryPercent ?? 94;
    const thermalGuardActive = compositePressure >= 82 || battery <= 20;

    // Derive dynamic allocations
    const baseWorkers = Math.max(2, Math.min(16, cpuCores * 2));
    const workerConcurrency = thermalGuardActive
      ? Math.max(1, Math.floor(baseWorkers * 0.5))
      : Math.max(2, Math.min(20, Math.round(baseWorkers + controlSignal * 0.08)));

    const pqcBatchSize = thermalGuardActive
      ? 16
      : compositePressure < 55
        ? 128
        : 64;

    const cacheEvictionThresholdMb = memoryUsedPercent > 80 ? 128 : memoryUsedPercent > 65 ? 256 : 512;

    let vulkanRenderPreset: GpuQualityTier = '8K-Ultra';
    let renderScaleFactor = 2.0;
    if (battery <= 20 || compositePressure >= 85) {
      vulkanRenderPreset = 'Power-Saver';
      renderScaleFactor = 1.0;
    } else if (compositePressure >= 70) {
      vulkanRenderPreset = '2K-Balanced';
      renderScaleFactor = 1.25;
    } else if (compositePressure >= 50) {
      vulkanRenderPreset = '4K-High';
      renderScaleFactor = 1.5;
    }

    const energyEfficiencyScore = Math.max(
      20,
      Math.min(100, Math.round(100 - Math.abs(compositePressure - 45) * 0.7 - (thermalGuardActive ? 12 : 0))),
    );

    const recommendations: string[] = [];
    if (thermalGuardActive) {
      recommendations.push('Thermal/battery guard active: scaled PQC batching & WebGPU shaders to preserve responsiveness.');
    } else {
      recommendations.push(`Headroom optimal (${(100 - compositePressure).toFixed(1)}% free): ${vulkanRenderPreset} rendering and ${workerConcurrency}-worker swarm concurrency active.`);
    }
    if (memoryUsedPercent > 75) {
      recommendations.push(`Memory pressure elevated (${memoryUsedPercent}%): cache eviction threshold tightened to ${cacheEvictionThresholdMb} MB.`);
    }
    if (cpuUtilizationPercent > 75) {
      recommendations.push('Offloading heavy ML-DSA-87 / Monte Carlo VaR bursts to Liquid Compute P2P Mesh.');
    }

    this.lastSnapshot = {
      timestamp: new Date().toISOString(),
      hostMetrics: {
        cpuCores,
        loadAvg1m: Number(load1m.toFixed(2)),
        cpuUtilizationPercent,
        memoryTotalMb,
        memoryFreeMb,
        memoryUsedPercent,
        heapUsedMb,
        rssMb,
        uptimeSeconds: Math.round(process.uptime()),
      },
      pidControl: {
        targetUtilizationPercent: this.targetUtil,
        error: Number(error.toFixed(2)),
        integral: Number(this.integralError.toFixed(2)),
        derivative: Number(derivative.toFixed(2)),
        controlSignal,
      },
      allocations: {
        workerConcurrency,
        pqcBatchSize,
        cacheEvictionThresholdMb,
        vulkanRenderPreset,
        renderScaleFactor,
        thermalGuardActive,
        energyEfficiencyScore,
      },
      recommendations,
    };

    return this.lastSnapshot;
  }

  public getLatest(): ResourceOptimizationSnapshot {
    return this.lastSnapshot ?? this.sampleAndOptimize();
  }
}

export const dynamicResourceOptimizer = new DynamicResourceOptimizer();
