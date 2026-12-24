/**
 * CleanImage Vulkan 1.3 / WebGPU / WebGL2 4K & 8K Graphics Pipeline Configuration
 * Zero-dependency pipeline manifest for native desktop/mobile Vulkan (MoltenVK/Android/Windows/Linux)
 * and synchronized browser WebGPU/WebGL2 hyper-photorealistic quantum hologram rendering.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha3Hex } from '../../cryptographic/hashing/sha3.ts';
import type { GpuQualityTier } from '../../orchestration/dynamicResourceOptimizer.ts';

const VULKAN_DIR = path.dirname(fileURLToPath(import.meta.url));

export interface VulkanResolutionPreset {
  readonly tier: GpuQualityTier;
  readonly width: number;
  readonly height: number;
  readonly msaaSamples: 1 | 2 | 4 | 8;
  readonly raymarchSteps: number;
  readonly targetFps: number;
  readonly hdrColorSpace: 'VK_COLOR_SPACE_HDR10_ST2084_EXT' | 'VK_COLOR_SPACE_SRGB_NONLINEAR_KHR';
  readonly pixelFormat: 'VK_FORMAT_A2B10G10R10_UNORM_PACK32' | 'VK_FORMAT_B8G8R8A8_SRGB';
}

export const VULKAN_QUALITY_PRESETS: Readonly<Record<GpuQualityTier, VulkanResolutionPreset>> = Object.freeze({
  '8K-Ultra': {
    tier: '8K-Ultra',
    width: 7680,
    height: 4320,
    msaaSamples: 8,
    raymarchSteps: 96,
    targetFps: 60,
    hdrColorSpace: 'VK_COLOR_SPACE_HDR10_ST2084_EXT',
    pixelFormat: 'VK_FORMAT_A2B10G10R10_UNORM_PACK32',
  },
  '4K-High': {
    tier: '4K-High',
    width: 3840,
    height: 2160,
    msaaSamples: 4,
    raymarchSteps: 72,
    targetFps: 60,
    hdrColorSpace: 'VK_COLOR_SPACE_HDR10_ST2084_EXT',
    pixelFormat: 'VK_FORMAT_A2B10G10R10_UNORM_PACK32',
  },
  '2K-Balanced': {
    tier: '2K-Balanced',
    width: 2560,
    height: 1440,
    msaaSamples: 2,
    raymarchSteps: 52,
    targetFps: 60,
    hdrColorSpace: 'VK_COLOR_SPACE_SRGB_NONLINEAR_KHR',
    pixelFormat: 'VK_FORMAT_B8G8R8A8_SRGB',
  },
  'Power-Saver': {
    tier: 'Power-Saver',
    width: 1920,
    height: 1080,
    msaaSamples: 1,
    raymarchSteps: 36,
    targetFps: 30,
    hdrColorSpace: 'VK_COLOR_SPACE_SRGB_NONLINEAR_KHR',
    pixelFormat: 'VK_FORMAT_B8G8R8A8_SRGB',
  },
});

export function getVulkanGraphicsPosture(activeTier: GpuQualityTier = '8K-Ultra') {
  const vertPath = path.join(VULKAN_DIR, 'quantum_fortress.vert.glsl');
  const fragPath = path.join(VULKAN_DIR, 'quantum_fortress.frag.glsl');
  const vertPresent = fs.existsSync(vertPath);
  const fragPresent = fs.existsSync(fragPath);
  const vertSha3 = vertPresent ? sha3Hex(fs.readFileSync(vertPath, 'utf8')).slice(0, 32) : 'missing';
  const fragSha3 = fragPresent ? sha3Hex(fs.readFileSync(fragPath, 'utf8')).slice(0, 32) : 'missing';

  return {
    apiVersion: 'Vulkan 1.3 (VK_API_VERSION_1_3) + WebGPU WGSL + WebGL2 GLSL ES 3.00',
    activePreset: VULKAN_QUALITY_PRESETS[activeTier],
    allPresets: VULKAN_QUALITY_PRESETS,
    shaders: {
      vertexGlsl450: { file: 'platform/vulkan/quantum_fortress.vert.glsl', present: vertPresent, sha3Prefix: vertSha3 },
      fragmentGlsl450: { file: 'platform/vulkan/quantum_fortress.frag.glsl', present: fragPresent, sha3Prefix: fragSha3 },
      browserEngine: 'public/quantum-gpu-engine.js',
    },
    pushConstantsLayout: {
      uResolution: 'vec2 (offset 0)',
      uTime: 'float (offset 8)',
      uPointer: 'vec2 (offset 12)',
      uAuthorityScore: 'float (offset 20)',
      uThreatLevel: 'float (offset 24)',
      uMeshActivity: 'float (offset 28)',
    },
    supportedBackends: [
      'Vulkan 1.3 Native (Windows/Linux/Android)',
      'MoltenVK Metal Bridge (macOS/iOS)',
      'Browser WebGPU (WGSL Compute/Fragment)',
      'Browser WebGL2 (GLSL ES 3.00 PBR Raymarcher)',
    ],
  };
}
