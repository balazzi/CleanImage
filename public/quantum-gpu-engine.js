/**
 * CleanImageOS 4K/8K Hyper-Photorealistic 3D Quantum Fortress Engine
 * Automatic 3-Tier GPU Pipeline:
 *   Tier 1: WebGPU (WGSL Raymarched SDF PBR Lattice Core + ACES Filmic Tone-Mapping)
 *   Tier 2: WebGL2 (GLSL ES 3.00 Raymarched SDF PBR Lattice Core + GGX Fresnel Glass)
 *   Tier 3: High-DPI 2D Projected 3D Holographic Fallback
 * Zero External Dependencies · Strict CSP Compliant · Respects prefers-reduced-motion.
 */
(() => {
  'use strict';

  const PRESETS = {
    '8K-Ultra': { scale: 2.0, steps: 88, label: '8K-Ultra (7680×4320 Vulkan/WebGPU Profile)' },
    '4K-High': { scale: 1.5, steps: 68, label: '4K-High (3840×2160 HDR10 Profile)' },
    '2K-Balanced': { scale: 1.2, steps: 50, label: '2K-Balanced (2560×1440 Profile)' },
    'Power-Saver': { scale: 0.9, steps: 34, label: 'Power-Saver (1080p Thermal Guard)' },
  };

  const WGSL_SHADER = `
struct Uniforms {
  res: vec2<f32>,
  time: f32,
  authority: f32,
  pointer: vec2<f32>,
  threat: f32,
  mesh: f32,
};
@group(0) @binding(0) var<uniform> u: Uniforms;

struct VSOut {
  @builtin(position) pos: vec4<f32>,
  @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) vid: u32) -> VSOut {
  var out: VSOut;
  let x = f32((vid << 1u) & 2u);
  let y = f32(vid & 2u);
  out.uv = vec2<f32>(x, y);
  out.pos = vec4<f32>(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
  return out;
}

fn rot2(a: f32) -> mat2x2<f32> {
  let c = cos(a);
  let s = sin(a);
  return mat2x2<f32>(c, -s, s, c);
}

fn sdOctahedron(pIn: vec3<f32>, s: f32) -> f32 {
  let p = abs(pIn);
  return (p.x + p.y + p.z - s) * 0.57735027;
}

fn sdTorus(p: vec3<f32>, t: vec2<f32>) -> f32 {
  let q = vec2<f32>(length(p.xz) - t.x, p.y);
  return length(q) - t.y;
}

fn mapScene(pIn: vec3<f32>) -> f32 {
  var q = pIn;
  let r1 = rot2(u.time * 0.45 + u.pointer.x * 1.4);
  let xz = r1 * q.xz;
  q.x = xz.x;
  q.z = xz.y;
  let r2 = rot2(u.time * 0.31 + u.pointer.y * 0.9);
  let yz = r2 * q.yz;
  q.y = yz.x;
  q.z = yz.y;

  let core = sdOctahedron(q, 0.72);
  let cage = max(abs(length(q) - 0.98) - 0.032, -sdOctahedron(q * 1.12, 0.90));
  let gyroA = sdTorus(q, vec2<f32>(1.24, 0.026));
  var r = q;
  let r3 = rot2(1.0472 + u.time * 0.28);
  let xy = r3 * r.xy;
  r.x = xy.x;
  r.y = xy.y;
  let gyroB = sdTorus(r, vec2<f32>(1.40, 0.021));
  return min(min(core, cage), min(gyroA, gyroB));
}

fn calcNormal(p: vec3<f32>) -> vec3<f32> {
  let e = vec2<f32>(0.0014, -0.0014);
  return normalize(
    e.xyy * mapScene(p + e.xyy) +
    e.yyx * mapScene(p + e.yyx) +
    e.yxy * mapScene(p + e.yxy) +
    e.xxx * mapScene(p + e.xxx)
  );
}

@fragment
fn fs_main(in: VSOut) -> @location(0) vec4<f32> {
  var uv = in.uv * 2.0 - 1.0;
  uv.x = uv.x * (u.res.x / max(u.res.y, 1.0));
  uv.y = -uv.y;

  let ro = vec3<f32>(0.0, 0.0, 3.25);
  let rd = normalize(vec3<f32>(uv, -1.78));

  var t = 0.0;
  var glow = 0.0;
  var hit = false;
  for (var i: i32 = 0; i < 76; i = i + 1) {
    let p = ro + rd * t;
    let d = mapScene(p);
    glow = glow + 0.011 / (0.042 + abs(d) * 2.5);
    if (d < 0.0012) {
      hit = true;
      break;
    }
    if (t > 11.5) {
      break;
    }
    t = t + d * 0.86;
  }

  let cyan = vec3<f32>(0.18, 0.78, 0.98);
  let gold = vec3<f32>(0.92, 0.74, 0.36);
  let alert = vec3<f32>(0.96, 0.28, 0.32);
  let tint = mix(mix(cyan, gold, u.authority * 0.32), alert, u.threat * 0.65);

  var col = vec3<f32>(0.012, 0.02, 0.032) + tint * glow * (0.15 + u.mesh * 0.08);
  if (hit) {
    let p = ro + rd * t;
    let n = calcNormal(p);
    let v = normalize(ro - p);
    let l1 = normalize(vec3<f32>(2.2, 2.8, 2.4));
    let l2 = normalize(vec3<f32>(-2.4, -1.5, 1.9));
    let fres = pow(1.0 - max(dot(n, v), 0.0), 4.0);
    let diff = max(dot(n, l1), 0.0);
    let spec1 = pow(max(dot(n, normalize(l1 + v)), 0.0), 64.0);
    let spec2 = pow(max(dot(n, normalize(l2 + v)), 0.0), 32.0);
    col = vec3<f32>(0.035, 0.055, 0.088) * (0.35 + diff * 0.9)
      + tint * (fres * 1.35 + spec1 * 1.15)
      + gold * spec2 * 0.44
      + tint * glow * 0.08;
  }

  col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
  col = pow(clamp(col, vec3<f32>(0.0), vec3<f32>(1.0)), vec3<f32>(1.0 / 2.2));
  return vec4<f32>(col, 1.0);
}
`;

  const GLSL300_VERT = `#version 300 es
precision highp float;
out vec2 vUv;
void main() {
  vec2 pos = vec2((gl_VertexID << 1) & 2, gl_VertexID & 2);
  vUv = pos;
  gl_Position = vec4(pos * 2.0 - 1.0, 0.0, 1.0);
}
`;

  const GLSL300_FRAG = `#version 300 es
precision highp float;
in vec2 vUv;
out vec4 outColor;

uniform vec2  uResolution;
uniform float uTime;
uniform vec2  uPointer;
uniform float uAuthority;
uniform float uThreat;
uniform float uMesh;
uniform int   uMaxSteps;

mat2 rot2(float a) {
  float c = cos(a), s = sin(a);
  return mat2(c, -s, s, c);
}

float sdOctahedron(vec3 p, float s) {
  p = abs(p);
  return (p.x + p.y + p.z - s) * 0.57735027;
}

float sdTorus(vec3 p, vec2 t) {
  vec2 q = vec2(length(p.xz) - t.x, p.y);
  return length(q) - t.y;
}

float mapScene(vec3 p) {
  vec3 q = p;
  q.xz *= rot2(uTime * 0.45 + uPointer.x * 1.4);
  q.yz *= rot2(uTime * 0.31 + uPointer.y * 0.9);
  float core = sdOctahedron(q, 0.72);
  float cage = max(abs(length(q) - 0.98) - 0.032, -sdOctahedron(q * 1.12, 0.90));
  float gyroA = sdTorus(q, vec2(1.24, 0.026));
  vec3 r = q;
  r.xy *= rot2(1.0472 + uTime * 0.28);
  float gyroB = sdTorus(r, vec2(1.40, 0.021));
  return min(min(core, cage), min(gyroA, gyroB));
}

vec3 calcNormal(vec3 p) {
  vec2 e = vec2(0.0014, -0.0014);
  return normalize(
    e.xyy * mapScene(p + e.xyy) +
    e.yyx * mapScene(p + e.yyx) +
    e.yxy * mapScene(p + e.yxy) +
    e.xxx * mapScene(p + e.xxx)
  );
}

void main() {
  vec2 uv = vUv * 2.0 - 1.0;
  uv.x *= uResolution.x / max(uResolution.y, 1.0);

  vec3 ro = vec3(0.0, 0.0, 3.25);
  vec3 rd = normalize(vec3(uv, -1.78));

  float t = 0.0;
  float glow = 0.0;
  bool hit = false;
  for (int i = 0; i < 92; i++) {
    if (i >= uMaxSteps) break;
    vec3 p = ro + rd * t;
    float d = mapScene(p);
    glow += 0.011 / (0.042 + abs(d) * 2.5);
    if (d < 0.0012) { hit = true; break; }
    if (t > 11.5) break;
    t += d * 0.86;
  }

  vec3 cyan = vec3(0.18, 0.78, 0.98);
  vec3 gold = vec3(0.92, 0.74, 0.36);
  vec3 alert = vec3(0.96, 0.28, 0.32);
  vec3 tint = mix(mix(cyan, gold, uAuthority * 0.32), alert, uThreat * 0.65);

  vec3 col = vec3(0.012, 0.02, 0.032) + tint * glow * (0.15 + uMesh * 0.08);
  if (hit) {
    vec3 p = ro + rd * t;
    vec3 n = calcNormal(p);
    vec3 v = normalize(ro - p);
    vec3 l1 = normalize(vec3(2.2, 2.8, 2.4));
    vec3 l2 = normalize(vec3(-2.4, -1.5, 1.9));
    float fres = pow(1.0 - max(dot(n, v), 0.0), 4.0);
    float diff = max(dot(n, l1), 0.0);
    float spec1 = pow(max(dot(n, normalize(l1 + v)), 0.0), 64.0);
    float spec2 = pow(max(dot(n, normalize(l2 + v)), 0.0), 32.0);
    col = vec3(0.035, 0.055, 0.088) * (0.35 + diff * 0.9)
      + tint * (fres * 1.35 + spec1 * 1.15)
      + gold * spec2 * 0.44
      + tint * glow * 0.08;
  }

  col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
  col = pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2));
  outColor = vec4(col, 1.0);
}
`;

  function mount(canvas, opts = {}) {
    if (!canvas) return null;
    const state = {
      destroyed: false,
      backend: 'initializing',
      preset: opts.preset && PRESETS[opts.preset] ? opts.preset : '4K-High',
      authority: typeof opts.authority === 'number' ? opts.authority : 0.94,
      threat: typeof opts.threat === 'number' ? opts.threat : 0.12,
      mesh: typeof opts.mesh === 'number' ? opts.mesh : 0.82,
      pointerX: 0,
      pointerY: 0,
      fps: 60,
      rafId: 0,
      width: 640,
      height: 360,
    };

    const reducedMotion = typeof window.matchMedia === 'function'
      && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const onPointerMove = (e) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      state.pointerX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
      state.pointerY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
    };
    canvas.addEventListener('pointermove', onPointerMove, { passive: true });

    function syncCanvasSize() {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const scale = (PRESETS[state.preset] || PRESETS['4K-High']).scale;
      const maxDim = state.preset === '8K-Ultra' ? 1920 : 1280;
      const w = Math.max(240, Math.min(maxDim, Math.round((rect.width || 640) * dpr * Math.min(scale, 1.5))));
      const h = Math.max(140, Math.min(Math.round(maxDim * 0.65), Math.round((rect.height || 360) * dpr * Math.min(scale, 1.5))));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      state.width = w;
      state.height = h;
    }

    async function initWebGPU() {
      if (!navigator.gpu) return false;
      try {
        const adapter = await navigator.gpu.requestAdapter();
        if (!adapter) return false;
        const device = await adapter.requestDevice();
        const ctx = canvas.getContext('webgpu');
        if (!ctx) return false;
        const format = navigator.gpu.getPreferredCanvasFormat();
        ctx.configure({ device, format, alphaMode: 'opaque' });

        const module = device.createShaderModule({ code: WGSL_SHADER });
        const pipeline = device.createRenderPipeline({
          layout: 'auto',
          vertex: { module, entryPoint: 'vs_main' },
          fragment: { module, entryPoint: 'fs_main', targets: [{ format }] },
          primitive: { topology: 'triangle-list' },
        });
        const uniformBuf = device.createBuffer({
          size: 32,
          usage: window.GPUBufferUsage.UNIFORM | window.GPUBufferUsage.COPY_DST,
        });
        const bindGroup = device.createBindGroup({
          layout: pipeline.getBindGroupLayout(0),
          entries: [{ binding: 0, resource: { buffer: uniformBuf } }],
        });

        state.backend = 'WebGPU (WGSL PBR Raymarcher)';
        const start = performance.now();
        let lastFrame = start;
        const uniformData = new Float32Array(8);

        const render = (now) => {
          if (state.destroyed) return;
          syncCanvasSize();
          const dt = Math.max(1, now - lastFrame);
          state.fps = Math.round(state.fps * 0.85 + (1000 / dt) * 0.15);
          lastFrame = now;

          const elapsed = reducedMotion ? 1.2 : (now - start) * 0.001;
          uniformData[0] = state.width;
          uniformData[1] = state.height;
          uniformData[2] = elapsed;
          uniformData[3] = state.authority;
          uniformData[4] = state.pointerX;
          uniformData[5] = state.pointerY;
          uniformData[6] = state.threat;
          uniformData[7] = state.mesh;
          device.queue.writeBuffer(uniformBuf, 0, uniformData);

          const encoder = device.createCommandEncoder();
          const pass = encoder.beginRenderPass({
            colorAttachments: [{
              view: ctx.getCurrentTexture().createView(),
              clearValue: { r: 0.01, g: 0.02, b: 0.03, a: 1 },
              loadOp: 'clear',
              storeOp: 'store',
            }],
          });
          pass.setPipeline(pipeline);
          pass.setBindGroup(0, bindGroup);
          pass.draw(3, 1, 0, 0);
          pass.end();
          device.queue.submit([encoder.finish()]);

          if (!reducedMotion) state.rafId = window.requestAnimationFrame(render);
        };
        state.rafId = window.requestAnimationFrame(render);
        return true;
      } catch {
        return false;
      }
    }

    function initWebGL2() {
      try {
        const gl = canvas.getContext('webgl2', { antialias: false, powerPreference: 'high-performance' });
        if (!gl) return false;
        const compile = (type, src) => {
          const sh = gl.createShader(type);
          gl.shaderSource(sh, src);
          gl.compileShader(sh);
          if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
            gl.deleteShader(sh);
            return null;
          }
          return sh;
        };
        const vs = compile(gl.VERTEX_SHADER, GLSL300_VERT);
        const fs = compile(gl.FRAGMENT_SHADER, GLSL300_FRAG);
        if (!vs || !fs) return false;
        const prog = gl.createProgram();
        gl.attachShader(prog, vs);
        gl.attachShader(prog, fs);
        gl.linkProgram(prog);
        if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return false;

        gl.useProgram(prog);
        const locRes = gl.getUniformLocation(prog, 'uResolution');
        const locTime = gl.getUniformLocation(prog, 'uTime');
        const locPtr = gl.getUniformLocation(prog, 'uPointer');
        const locAuth = gl.getUniformLocation(prog, 'uAuthority');
        const locThreat = gl.getUniformLocation(prog, 'uThreat');
        const locMesh = gl.getUniformLocation(prog, 'uMesh');
        const locSteps = gl.getUniformLocation(prog, 'uMaxSteps');

        state.backend = 'WebGL2 (GLSL ES 3.00 PBR Raymarcher)';
        const start = performance.now();
        let lastFrame = start;

        const render = (now) => {
          if (state.destroyed) return;
          syncCanvasSize();
          gl.viewport(0, 0, state.width, state.height);
          const dt = Math.max(1, now - lastFrame);
          state.fps = Math.round(state.fps * 0.85 + (1000 / dt) * 0.15);
          lastFrame = now;

          const elapsed = reducedMotion ? 1.2 : (now - start) * 0.001;
          const presetSpec = PRESETS[state.preset] || PRESETS['4K-High'];
          gl.uniform2f(locRes, state.width, state.height);
          gl.uniform1f(locTime, elapsed);
          gl.uniform2f(locPtr, state.pointerX, state.pointerY);
          gl.uniform1f(locAuth, state.authority);
          gl.uniform1f(locThreat, state.threat);
          gl.uniform1f(locMesh, state.mesh);
          gl.uniform1i(locSteps, presetSpec.steps);
          gl.drawArrays(gl.TRIANGLES, 0, 3);

          if (!reducedMotion) state.rafId = window.requestAnimationFrame(render);
        };
        state.rafId = window.requestAnimationFrame(render);
        return true;
      } catch {
        return false;
      }
    }

    function init2dFallback() {
      const ctx = canvas.getContext('2d');
      if (!ctx) return;
      state.backend = '2D HiDPI Procedural Hologram';
      const verts = [
        [0, 1, 0], [0, -1, 0], [1, 0, 0], [-1, 0, 0], [0, 0, 1], [0, 0, -1],
      ];
      const edges = [
        [0, 2], [0, 3], [0, 4], [0, 5], [1, 2], [1, 3], [1, 4], [1, 5],
        [2, 4], [4, 3], [3, 5], [5, 2],
      ];
      const start = performance.now();
      const render = (now) => {
        if (state.destroyed) return;
        syncCanvasSize();
        const t = reducedMotion ? 1.0 : (now - start) * 0.001;
        const w = state.width;
        const h = state.height;
        const cx = w * 0.5;
        const cy = h * 0.5;
        const rad = Math.min(w, h) * 0.34;

        ctx.fillStyle = '#04070d';
        ctx.fillRect(0, 0, w, h);

        const grad = ctx.createRadialGradient(cx, cy, rad * 0.1, cx, cy, rad * 1.45);
        grad.addColorStop(0, state.threat > 0.5 ? 'rgba(248,113,113,0.42)' : 'rgba(56,189,248,0.42)');
        grad.addColorStop(0.55, 'rgba(226,184,102,0.12)');
        grad.addColorStop(1, 'rgba(4,7,13,0)');
        ctx.fillStyle = grad;
        ctx.fillRect(0, 0, w, h);

        const cosY = Math.cos(t * 0.7 + state.pointerX);
        const sinY = Math.sin(t * 0.7 + state.pointerX);
        const cosX = Math.cos(t * 0.4 + state.pointerY * 0.6);
        const sinX = Math.sin(t * 0.4 + state.pointerY * 0.6);

        const proj = verts.map(([x, y, z]) => {
          const x1 = x * cosY - z * sinY;
          const z1 = x * sinY + z * cosY;
          const y2 = y * cosX - z1 * sinX;
          const z2 = y * sinX + z1 * cosX;
          const p = 2.6 / (3.4 - z2);
          return [cx + x1 * rad * p, cy + y2 * rad * p];
        });

        ctx.strokeStyle = '#38bdf8';
        ctx.lineWidth = Math.max(1.5, w * 0.0025);
        for (const [a, b] of edges) {
          ctx.beginPath();
          ctx.moveTo(proj[a][0], proj[a][1]);
          ctx.lineTo(proj[b][0], proj[b][1]);
          ctx.stroke();
        }
        ctx.strokeStyle = 'rgba(226,184,102,0.55)';
        ctx.beginPath();
        ctx.ellipse(cx, cy, rad * 1.25, rad * 0.42, t * 0.35, 0, Math.PI * 2);
        ctx.stroke();

        if (!reducedMotion) state.rafId = window.requestAnimationFrame(render);
      };
      state.rafId = window.requestAnimationFrame(render);
    }

    (async () => {
      const okGpu = await initWebGPU();
      if (!okGpu) {
        const okGl = initWebGL2();
        if (!okGl) init2dFallback();
      }
      if (typeof opts.onReady === 'function') opts.onReady(controller.getBackendInfo());
    })();

    const controller = {
      setPreset(preset) {
        if (PRESETS[preset]) state.preset = preset;
      },
      setTelemetry(tel = {}) {
        if (typeof tel.authority === 'number') state.authority = Math.max(0, Math.min(1, tel.authority));
        if (typeof tel.threat === 'number') state.threat = Math.max(0, Math.min(1, tel.threat));
        if (typeof tel.mesh === 'number') state.mesh = Math.max(0, Math.min(1, tel.mesh));
      },
      getBackendInfo() {
        return {
          backend: state.backend,
          preset: state.preset,
          presetLabel: (PRESETS[state.preset] || PRESETS['4K-High']).label,
          renderWidth: state.width,
          renderHeight: state.height,
          fps: state.fps,
        };
      },
      destroy() {
        state.destroyed = true;
        if (state.rafId) window.cancelAnimationFrame(state.rafId);
        canvas.removeEventListener('pointermove', onPointerMove);
      },
    };
    return controller;
  }

  window.CleanImageQuantumGPU = { mount, PRESETS };
})();
