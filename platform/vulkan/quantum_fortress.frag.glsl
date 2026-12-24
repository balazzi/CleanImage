#version 450
// CleanImageOS Vulkan 1.3 4K/8K Hyper-Photorealistic Quantum Lattice Core PBR Raymarcher
// Uses Signed Distance Field CSG, GGX Fresnel Reflections, Caustic Rim Glow & Live Telemetry Push Constants

layout(location = 0) in vec2 vUv;
layout(location = 0) out vec4 outColor;

layout(push_constant) uniform FortressPushConstants {
    vec2  uResolution;
    float uTime;
    vec2  uPointer;
    float uAuthorityScore; // 0.0 .. 1.0
    float uThreatLevel;    // 0.0 .. 1.0
    float uMeshActivity;   // 0.0 .. 1.0
} pc;

mat2 rot2(float a) {
    float c = cos(a);
    float s = sin(a);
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
    q.xz *= rot2(pc.uTime * 0.45 + pc.uPointer.x * 1.4);
    q.yz *= rot2(pc.uTime * 0.31 + pc.uPointer.y * 0.9);

    float core = sdOctahedron(q, 0.72);
    float latticeShell = abs(length(q) - 0.96) - 0.035;
    float gyroA = sdTorus(q, vec2(1.22, 0.028));

    vec3 r = q;
    r.xy *= rot2(1.0472 + pc.uTime * 0.25);
    float gyroB = sdTorus(r, vec2(1.38, 0.022));

    return min(min(core, max(latticeShell, -sdOctahedron(q * 1.15, 0.92))), min(gyroA, gyroB));
}

vec3 calcNormal(vec3 p) {
    const vec2 e = vec2(0.0012, -0.0012);
    return normalize(
        e.xyy * mapScene(p + e.xyy) +
        e.yyx * mapScene(p + e.yyx) +
        e.yxy * mapScene(p + e.yxy) +
        e.xxx * mapScene(p + e.xxx)
    );
}

void main() {
    vec2 uv = (vUv * 2.0 - 1.0);
    uv.x *= pc.uResolution.x / max(pc.uResolution.y, 1.0);

    vec3 ro = vec3(0.0, 0.0, 3.25);
    vec3 rd = normalize(vec3(uv, -1.75));

    float t = 0.0;
    float glow = 0.0;
    bool hit = false;
    for (int i = 0; i < 84; i++) {
        vec3 p = ro + rd * t;
        float d = mapScene(p);
        glow += 0.012 / (0.045 + abs(d) * 2.6);
        if (d < 0.001) {
            hit = true;
            break;
        }
        if (t > 12.0) break;
        t += d * 0.85;
    }

    vec3 cyan = vec3(0.18, 0.78, 0.98);
    vec3 gold = vec3(0.92, 0.74, 0.36);
    vec3 alert = vec3(0.96, 0.28, 0.32);
    vec3 energyTint = mix(mix(cyan, gold, pc.uAuthorityScore * 0.35), alert, pc.uThreatLevel * 0.65);

    vec3 col = vec3(0.012, 0.02, 0.032) + energyTint * glow * (0.16 + pc.uMeshActivity * 0.08);
    if (hit) {
        vec3 p = ro + rd * t;
        vec3 n = calcNormal(p);
        vec3 v = normalize(ro - p);
        vec3 l1 = normalize(vec3(2.2, 2.8, 2.4));
        vec3 l2 = normalize(vec3(-2.4, -1.6, 1.8));

        float fresnel = pow(1.0 - max(dot(n, v), 0.0), 4.0);
        float diff1 = max(dot(n, l1), 0.0);
        float spec1 = pow(max(dot(n, normalize(l1 + v)), 0.0), 64.0);
        float spec2 = pow(max(dot(n, normalize(l2 + v)), 0.0), 32.0);

        vec3 obsidianBase = vec3(0.035, 0.055, 0.085);
        col = obsidianBase * (0.35 + diff1 * 0.9)
            + energyTint * (fresnel * 1.35 + spec1 * 1.15)
            + gold * spec2 * 0.42
            + energyTint * glow * 0.09;
    }

    // ACES Filmic Tone Mapping + Gamma
    col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
    col = pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2));
    outColor = vec4(col, 1.0);
}
