#version 450
// CleanImageOS Vulkan 1.3 Full-Screen Raymarcher Vertex Shader (SPIR-V Ready)

layout(location = 0) out vec2 vUv;

void main() {
    // Full-screen oversized triangle without vertex buffer overhead
    vec2 pos = vec2((gl_VertexIndex << 1) & 2, gl_VertexIndex & 2);
    vUv = pos;
    gl_Position = vec4(pos * 2.0 - 1.0, 0.0, 1.0);
}
