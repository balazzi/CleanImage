/**
 * CleanImageOS Hardened Vite Production Build Configuration
 * Enforces VITE_ envPrefix isolation, hidden production sourcemaps, and security headers.
 */
export function createViteConfig({ mode = 'production' }: { mode?: string } = {}) {
  const isProd = mode === 'production';
  return {
    envPrefix: 'VITE_',
    build: {
      outDir: 'dist-public',
      sourcemap: isProd ? 'hidden' : true,
      minify: 'esbuild',
      target: 'es2022',
    },
    server: {
      port: 5173,
      strictPort: true,
      headers: {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
      },
    },
    preview: {
      port: 4173,
      strictPort: true,
    },
    define: {
      BUILD_ENV: JSON.stringify(mode),
    },
  };
}

export default createViteConfig({ mode: process.env.NODE_ENV || 'production' });
