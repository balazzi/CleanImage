This compile-time alias physically swaps @ssuoe-shell-root between PublicEntry.tsx (../../dist-public) and OwnerEntry.tsx (../../dist-owner) so zero bytes of SsuoeComplianceMonitor or owner tokens are ever parsed or emitted into dist-public/.
import path from "node:path";
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "../..");

export default defineConfig(() => {
  const buildTarget = process.env.VITE_BUILD_TARGET === "owner" ? "owner" : "public";
  const isOwner = buildTarget === "owner";

  const entryTarget = isOwner
    ? path.resolve(__dirname, "src/entries/OwnerEntry.tsx")
    : path.resolve(__dirname, "src/entries/PublicEntry.tsx");

  const outDir = isOwner
    ? path.resolve(REPO_ROOT, "dist-owner")
    : path.resolve(REPO_ROOT, "dist-public");

  const isolationHeaders = {
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  };

  return {
    plugins: [react()],
    define: {
      "import.meta.env.VITE_BUILD_TARGET": JSON.stringify(buildTarget),
    },
    resolve: {
      alias: {
        "@ssuoe-shell-root": entryTarget,
      },
    },
    server: {
      headers: isolationHeaders,
    },
    preview: {
      headers: isolationHeaders,
    },
    build: {
      outDir,
      emptyOutDir: true,
      sourcemap: false,
      target: "es2022",
    },
  };
});
