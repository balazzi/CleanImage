/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_BUILD_TARGET?: "public" | "owner";
  readonly VITE_SSUOE_EDGE_SINK_URL?: string;
  readonly VITE_SSUOE_PINNED_COLD_ROOT_SHA256?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

declare module "@ssuoe-shell-root" {
  import type { ComponentType } from "react";
  const ShellRoot: ComponentType;
  export default ShellRoot;
}
