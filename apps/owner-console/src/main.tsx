import React from "react";
import ReactDOM from "react-dom/client";
import ShellRoot from "@ssuoe-shell-root";

const rootEl = document.getElementById("root");
if (!rootEl) {
  throw new Error("SSUOE_MOUNT_ROOT_MISSING");
}

ReactDOM.createRoot(rootEl).render(
  <React.StrictMode>
    <ShellRoot />
  </React.StrictMode>
);
