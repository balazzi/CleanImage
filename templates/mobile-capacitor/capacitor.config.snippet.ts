import type { CapacitorConfig } from "@capacitor/cli";

/**
 * SSUOE v4.0 — Domain-Agnostic Capacitor Host Configuration Template
 * Strictly native Capacitor toolchain (zero Expo EAS, zero third-party OTA relays).
 */
const config: CapacitorConfig = {
  appId: "com.example.hostapp",
  appName: "ReplaceWithHostAppName",
  webDir: "dist-public", // Deterministic Build Firewall: mobile binaries NEVER ship dist-owner/
  server: {
    androidScheme: "https",
    iosScheme: "https",
    cleartext: false,
  },
  plugins: {
    CapacitorHttp: {
      enabled: false,
    },
  },
};

export default config;
