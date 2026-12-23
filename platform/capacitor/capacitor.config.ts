/**
 * CleanImageOS Unified Capacitor 6 Configuration (Android + iOS)
 * Zero-dependency TypeScript definition compatible with Capacitor CLI and Node 22 strip-types.
 *
 * Native hardware-backed SSUOE v4.0 PQC bridges:
 *   - Android: templates/mobile-capacitor/android/SsuoeKeystorePlugin.kt + libssuoe_ffi_sdk.so
 *   - iOS:     templates/mobile-capacitor/ios/SsuoeKeychainPlugin.swift + SsuoeFfiSdk.xcframework
 */

export interface CleanImageCapacitorConfig {
  readonly appId: string;
  readonly appName: string;
  readonly webDir: string;
  readonly bundledWebRuntime: boolean;
  readonly server: {
    readonly androidScheme: 'https';
    readonly iosScheme: 'https';
    readonly cleartext: false;
  };
  readonly android: {
    readonly allowMixedContent: false;
    readonly captureInput: true;
    readonly webContentsDebuggingEnabled: false;
    readonly minWebViewVersion: number;
  };
  readonly ios: {
    readonly contentInset: 'automatic';
    readonly allowsLinkPreview: false;
    readonly scrollEnabled: true;
    readonly limitsNavigationsToAppBoundDomains: true;
  };
  readonly plugins: {
    readonly SsuoeKeystore: {
      readonly hostAppId: string;
      readonly enforceStrongBoxWhenAvailable: boolean;
      readonly mldsaAlgorithm: 'ML-DSA-87';
    };
    readonly SsuoeKeychain: {
      readonly hostAppId: string;
      readonly requireBiometricOrPasscode: boolean;
      readonly accessGroup: string;
    };
  };
}

export const CAPACITOR_CONFIG: CleanImageCapacitorConfig = {
  appId: 'com.cleanimage.os',
  appName: 'CleanImage',
  webDir: '../../dist/web-pwa',
  bundledWebRuntime: false,
  server: {
    androidScheme: 'https',
    iosScheme: 'https',
    cleartext: false,
  },
  android: {
    allowMixedContent: false,
    captureInput: true,
    webContentsDebuggingEnabled: false,
    minWebViewVersion: 110,
  },
  ios: {
    contentInset: 'automatic',
    allowsLinkPreview: false,
    scrollEnabled: true,
    limitsNavigationsToAppBoundDomains: true,
  },
  plugins: {
    SsuoeKeystore: {
      hostAppId: 'cleanimage-os-android',
      enforceStrongBoxWhenAvailable: true,
      mldsaAlgorithm: 'ML-DSA-87',
    },
    SsuoeKeychain: {
      hostAppId: 'cleanimage-os-ios',
      requireBiometricOrPasscode: true,
      accessGroup: 'com.cleanimage.os.ssuoe',
    },
  },
};

export default CAPACITOR_CONFIG;
