export interface CapacitorHardenedConfig {
  readonly appId: string;
  readonly appName: string;
  readonly webDir: string;
  readonly bundledWebRuntime: boolean;
  readonly server: {
    readonly androidScheme: 'https';
    readonly iosScheme: 'https';
    readonly hostname: string;
  };
  readonly android: {
    readonly allowMixedContent: boolean;
    readonly captureInput: boolean;
    readonly webContentsDebuggingEnabled: boolean;
  };
  readonly ios: {
    readonly contentInset: 'always';
    readonly limitsNavigationsToAppBoundDomains: boolean;
  };
  readonly plugins: Record<string, Record<string, unknown>>;
}

const config: CapacitorHardenedConfig = {
  appId: 'com.cleanimage.os',
  appName: 'CleanImageOS',
  webDir: 'dist/web-pwa',
  bundledWebRuntime: false,
  server: {
    androidScheme: 'https',
    iosScheme: 'https',
    hostname: 'app.cleanimage.app',
  },
  android: {
    allowMixedContent: false,
    captureInput: true,
    webContentsDebuggingEnabled: false,
  },
  ios: {
    contentInset: 'always',
    limitsNavigationsToAppBoundDomains: true,
  },
  plugins: {
    SplashScreen: {
      launchShowDuration: 1200,
      backgroundColor: '#030712',
      androidScaleType: 'CENTER_CROP',
      showSpinner: false,
    },
    StatusBar: {
      style: 'dark',
      backgroundColor: '#030712',
    },
  },
};

export default config;
