/**
 * CleanImage Desktop Shell (Windows & macOS Electron Hardened Main Process)
 * Enforces contextIsolation: true, sandbox: true, nodeIntegration: false,
 * strict preload bridge, navigation confinement strictly to 127.0.0.1 or PUBLIC_DIR,
 * permission request denial, and popup denial.
 */
'use strict';

const path = require('node:path');
const { fileURLToPath } = require('node:url');

const PUBLIC_DIR = path.resolve(__dirname, '..', '..', 'public');

function createCleanImageDesktopConfig() {
  return {
    productName: 'CleanImage',
    appId: 'com.cleanimage.os',
    width: 1280,
    height: 860,
    minWidth: 420,
    minHeight: 740,
    backgroundColor: '#040608',
    titleBarStyle: 'hiddenInset',
    webPreferences: {
      preload: path.join(__dirname, 'electron-preload.cjs'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      enableRemoteModule: false,
      navigateOnDragDrop: false,
    },
    entryUrl: 'http://127.0.0.1:8787',
    staticFallback: path.join(PUBLIC_DIR, 'index.html'),
  };
}

function isAllowedDesktopUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')) {
      return true;
    }
    if (parsed.protocol === 'file:') {
      const targetPath = path.resolve(fileURLToPath(parsed));
      return targetPath === PUBLIC_DIR || targetPath.startsWith(PUBLIC_DIR + path.sep);
    }
    return false;
  } catch {
    return false;
  }
}

if (typeof process !== 'undefined' && process.versions && process.versions.electron) {
  const { app, BrowserWindow, session } = require('electron');
  const cfg = createCleanImageDesktopConfig();
  app.whenReady().then(() => {
    session.defaultSession.setPermissionRequestHandler((_wc, permission, callback, details) => {
      const originOk = details?.requestingUrl ? isAllowedDesktopUrl(details.requestingUrl) : false;
      callback(originOk && permission === 'media');
    });

    const win = new BrowserWindow(cfg);
    win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
    win.webContents.on('will-navigate', (event, targetUrl) => {
      if (!isAllowedDesktopUrl(targetUrl)) {
        event.preventDefault();
      }
    });
    win.loadURL(cfg.entryUrl).catch(() => win.loadFile(cfg.staticFallback));
  });
  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
}

module.exports = { createCleanImageDesktopConfig, isAllowedDesktopUrl };
