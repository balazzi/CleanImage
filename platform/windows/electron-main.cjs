/**
 * CleanImage Desktop Shell (Windows & macOS Electron Hardened Main Process)
 * Enforces contextIsolation: true, sandbox: true, nodeIntegration: false,
 * strict preload bridge, navigation confinement to 127.0.0.1, and popup denial.
 */
'use strict';

const path = require('node:path');

function createCleanImageDesktopConfig() {
  return {
    productName: 'CleanImage',
    appId: 'com.cleanimage.desktop',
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
    staticFallback: path.join(__dirname, '..', '..', 'public', 'index.html'),
  };
}

function isAllowedDesktopUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return (
      (parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')) ||
      parsed.protocol === 'file:'
    );
  } catch {
    return false;
  }
}

if (typeof process !== 'undefined' && process.versions && process.versions.electron) {
  const { app, BrowserWindow } = require('electron');
  const cfg = createCleanImageDesktopConfig();
  app.whenReady().then(() => {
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
