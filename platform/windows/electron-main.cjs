/**
 * CleanImage Desktop Shell (Windows & macOS Electron Hardened Main Process)
 * Enforces contextIsolation: true, sandbox: true, nodeIntegration: false, and local CleanImage server bootstrap.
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
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
    entryUrl: 'http://127.0.0.1:8787',
    staticFallback: path.join(__dirname, '..', '..', 'public', 'index.html'),
  };
}

if (typeof process !== 'undefined' && process.versions && process.versions.electron) {
  const { app, BrowserWindow } = require('electron');
  const cfg = createCleanImageDesktopConfig();
  app.whenReady().then(() => {
    const win = new BrowserWindow(cfg);
    win.loadURL(cfg.entryUrl).catch(() => win.loadFile(cfg.staticFallback));
  });
  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
}

module.exports = { createCleanImageDesktopConfig };
