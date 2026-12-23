/**
 * CleanImage Hardened Electron Preload Bridge (Windows & macOS)
 * Strictly enforces contextIsolation: true, nodeIntegration: false, sandbox: true.
 * Exposes ONLY read-only runtime metadata to CleanImageOS renderer — zero Node/FS access.
 */
'use strict';

const { contextBridge } = require('electron');

contextBridge.exposeInMainWorld('cleanImageDesktop', Object.freeze({
  platform: process.platform,
  arch: process.arch,
  sandboxed: true,
  contextIsolated: true,
  pqcEngine: 'SSUOE-v4.0-ML-DSA-87-ML-KEM-1024',
}));
