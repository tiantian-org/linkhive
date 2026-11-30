'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('hub', {
  getState: () => ipcRenderer.invoke('hub:getState'),
  rendererReady: () => ipcRenderer.invoke('hub:rendererReady'),
  submitAuthCode: (payload) => ipcRenderer.invoke('hub:submitAuthCode', payload),
  cancelAuthCode: (payload) => ipcRenderer.invoke('hub:cancelAuthCode', payload),
  saveInstance: (payload) => ipcRenderer.invoke('hub:saveInstance', payload),
  deleteInstance: (id) => ipcRenderer.invoke('hub:deleteInstance', id),
  startInstance: (id) => ipcRenderer.invoke('hub:startInstance', id),
  stopInstance: (id) => ipcRenderer.invoke('hub:stopInstance', id),
  restartInstance: (id) => ipcRenderer.invoke('hub:restartInstance', id),
  startAll: () => ipcRenderer.invoke('hub:startAll'),
  stopAll: () => ipcRenderer.invoke('hub:stopAll'),
  refreshResources: (id) => ipcRenderer.invoke('hub:refreshResources', id),
  getLogs: (id, count) => ipcRenderer.invoke('hub:getLogs', { id, count }),
  testRoute: (host) => ipcRenderer.invoke('hub:testRoute', host),
  getPacPreview: () => ipcRenderer.invoke('hub:getPacPreview'),
  extractHardid: () => ipcRenderer.invoke('hub:extractHardid'),
  importHardid: () => ipcRenderer.invoke('hub:importHardid'),
  clearHardid: () => ipcRenderer.invoke('hub:clearHardid'),
  saveSettings: (patch) => ipcRenderer.invoke('hub:saveSettings', patch),
  saveManualRules: (rules) => ipcRenderer.invoke('hub:saveManualRules', rules),
  setProxyEnabled: (enabled) => ipcRenderer.invoke('hub:setProxyEnabled', enabled),
  proxyRestore: () => ipcRenderer.invoke('hub:proxyRestore'),
  aiDiagnostics: (hint) => ipcRenderer.invoke('ai:diagnostics', hint),
  aiSaveDiagnostics: (hint) => ipcRenderer.invoke('ai:saveDiagnostics', hint),
  mcpGetInfo: () => ipcRenderer.invoke('mcp:getInfo'),
  mcpGetToken: () => ipcRenderer.invoke('mcp:getToken'),
  mcpSetEnabled: (enabled) => ipcRenderer.invoke('mcp:setEnabled', enabled),
  mcpSetAllowWrites: (allow) => ipcRenderer.invoke('mcp:setAllowWrites', allow),
  mcpSetPort: (port) => ipcRenderer.invoke('mcp:setPort', port),
  mcpRotateToken: () => ipcRenderer.invoke('mcp:rotateToken'),
  exportProfile: () => ipcRenderer.invoke('hub:exportProfile'),
  importProfile: () => ipcRenderer.invoke('hub:importProfile'),
  getInterfaces: () => ipcRenderer.invoke('hub:getInterfaces'),
  openLogs: () => ipcRenderer.invoke('hub:openLogs'),
  openExternal: (url) => ipcRenderer.invoke('hub:openExternal', url),
  quit: () => ipcRenderer.invoke('hub:quit'),
  showWindow: () => ipcRenderer.invoke('hub:showWindow'),
  onState: (callback) => {
    const listener = (_event, state) => callback(state);
    ipcRenderer.on('hub:state', listener);
    return () => ipcRenderer.removeListener('hub:state', listener);
  },
  onLog: (callback) => {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('hub:log', listener);
    return () => ipcRenderer.removeListener('hub:log', listener);
  },
  onToast: (callback) => {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('hub:toast', listener);
    return () => ipcRenderer.removeListener('hub:toast', listener);
  },
  onAuthChallenge: (callback) => {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('hub:auth-challenge', listener);
    return () => ipcRenderer.removeListener('hub:auth-challenge', listener);
  },
  onAuthChallengeDismiss: (callback) => {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('hub:auth-challenge-dismiss', listener);
    return () => ipcRenderer.removeListener('hub:auth-challenge-dismiss', listener);
  },
});
