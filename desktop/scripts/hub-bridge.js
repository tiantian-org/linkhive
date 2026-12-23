'use strict';

// Bridges the historical `window.hub` IPC contract of the Electron build to
// the Wails bindings.
//
// The renderer (src/renderer/app.js) is shared between both shells, so this
// file must expose exactly the same 37 request methods and 5 event
// subscriptions as desktop/src/preload.js did.
//
// Semantics required by the renderer:
//   * a handler that returned a business result resolves with that result
//   * a handler that threw rejects the promise (the renderer uses try/catch)
//   * every event callback receives exactly one payload argument

(function bootstrapHubBridge(global) {
  const INVOKE_MAP = {
    getState: 'GetState',
    rendererReady: 'RendererReady',
    submitAuthCode: 'SubmitAuthCode',
    cancelAuthCode: 'CancelAuthCode',
    saveInstance: 'SaveInstance',
    deleteInstance: 'DeleteInstance',
    startInstance: 'StartInstance',
    stopInstance: 'StopInstance',
    restartInstance: 'RestartInstance',
    startAll: 'StartAll',
    stopAll: 'StopAll',
    refreshResources: 'RefreshResources',
    getLogs: 'GetLogs',
    testRoute: 'TestRoute',
    getPacPreview: 'GetPacPreview',
    extractHardid: 'ExtractHardid',
    importHardid: 'ImportHardid',
    clearHardid: 'ClearHardid',
    saveSettings: 'SaveSettings',
    saveManualRules: 'SaveManualRules',
    setProxyEnabled: 'SetProxyEnabled',
    proxyRestore: 'ProxyRestore',
    aiDiagnostics: 'AIDiagnostics',
    aiSaveDiagnostics: 'AISaveDiagnostics',
    mcpGetInfo: 'MCPGetInfo',
    mcpGetToken: 'MCPGetToken',
    mcpSetEnabled: 'MCPSetEnabled',
    mcpSetAllowWrites: 'MCPSetAllowWrites',
    mcpSetPort: 'MCPSetPort',
    mcpRotateToken: 'MCPRotateToken',
    exportProfile: 'ExportProfile',
    importProfile: 'ImportProfile',
    getInterfaces: 'GetInterfaces',
    openLogs: 'OpenLogs',
    openExternal: 'OpenExternal',
    quit: 'Quit',
    showWindow: 'ShowWindow',
  };

  const EVENT_MAP = {
    onState: 'hub:state',
    onLog: 'hub:log',
    onToast: 'hub:toast',
    onAuthChallenge: 'hub:auth-challenge',
    onAuthChallengeDismiss: 'hub:auth-challenge-dismiss',
  };

  function bindings() {
    const go = global.go;
    if (!go || !go.main || !go.main.App) {
      return null;
    }
    return go.main.App;
  }

  function call(method, args) {
    const target = bindings();
    if (!target || typeof target[method] !== 'function') {
      return Promise.reject(new Error(`Wails binding unavailable: ${method}`));
    }
    return target[method](...args);
  }

  const hub = {};

  Object.keys(INVOKE_MAP).forEach((key) => {
    const method = INVOKE_MAP[key];
    hub[key] = function hubInvoke(...args) {
      // getLogs is the only method whose Electron signature used two
      // positional arguments while the Go binding takes a single object.
      if (key === 'getLogs') {
        const [id, count] = args;
        return call(method, [{ id, count }]);
      }
      return call(method, args);
    };
  });

  Object.keys(EVENT_MAP).forEach((key) => {
    const eventName = EVENT_MAP[key];
    hub[key] = function hubSubscribe(callback) {
      const runtime = global.runtime;
      if (!runtime || typeof runtime.EventsOn !== 'function') {
        return function noop() {};
      }
      return runtime.EventsOn(eventName, callback);
    };
  });

  global.hub = hub;
})(typeof window !== 'undefined' ? window : globalThis);
