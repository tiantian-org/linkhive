'use strict';

let notifyImpl = null;

function init() {
  if (notifyImpl !== null) return notifyImpl;
  try {
    const koffi = require('koffi');
    const wininet = koffi.load('wininet.dll');
    const setOption = wininet.func('bool InternetSetOptionW(void *hInternet, uint32 dwOption, void *lpBuffer, uint32 dwBufferLength)');
    notifyImpl = () => {
      try {
        setOption(null, 39, null, 0); // INTERNET_OPTION_SETTINGS_CHANGED
        setOption(null, 37, null, 0); // INTERNET_OPTION_REFRESH
        return true;
      } catch {
        return false;
      }
    };
  } catch {
    notifyImpl = () => false;
  }
  return notifyImpl;
}

function notifyProxyChanged() {
  return init()();
}

module.exports = { notifyProxyChanged };
