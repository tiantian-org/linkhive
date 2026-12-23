# Third-party notices

## LinkHive

This application bundles `linkhive.exe`, built from the Go sources in this
repository (https://github.com/tiantian-org/linkhive, AGPL-3.0).

LinkHive is a derivative of zju-connect (https://github.com/mythologyli/zju-connect,
AGPL-3.0), which is in turn based on EasierConnect
(https://github.com/lyc8503/EasierConnect).

Source code for the bundled version is available in this repository. The
wrapper application launches the binary as a separate process and communicates
only through its documented configuration and local proxy interfaces.

## Wails, uTLS, systray

- Wails v2 — MIT License — https://github.com/wailsapp/wails
- uTLS — BSD-3-Clause — https://github.com/refraction-networking/utls
- getlantern/systray — MIT License — https://github.com/getlantern/systray
- golang.org/x/sys — BSD-3-Clause — https://cs.opensource.google/go/x/sys

## Historical Electron build

Releases up to 0.2.3 were built with Electron and koffi; the 0.3.0 desktop
shell replaced them with Wails v2. The configuration format and DPAPI-encrypted
secrets written by the earlier build remain compatible.
