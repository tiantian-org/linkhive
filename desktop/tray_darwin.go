//go:build darwin

package main

// startTray is a no-op on macOS. getlantern/systray ships its own Objective-C
// AppDelegate class and runs [NSApp run], which collides with Wails' AppDelegate
// at link time and replaces its delegate at runtime. macOS uses the Dock icon
// (with native app-hide on close and Dock-click reopen) instead of a tray icon.
func (a *App) startTray() {}

// stop has nothing to tear down when the tray is disabled.
func (t *tray) stop() {}
