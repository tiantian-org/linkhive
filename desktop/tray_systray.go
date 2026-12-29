//go:build !darwin

package main

import (
	"runtime"

	"github.com/getlantern/systray"
)

// startTray installs the system tray icon on a dedicated OS thread.
func (a *App) startTray() {
	if runtime.GOOS == "darwin" {
		// getlantern/systray replaces NSApplication.delegate and runs its own
		// [NSApp run] loop, which conflicts with Wails on macOS. macOS uses the
		// Dock icon (with native app-hide on close) instead of a tray icon.
		return
	}
	icon := loadTrayIcon()
	go func() {
		runtime.LockOSThread()
		systray.Run(func() {
			a.trayReady(icon)
		}, func() {})
	}()
}

// trayReady builds the tray menu once the tray is available.
func (a *App) trayReady(icon []byte) {
	if len(icon) > 0 {
		systray.SetIcon(icon)
	}

	tr := &tray{
		app:   a,
		items: map[string]trayMenuItem{},
		setTooltip: func(tip string) {
			systray.SetTooltip(tip)
		},
	}
	tr.newItem = func(title, tooltip string, onClick func()) trayMenuItem {
		item := systray.AddMenuItem(title, tooltip)
		go func() {
			for range item.ClickedCh {
				onClick()
			}
		}()
		return item
	}

	statusItem := systray.AddMenuItem("VPN Hub · 未连接", "当前状态")
	statusItem.Disable()
	tr.statusItem = statusItem
	systray.AddSeparator()

	tr.syncInstances(a.store.Instances(), a.instanceStatus)

	systray.AddSeparator()
	tr.newItem("全部启动", "连接所有网关", func() {
		_, _ = a.manager.StartAll(false)
		go a.tryEnableProxy()
		a.scheduleRebuild()
		a.updateTray()
	})
	tr.newItem("全部停止", "断开所有网关", func() {
		_ = a.manager.StopAll()
		a.scheduleRebuild()
		go a.restoreProxyIfIdle()
		a.updateTray()
	})

	systray.AddSeparator()
	tr.newItem("打开主界面", "显示 VPN Hub 窗口", func() {
		a.showWindow()
	})
	tr.newItem("恢复系统代理", "恢复原来的系统代理设置", func() {
		if _, err := a.proxy.Restore(a.ownProxyPrefixes()); err == nil {
			a.notify("info", "已恢复系统代理设置")
			a.sendState()
		}
	})
	tr.newItem("退出", "退出 VPN Hub", func() {
		_, _ = a.Quit()
	})

	tr.mu.Lock()
	tr.started = true
	tr.mu.Unlock()

	a.mu.Lock()
	a.tray = tr
	a.mu.Unlock()
	a.updateTray()
}

// stop removes the tray icon from the system tray on shutdown.
func (t *tray) stop() {
	t.mu.Lock()
	started := t.started
	t.mu.Unlock()
	if started {
		systray.Quit()
	}
}
