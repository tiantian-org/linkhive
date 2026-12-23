package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/getlantern/systray"
)

// trayIconPaths lists the places the application icon can be found.
var trayIconPaths = []string{
	filepath.Join("build", "windows", "icon.ico"),
	filepath.Join("build", "icon.ico"),
	filepath.Join("build", "icon.png"),
}

// tray holds the state of the system tray icon.
type tray struct {
	app *App

	mu        sync.Mutex
	started   bool
	statusItem *systray.MenuItem
	items     map[string]*systray.MenuItem
}

// startTray installs the system tray icon.
//
// The tray owns a dedicated message loop, so it runs on its own locked OS
// thread. That keeps it independent from the WebView2 message loop that Wails
// runs on the main thread.
func (a *App) startTray() {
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
	systray.SetTooltip("VPN Hub")

	tray := &tray{app: a, items: map[string]*systray.MenuItem{}}
	tray.statusItem = systray.AddMenuItem("VPN Hub · 未连接", "当前状态")
	tray.statusItem.Disable()
	systray.AddSeparator()

	for _, inst := range a.store.Instances() {
		name := firstNonEmpty(inst.Name, "未命名")
		item := systray.AddMenuItem(name, "连接 / 断开 "+name)
		instanceID := inst.ID
		go func() {
			for range item.ClickedCh {
				a.toggleInstance(instanceID)
			}
		}()
		tray.items[instanceID] = item
	}

	systray.AddSeparator()
	startAll := systray.AddMenuItem("全部启动", "连接所有网关")
	go func() {
		for range startAll.ClickedCh {
			_, _ = a.manager.StartAll(false)
			go a.tryEnableProxy()
			a.scheduleRebuild()
			a.updateTray()
		}
	}()
	stopAll := systray.AddMenuItem("全部停止", "断开所有网关")
	go func() {
		for range stopAll.ClickedCh {
			_ = a.manager.StopAll()
			a.scheduleRebuild()
			go a.restoreProxyIfIdle()
			a.updateTray()
		}
	}()

	systray.AddSeparator()
	show := systray.AddMenuItem("打开主界面", "显示 VPN Hub 窗口")
	go func() {
		for range show.ClickedCh {
			a.ShowWindow()
		}
	}()
	restore := systray.AddMenuItem("恢复系统代理", "恢复原来的系统代理设置")
	go func() {
		for range restore.ClickedCh {
			if _, err := a.proxy.Restore(a.ownProxyPrefixes()); err == nil {
				a.notify("info", "已恢复系统代理设置")
				a.sendState()
			}
		}
	}()
	quit := systray.AddMenuItem("退出", "退出 VPN Hub")
	go func() {
		for range quit.ClickedCh {
			a.Quit()
			return
		}
	}()

	tray.mu.Lock()
	tray.started = true
	tray.mu.Unlock()

	a.updateTray()
}

// toggleInstance connects or disconnects a gateway from the tray menu.
func (a *App) toggleInstance(id string) {
	state := a.manager.RuntimeOf(id)
	status, _ := state["status"].(string)
	switch status {
	case "running", "starting", "auth":
		_ = a.manager.Stop(id)
		go a.restoreProxyIfIdle()
	default:
		if _, err := a.manager.Start(id, false); err != nil {
			a.notify("error", err.Error())
		} else {
			go a.tryEnableProxy()
		}
	}
	a.scheduleRebuild()
	a.updateTray()
}

// updateTray refreshes the labels and the check marks of the tray menu.
func (a *App) updateTray() {
	if a.store == nil {
		return
	}
	running := 0
	errored := 0
	for _, inst := range a.store.Instances() {
		state := a.manager.RuntimeOf(inst.ID)
		status, _ := state["status"].(string)
		if status == "running" {
			running++
		}
		if status == "error" {
			errored++
		}
	}
	label := "未连接"
	switch {
	case errored > 0:
		label = fmt.Sprintf("%d 个已连接 · %d 个异常", running, errored)
	case running > 0:
		label = fmt.Sprintf("%d 个已连接", running)
	}
	systray.SetTooltip("VPN Hub · " + label)
	systray.SetTitle("VPN Hub")
}

// loadTrayIcon reads the tray icon from disk.
func loadTrayIcon() []byte {
	for _, candidate := range trayIconPaths {
		if data, err := os.ReadFile(candidate); err == nil && len(data) > 0 {
			return data
		}
	}
	// Fall back to the icon next to the executable.
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "resources", "icon.png")
		if data, err := os.ReadFile(candidate); err == nil && len(data) > 0 {
			return data
		}
	}
	return nil
}
