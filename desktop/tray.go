package main

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/getlantern/systray"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
)

//go:embed build/windows/icon.ico
var trayIconICO []byte

// trayIconPaths lists fallback icon locations on disk.
var trayIconPaths = []string{
	filepath.Join("build", "windows", "icon.ico"),
	filepath.Join("build", "icon.ico"),
}

// trayMenuItem is the subset of systray.MenuItem used by the menu sync logic.
type trayMenuItem interface {
	SetTitle(string)
	SetTooltip(string)
	Check()
	Uncheck()
	Show()
	Hide()
	Disable()
}

// tray holds the state of the system tray icon.
type tray struct {
	app *App

	mu         sync.Mutex
	started    bool
	statusItem trayMenuItem
	items      map[string]trayMenuItem
	newItem    func(title, tooltip string, onClick func()) trayMenuItem
	setTooltip func(string)
}

// startTray installs the system tray icon on a dedicated OS thread.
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

// instanceStatus returns the current runtime status string of an instance.
func (a *App) instanceStatus(id string) string {
	if state, ok := a.runtimeStates()[id].(map[string]any); ok {
		if status, _ := state["status"].(string); status != "" {
			return status
		}
	}
	return "stopped"
}

// trayStatusLabel formats the summary label shared by tooltip and first item.
func trayStatusLabel(running, errored int) string {
	switch {
	case errored > 0:
		return fmt.Sprintf("%d 个已连接 · %d 个异常", running, errored)
	case running > 0:
		return fmt.Sprintf("%d 个已连接", running)
	default:
		return "未连接"
	}
}

// syncInstances updates the status item and instance menu items, adding new
// instances and hiding deleted ones.
func (t *tray) syncInstances(instances []config.Instance, statusOf func(string) string) {
	running, errored := 0, 0
	for _, inst := range instances {
		switch statusOf(inst.ID) {
		case "running":
			running++
		case "error":
			errored++
		}
	}
	summary := "VPN Hub · " + trayStatusLabel(running, errored)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.statusItem != nil {
		t.statusItem.SetTitle(summary)
	}
	if t.setTooltip != nil {
		t.setTooltip(summary)
	}

	keep := map[string]bool{}
	for _, inst := range instances {
		keep[inst.ID] = true
		name := firstNonEmpty(inst.Name, "未命名")
		status := statusOf(inst.ID)
		label := statusText[status]
		if label == "" {
			label = "未知"
		}
		title := fmt.Sprintf("%s（%s）", name, label)
		checked := status == "running" || status == "starting" || status == "auth"

		item, exists := t.items[inst.ID]
		if !exists {
			if t.newItem == nil {
				continue
			}
			instanceID := inst.ID
			item = t.newItem(title, "连接 / 断开 "+name, func() {
				t.app.toggleInstance(instanceID)
			})
			t.items[inst.ID] = item
		}
		item.Show()
		item.SetTitle(title)
		item.SetTooltip("连接 / 断开 " + name)
		if checked {
			item.Check()
		} else {
			item.Uncheck()
		}
	}
	for id, item := range t.items {
		if !keep[id] {
			item.Hide()
			delete(t.items, id)
		}
	}
}

// toggleInstance connects or disconnects a gateway from the tray menu.
func (a *App) toggleInstance(id string) {
	status := a.instanceStatus(id)
	switch status {
	case "running", "starting", "auth":
		a.cancelAuthChallenges(id, "")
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

// updateTray refreshes the labels and check marks of the tray menu.
func (a *App) updateTray() {
	if a.store == nil {
		return
	}
	a.mu.Lock()
	tr := a.tray
	a.mu.Unlock()
	if tr == nil {
		return
	}
	tr.syncInstances(a.store.Instances(), a.instanceStatus)
}

// loadTrayIcon returns the embedded ICO icon so it works regardless of CWD.
func loadTrayIcon() []byte {
	if len(trayIconICO) > 0 {
		return trayIconICO
	}
	for _, candidate := range trayIconPaths {
		if data, err := os.ReadFile(candidate); err == nil && len(data) > 0 {
			return data
		}
	}
	return nil
}
