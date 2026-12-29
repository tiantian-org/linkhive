// Command VPNHub is the desktop shell of VPN Hub.
//
// The VPN kernel (linkhive) stays a separate process; this binary only manages
// it, serves the local PAC file and talks to the renderer through the Wails
// bindings.
package main

import (
	"embed"
	"log"
	"os"
	"runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"

	"github.com/tiantian-org/linkhive/desktop/internal/config"
	"github.com/tiantian-org/linkhive/desktop/internal/secret"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp()

	startMinimized, launchAtLogin := false, false
	store := config.NewStore(app.dataDir, secret.NewWithDataDir(app.dataDir))
	if _, err := store.Load(); err == nil {
		settings := store.Settings()
		startMinimized, launchAtLogin = settings.StartMinimized, settings.LaunchAtLogin
	}

	err := wails.Run(&options.App{
		Title:             "VPN Hub - 多 VPN 聚合助手",
		HideWindowOnClose: runtime.GOOS == "darwin",
		Width:             1180,
		Height:            780,
		MinWidth:          960,
		MinHeight:         640,
		StartHidden:       shouldStartHidden(os.Args, startMinimized, launchAtLogin),
		BackgroundColour:  &options.RGBA{R: 244, G: 244, B: 240, A: 255},
		AssetServer:       &assetserver.Options{Assets: assets},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId:               "cn.zhaojiale.vpnhub",
			OnSecondInstanceLaunch: app.onSecondInstance,
		},
		OnStartup:     app.startup,
		OnDomReady:    app.domReady,
		OnBeforeClose: app.beforeClose,
		OnShutdown:    app.shutdown,
		Bind:          []interface{}{app},
	})
	if err != nil {
		log.Fatal(err)
	}
}
