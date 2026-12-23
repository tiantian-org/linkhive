package main

// startHousekeeping runs one-off startup maintenance off the Wails startup path.
func (a *App) startHousekeeping() {
	if a.manager != nil {
		go a.manager.CleanupLeftoverInstances()
		go a.manager.SanitizeLogs()
	}
	go a.warmBinaryVersion()
}
