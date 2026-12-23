//go:build windows

package main

import (
	"golang.org/x/sys/windows/registry"
)

// runKeyPath is the Windows key that holds the auto start entries.
const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

// registryRunKey writes or removes an auto start entry.
func registryRunKey(name string, command string, enabled bool) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if !enabled {
		if err := key.DeleteValue(name); err != nil && err != registry.ErrNotExist {
			return err
		}
		return nil
	}
	return key.SetStringValue(name, command)
}
