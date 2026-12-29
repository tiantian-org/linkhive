//go:build !windows && !darwin

package main

import "fmt"

// registryRunKey is not available outside Windows.
func registryRunKey(name string, command string, enabled bool) error {
	return fmt.Errorf("当前平台暂不支持开机自启")
}
