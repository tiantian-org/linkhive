//go:build !darwin

package main

// applyLaunchAgentWith is a compile-time stub for non-macOS builds; the Windows
// Run key path never invokes LaunchAgent functions.
func applyLaunchAgentWith(exe, env, dir string, enabled bool) error { return nil }

// launchAgentDir is only called on macOS.
func launchAgentDir() string { return "" }
