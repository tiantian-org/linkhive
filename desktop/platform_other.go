//go:build !windows && !darwin

package main

// goos returns the operating system the shell was built for.
func goos() string {
	return "other"
}
