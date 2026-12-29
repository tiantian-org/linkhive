//go:build darwin

package main

// goos returns the operating system the shell was built for.
func goos() string {
	return "darwin"
}
