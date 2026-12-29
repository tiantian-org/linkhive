//go:build !darwin

package instance

// cleanupLeftoverDarwin is never called outside macOS.
func (m *Manager) cleanupLeftoverDarwin() {}
