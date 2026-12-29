//go:build !windows && !darwin

package sysproxy

import (
	"errors"
	"path/filepath"
)

// ErrUnsupportedPlatform is reported by every operation that needs the
// Windows Internet Settings.
var ErrUnsupportedPlatform = errors.New("当前平台暂不支持系统代理接管")

// newSystemProxy creates the system proxy implementation. Without a registry
// access layer the platform does not support the takeover and an
// implementation that reports the reason is returned.
func newSystemProxy(dir string, reg Registry) (SystemProxy, error) {
	if reg == nil {
		return &unsupportedProxy{dir: dir, file: filepath.Join(dir, backupFileName)}, nil
	}
	return newSystemProxyWithRegistry(dir, reg)
}

// unsupportedProxy answers every takeover request with a clear error.
type unsupportedProxy struct {
	dir  string
	file string
}

// Enable is not supported outside Windows.
func (p *unsupportedProxy) Enable(string) (map[string]any, error) {
	return nil, ErrUnsupportedPlatform
}

// UpdateURL is not supported outside Windows.
func (p *unsupportedProxy) UpdateURL(string) (bool, error) {
	return false, ErrUnsupportedPlatform
}

// Restore is not supported outside Windows.
func (p *unsupportedProxy) Restore([]string) (map[string]any, error) {
	return nil, ErrUnsupportedPlatform
}

// State is not supported outside Windows.
func (p *unsupportedProxy) State() (ProxyState, error) {
	return ProxyState{}, ErrUnsupportedPlatform
}

// WatchdogCheck is not supported outside Windows.
func (p *unsupportedProxy) WatchdogCheck() (map[string]any, error) {
	return nil, ErrUnsupportedPlatform
}

// ReadBackup still reports a stored backup so that the renderer can show the
// takeover state.
func (p *unsupportedProxy) ReadBackup() (*BackupState, bool) {
	return readBackupFile(p.file)
}

// BackupPath returns the path of proxy-backup.json.
func (p *unsupportedProxy) BackupPath() string {
	return p.file
}

// notifyProxyChanged does nothing outside Windows.
func notifyProxyChanged() {}
