//go:build windows

package sysproxy

import (
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// internetSettingsPath is the Internet Settings key relative to HKCU.
const internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// InternetSetOptionW options used to tell WinINet that the settings changed.
const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

var (
	wininet               = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption = wininet.NewProc("InternetSetOptionW")
)

// newSystemProxy creates the system proxy implementation. When registry is
// nil the real Internet Settings key of the current user is used.
func newSystemProxy(dir string, reg Registry) (SystemProxy, error) {
	if reg == nil {
		real, err := newWindowsRegistry()
		if err != nil {
			return nil, err
		}
		reg = real
	}
	return newSystemProxyWithRegistry(dir, reg)
}

// windowsRegistry reads and writes the Internet Settings values of the
// current user.
type windowsRegistry struct {
	key registry.Key
}

// newWindowsRegistry opens the Internet Settings key for reading and writing.
func newWindowsRegistry() (Registry, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil, fmt.Errorf("sysproxy: 无法打开 Internet Settings 注册表项: %w", err)
	}
	return &windowsRegistry{key: key}, nil
}

// Get returns the value of name. REG_DWORD values are reported as decimal
// strings, unknown value types are reported as missing.
func (r *windowsRegistry) Get(name string) (string, bool, error) {
	_, valueType, err := r.key.GetValue(name, nil)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("sysproxy: 读取注册表值 %s 失败: %w", name, err)
	}
	switch valueType {
	case registry.DWORD:
		number, _, err := r.key.GetIntegerValue(name)
		if err != nil {
			if errors.Is(err, registry.ErrNotExist) {
				return "", false, nil
			}
			if errors.Is(err, registry.ErrUnexpectedType) {
				return "", false, nil
			}
			return "", false, fmt.Errorf("sysproxy: 读取注册表值 %s 失败: %w", name, err)
		}
		return strconv.FormatUint(number, 10), true, nil
	case registry.SZ, registry.EXPAND_SZ:
		value, _, err := r.key.GetStringValue(name)
		if err != nil {
			if errors.Is(err, registry.ErrNotExist) {
				return "", false, nil
			}
			return "", false, fmt.Errorf("sysproxy: 读取注册表值 %s 失败: %w", name, err)
		}
		return value, true, nil
	default:
		return "", false, nil
	}
}

// Set writes value under name using the requested value type.
func (r *windowsRegistry) Set(name, value, valueType string) error {
	switch valueType {
	case "REG_DWORD":
		number, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return fmt.Errorf("sysproxy: 注册表值 %s 不是合法的 DWORD: %w", name, err)
		}
		if err := r.key.SetDWordValue(name, uint32(number)); err != nil {
			return fmt.Errorf("sysproxy: 写入注册表值 %s 失败: %w", name, err)
		}
		return nil
	default:
		if err := r.key.SetStringValue(name, value); err != nil {
			return fmt.Errorf("sysproxy: 写入注册表值 %s 失败: %w", name, err)
		}
		return nil
	}
}

// Delete removes name, a missing value is ignored.
func (r *windowsRegistry) Delete(name string) error {
	if err := r.key.DeleteValue(name); err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("sysproxy: 删除注册表值 %s 失败: %w", name, err)
	}
	return nil
}

// notifyProxyChanged tells WinINet that the proxy settings changed.
func notifyProxyChanged() {
	if procInternetSetOption.Addr() == 0 {
		return
	}
	procInternetSetOption.Call(0, uintptr(internetOptionSettingsChanged), 0, 0)
	procInternetSetOption.Call(0, uintptr(internetOptionRefresh), 0, 0)
}
