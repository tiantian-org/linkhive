//go:build darwin

package sysproxy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/desktoputil"
)

// networksetup / scutil paths on macOS.
var (
	networksetupBinary = firstExistingPath("/usr/sbin/networksetup", "networksetup")
	scutilBinary       = firstExistingPath("/usr/sbin/scutil", "scutil")
)

func firstExistingPath(paths ...string) string {
	for _, p := range paths {
		if strings.HasPrefix(p, "/") {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	if len(paths) == 0 {
		return ""
	}
	return paths[len(paths)-1]
}

// commandRunner executes a system tool and returns its stdout.
type commandRunner func(name string, args []string, timeout time.Duration) (string, error)

// notifyProxyChanged is a no-op on macOS: networksetup writes through
// configd/SCDynamicStore and scutil --proxy reads the live store.
func notifyProxyChanged() {}

// macServiceProxy captures the proxy switches of one network service before
// VPN Hub takes it over.
type macServiceProxy struct {
	PACURL       string `json:"pacUrl"`
	PACEnabled   bool   `json:"pacEnabled"`
	HTTPEnabled  bool   `json:"httpEnabled"`
	HTTPSEnabled bool   `json:"httpsEnabled"`
	SOCKSEnabled bool   `json:"socksEnabled"`
}

// macBackupDocument is the on-disk layout of proxy-backup.json on macOS. It
// keeps ours/oursHistory compatible with BackupState while Original stores
// the per-service settings.
type macBackupDocument struct {
	CreatedAt   string                     `json:"createdAt"`
	Original    map[string]macServiceProxy `json:"original"`
	Ours        string                     `json:"ours"`
	OursHistory []string                   `json:"oursHistory"`
}

// macProxy manages PAC proxy settings through networksetup and scutil.
type macProxy struct {
	dir  string
	file string
	run  commandRunner
}

// newSystemProxy creates the macOS system proxy implementation. When reg is
// non-nil (tests) the registry-backed cross-platform implementation is used.
func newSystemProxy(dir string, reg Registry) (SystemProxy, error) {
	if reg != nil {
		return newSystemProxyWithRegistry(dir, reg)
	}
	if dir == "" {
		return nil, errors.New("sysproxy: 数据目录不能为空")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &macProxy{
		dir:  dir,
		file: filepath.Join(dir, backupFileName),
		run:  defaultCommandRunner,
	}, nil
}

func defaultCommandRunner(name string, args []string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return string(out), err
	}
	return string(out), nil
}

// ParseScutilProxy extracts top-level keys of the <dictionary> output of
// `scutil --proxy`.
func ParseScutilProxy(text string) map[string]string {
	out := map[string]string{}
	depth := 0
	lineRe := regexp.MustCompile(`^  ([A-Za-z][A-Za-z0-9]*) : (.*)$`)
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasSuffix(trimmed, "{") {
			depth++
			continue
		}
		if strings.HasPrefix(trimmed, "}") {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 1 {
			if m := lineRe.FindStringSubmatch(line); m != nil {
				out[m[1]] = strings.TrimSpace(m[2])
			}
		}
	}
	return out
}

// ParseEnabledServices filters `-listallnetworkservices` output, dropping
// disabled services (marked with an asterisk) and header lines.
func ParseEnabledServices(text string) []string {
	services := []string{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "An asterisk") {
			continue
		}
		services = append(services, trimmed)
	}
	return services
}

var (
	enabledLineRe = regexp.MustCompile(`(?m)^Enabled:[ \t]*(Yes|No)[ \t]*$`)
	urlLineRe     = regexp.MustCompile(`(?m)^URL:[ \t]*(.*)$`)
)

func parseEnabled(text string) (bool, bool) {
	m := enabledLineRe.FindStringSubmatch(text)
	if m == nil {
		return false, false
	}
	return m[1] == "Yes", true
}

func parseAutoProxyURL(text string) string {
	m := urlLineRe.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func (p *macProxy) networksetup(args ...string) (string, error) {
	return p.run(networksetupBinary, args, 15*time.Second)
}

func (p *macProxy) readCurrent() (CurrentState, error) {
	state := CurrentState{"AutoConfigURL": nil, "ProxyEnable": nil, "ProxyServer": nil}
	out, err := p.run(scutilBinary, []string{"--proxy"}, 8*time.Second)
	if err != nil {
		return state, nil
	}
	dict := ParseScutilProxy(out)
	if url := dict["ProxyAutoConfigURLString"]; url != "" {
		v := url
		state["AutoConfigURL"] = &v
	}
	if enable, ok := dict["ProxyAutoConfigEnable"]; ok {
		v := enable
		state["ProxyEnable"] = &v
	}
	if host := dict["HTTPProxy"]; host != "" {
		server := host
		if port := dict["HTTPPort"]; port != "" {
			server += ":" + port
		}
		v := server
		state["ProxyServer"] = &v
	}
	return state, nil
}

func (p *macProxy) enabledServices() ([]string, error) {
	out, err := p.networksetup("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	return ParseEnabledServices(out), nil
}

func (p *macProxy) readServiceOriginal(service string) macServiceProxy {
	orig := macServiceProxy{}
	if out, err := p.networksetup("-getautoproxyurl", service); err == nil {
		orig.PACURL = parseAutoProxyURL(out)
		if on, ok := parseEnabled(out); ok {
			orig.PACEnabled = on
		}
	}
	if out, err := p.networksetup("-getwebproxy", service); err == nil {
		orig.HTTPEnabled, _ = parseEnabled(out)
	}
	if out, err := p.networksetup("-getsecurewebproxy", service); err == nil {
		orig.HTTPSEnabled, _ = parseEnabled(out)
	}
	if out, err := p.networksetup("-getsocksfirewallproxy", service); err == nil {
		orig.SOCKSEnabled, _ = parseEnabled(out)
	}
	return orig
}

func (p *macProxy) setServiceState(service, flag string, on bool) {
	value := "off"
	if on {
		value = "on"
	}
	_, _ = p.networksetup(flag, service, value)
}

func (p *macProxy) applyPacToServices(services []string, url string) error {
	for _, service := range services {
		if _, err := p.networksetup("-setautoproxyurl", service, url); err != nil {
			return err
		}
		if _, err := p.networksetup("-setautoproxystate", service, "on"); err != nil {
			return err
		}
		p.setServiceState(service, "-setwebproxystate", false)
		p.setServiceState(service, "-setsecurewebproxystate", false)
		p.setServiceState(service, "-setsocksfirewallproxystate", false)
	}
	return nil
}

func (p *macProxy) readDocument() (*macBackupDocument, bool) {
	data, err := os.ReadFile(p.file)
	if err != nil || string(data) == "null\n" || string(data) == "null" {
		return nil, false
	}
	var doc macBackupDocument
	if err := json.Unmarshal(data, &doc); err != nil || doc.Ours == "" {
		return nil, false
	}
	if doc.Original == nil {
		doc.Original = map[string]macServiceProxy{}
	}
	return &doc, true
}

func (p *macProxy) writeDocument(doc *macBackupDocument) error {
	return desktoputil.WriteJSONAtomic(p.file, doc)
}

// summaryOriginal projects the backup into the Windows-shaped Original map so
// ProxyState and diagnostics keep working without changes.
func summaryOriginal(doc *macBackupDocument) CurrentState {
	state := CurrentState{"AutoConfigURL": nil, "ProxyEnable": nil, "ProxyServer": nil}
	if doc == nil {
		return state
	}
	enable := "0"
	for _, orig := range doc.Original {
		if orig.PACURL != "" && state["AutoConfigURL"] == nil {
			v := orig.PACURL
			state["AutoConfigURL"] = &v
		}
		if orig.PACEnabled {
			enable = "1"
		}
	}
	state["ProxyEnable"] = &enable
	return state
}

// BackupPath returns proxy-backup.json.
func (p *macProxy) BackupPath() string { return p.file }

// ReadBackup returns the backup in the shared BackupState shape.
func (p *macProxy) ReadBackup() (*BackupState, bool) {
	doc, ok := p.readDocument()
	if !ok {
		return nil, false
	}
	return &BackupState{
		CreatedAt:   doc.CreatedAt,
		Original:    summaryOriginal(doc),
		Ours:        doc.Ours,
		OursHistory: doc.OursHistory,
	}, true
}

// Enable takes over PAC on every enabled network service.
func (p *macProxy) Enable(url string) (map[string]any, error) {
	current, err := p.readCurrent()
	if err != nil {
		return nil, err
	}
	services, err := p.enabledServices()
	if err != nil {
		return nil, err
	}
	if len(services) == 0 {
		return nil, errors.New("未找到可配置的网络服务（networksetup）")
	}
	doc, ok := p.readDocument()
	if !ok {
		doc = &macBackupDocument{
			CreatedAt: nowISO(),
			Original:  map[string]macServiceProxy{},
			Ours:      url,
		}
	}
	for _, service := range services {
		if _, exists := doc.Original[service]; !exists {
			doc.Original[service] = p.readServiceOriginal(service)
		}
	}
	doc.Ours = url
	doc.OursHistory = mergeHistory(doc.OursHistory, url)
	if err := p.writeDocument(doc); err != nil {
		return nil, err
	}
	if err := p.applyPacToServices(services, url); err != nil {
		return nil, err
	}
	previous := currentString(current, "AutoConfigURL")
	return map[string]any{
		"previous": previous,
		"foreign":  previous != "" && !strings.HasPrefix(previous, ownPrefix),
	}, nil
}

// UpdateURL refreshes the PAC URL on an existing takeover.
func (p *macProxy) UpdateURL(url string) (bool, error) {
	doc, ok := p.readDocument()
	if !ok {
		return false, nil
	}
	doc.Ours = url
	doc.OursHistory = mergeHistory(doc.OursHistory, url)
	if err := p.writeDocument(doc); err != nil {
		return false, err
	}
	services, err := p.enabledServices()
	if err != nil {
		return false, err
	}
	if err := p.applyPacToServices(services, url); err != nil {
		return false, err
	}
	return true, nil
}

// Restore puts back the per-service settings unless another tool took over.
func (p *macProxy) Restore(ownPrefixes []string) (map[string]any, error) {
	doc, ok := p.readDocument()
	current, err := p.readCurrent()
	if err != nil {
		return nil, err
	}
	currentURL := currentString(current, "AutoConfigURL")
	if !ok {
		if isOwnURL(currentURL, ownPrefixes) {
			services, err := p.enabledServices()
			if err != nil {
				return nil, err
			}
			for _, service := range services {
				p.setServiceState(service, "-setautoproxystate", false)
			}
			return map[string]any{"restored": true, "deleted": true}, nil
		}
		return map[string]any{"restored": false, "reason": "没有备份"}, nil
	}
	isOurs := currentURL == "" ||
		containsString(doc.OursHistory, currentURL) ||
		doc.Ours == currentURL ||
		isOwnURL(currentURL, ownPrefixes)
	if !isOurs {
		_ = os.Remove(p.file)
		return map[string]any{"restored": false, "skipped": true, "foreign": currentURL}, nil
	}
	for service, orig := range doc.Original {
		if orig.PACURL != "" {
			_, _ = p.networksetup("-setautoproxyurl", service, orig.PACURL)
		}
		p.setServiceState(service, "-setautoproxystate", orig.PACEnabled)
		if orig.PACURL == "" {
			_, _ = p.networksetup("-setautoproxyurl", service, "")
		}
		p.setServiceState(service, "-setwebproxystate", orig.HTTPEnabled)
		p.setServiceState(service, "-setsecurewebproxystate", orig.HTTPSEnabled)
		p.setServiceState(service, "-setsocksfirewallproxystate", orig.SOCKSEnabled)
	}
	_ = os.Remove(p.file)
	return map[string]any{"restored": true, "original": summaryOriginal(doc)}, nil
}

// State returns the proxy snapshot for the renderer.
func (p *macProxy) State() (ProxyState, error) {
	current, err := p.readCurrent()
	if err != nil {
		return ProxyState{}, err
	}
	doc, ok := p.readDocument()
	autoConfigURL := currentString(current, "AutoConfigURL")
	ours := autoConfigURL != "" && ok && containsString(doc.OursHistory, autoConfigURL)
	state := ProxyState{
		AutoConfigURL: autoConfigURL,
		ProxyEnable:   current["ProxyEnable"],
		ProxyServer:   currentString(current, "ProxyServer"),
		Ours:          ours,
		Active:        ours && currentString(current, "ProxyEnable") == "1",
		BackupExists:  ok,
	}
	if ok {
		state.Original = summaryOriginal(doc)
		state.ProtectedURL = doc.Ours
	}
	return state, nil
}

// WatchdogCheck reports whether PAC is still ours and switched on.
func (p *macProxy) WatchdogCheck() (map[string]any, error) {
	doc, ok := p.readDocument()
	if !ok {
		return map[string]any{"active": false}, nil
	}
	current, err := p.readCurrent()
	if err != nil {
		return nil, err
	}
	currentURL := currentString(current, "AutoConfigURL")
	enabled := currentString(current, "ProxyEnable") == "1"
	staticProxy := currentString(current, "ProxyServer")
	if currentURL == doc.Ours {
		return map[string]any{
			"active":      true,
			"changed":     !enabled,
			"current":     currentURL,
			"foreign":     false,
			"ours":        doc.Ours,
			"staticProxy": staticProxy,
		}, nil
	}
	return map[string]any{
		"active":      true,
		"changed":     true,
		"current":     currentURL,
		"foreign":     currentURL != "" && !containsString(doc.OursHistory, currentURL),
		"ours":        doc.Ours,
		"staticProxy": staticProxy,
	}, nil
}
