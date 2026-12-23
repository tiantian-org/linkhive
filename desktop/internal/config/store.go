package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/desktoputil"
	"github.com/tiantian-org/linkhive/desktop/internal/routing"
	"github.com/tiantian-org/linkhive/desktop/internal/secret"
)

// Store owns config.json. All exported methods are safe for concurrent use.
type Store struct {
	mu    sync.RWMutex
	dir   string
	file  string
	codec *secret.Codec
	state State
}

// NewStore creates a store rooted at dir.
func NewStore(dir string, codec *secret.Codec) *Store {
	if codec == nil {
		codec = secret.New()
	}
	return &Store{
		dir:   dir,
		file:  filepath.Join(dir, "config.json"),
		codec: codec,
		state: State{Version: Version, Settings: DefaultSettings(), Instances: []Instance{}, ManualRules: []ManualRule{}},
	}
}

// Dir returns the directory that holds config.json.
func (s *Store) Dir() string { return s.dir }

// File returns the absolute path of config.json.
func (s *Store) File() string { return s.file }

// Load reads config.json and normalizes it. A missing file yields the defaults.
func (s *Store) Load() (*State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := desktoputil.EnsureDir(s.dir); err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := desktoputil.ReadJSON(s.file, &raw); err != nil {
		if !os.IsNotExist(err) {
			// A broken file must not stop the application; fall back to defaults.
			raw = nil
		} else {
			raw = nil
		}
	}
	s.state = NormalizeState(raw)
	return &s.state, nil
}

// Save writes config.json atomically.
func (s *Store) Save() error {
	s.mu.RLock()
	state := s.state
	s.mu.RUnlock()
	return desktoputil.WriteJSONAtomic(s.file, state)
}

// Settings returns a copy of the current settings.
func (s *Store) Settings() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Settings
}

// Instances returns a copy of the configured instances.
func (s *Store) Instances() []Instance {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Instance, len(s.state.Instances))
	copy(out, s.state.Instances)
	return out
}

// FindInstance returns the instance with the given id or nil.
func (s *Store) FindInstance(id string) *Instance {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.state.Instances {
		if s.state.Instances[i].ID == id {
			found := s.state.Instances[i]
			return &found
		}
	}
	return nil
}

// ManualRules returns a copy of the configured manual rules.
func (s *Store) ManualRules() []ManualRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ManualRule, len(s.state.ManualRules))
	copy(out, s.state.ManualRules)
	return out
}

// SaveInstance stores a new instance or updates an existing one. The payload
// is merged over the current record exactly like the Electron implementation.
func (s *Store) SaveInstance(payload map[string]any) (Instance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var existing *Instance
	if id, _ := payload["id"].(string); id != "" {
		for i := range s.state.Instances {
			if s.state.Instances[i].ID == id {
				existing = &s.state.Instances[i]
				break
			}
		}
	}

	merged := map[string]any{}
	if existing != nil {
		merged = instanceToMap(*existing)
	} else {
		merged = defaultInstanceMap()
	}
	for key, value := range payload {
		merged[key] = value
	}

	id := ""
	if existing != nil {
		id = existing.ID
	} else {
		id = NewID()
	}
	merged["id"] = id
	if clientFile, _ := merged["clientDataFile"].(string); clientFile == "" {
		merged["clientDataFile"] = filepath.Join(s.dir, "atrust", id+".json")
	}

	saved := instanceFromMap(merged)
	if existing != nil {
		s.state.Instances[*existingIndex(s.state.Instances, existing.ID)] = saved
	} else {
		s.state.Instances = append(s.state.Instances, saved)
	}
	if err := s.saveLocked(); err != nil {
		return saved, err
	}
	return saved, nil
}

// existingIndex returns the position of the instance with the given id.
func existingIndex(list []Instance, id string) *int {
	for i := range list {
		if list[i].ID == id {
			return &i
		}
	}
	return nil
}

// DeleteInstance removes an instance and the manual rules that target it.
func (s *Store) DeleteInstance(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make([]Instance, 0, len(s.state.Instances))
	for _, inst := range s.state.Instances {
		if inst.ID != id {
			kept = append(kept, inst)
		}
	}
	s.state.Instances = kept
	rules := make([]ManualRule, 0, len(s.state.ManualRules))
	for _, rule := range s.state.ManualRules {
		if rule.TargetID != id {
			rules = append(rules, rule)
		}
	}
	s.state.ManualRules = rules
	return s.saveLocked()
}

// SetSecret stores an encrypted secret in one of the encrypted instance fields.
func (s *Store) SetSecret(instanceID, field, plain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Instances {
		if s.state.Instances[i].ID != instanceID {
			continue
		}
		if plain != "" {
			s.state.Instances[i].setSecretField(field, s.codec.Encrypt(plain))
		} else {
			s.state.Instances[i].setSecretField(field, "")
		}
		return s.saveLocked()
	}
	return fmt.Errorf("实例不存在")
}

// GetSecret returns the decrypted value of an encrypted instance field.
func (s *Store) GetSecret(instanceID, field string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, inst := range s.state.Instances {
		if inst.ID != instanceID {
			continue
		}
		return s.codec.Decrypt(inst.secretField(field))
	}
	return ""
}

// SetDeviceProfile stores or clears the device fingerprint.
func (s *Store) SetDeviceProfile(profile map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if profile == nil {
		s.state.Settings.DeviceProfile = nil
		return s.saveLocked()
	}
	source, _ := profile["source"].(string)
	if source == "" {
		source = "unknown"
	}
	encoded, err := json.Marshal(profile)
	if err != nil {
		return err
	}
	s.state.Settings.DeviceProfile = &Device{
		Enc:       s.codec.Encrypt(string(encoded)),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Source:    source,
	}
	return s.saveLocked()
}

// GetDeviceProfile returns the decrypted device fingerprint or nil.
func (s *Store) GetDeviceProfile() map[string]any {
	s.mu.RLock()
	stored := s.state.Settings.DeviceProfile
	s.mu.RUnlock()
	if stored == nil || stored.Enc == "" {
		return nil
	}
	plain := s.codec.Decrypt(stored.Enc)
	if plain == "" {
		return nil
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(plain), &parsed); err != nil {
		return nil
	}
	if parsed == nil {
		return nil
	}
	if hid, _ := parsed["hid"].(string); hid == "" {
		return nil
	}
	parsed["updatedAt"] = stored.UpdatedAt
	parsed["source"] = stored.Source
	return parsed
}

// UpdateSettings applies a patch. Only known settings keys are accepted.
func (s *Store) UpdateSettings(patch map[string]any) Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, value := range patch {
		if !isSettingsKey(key) {
			continue
		}
		applySetting(&s.state.Settings, key, value)
	}
	_ = s.saveLocked()
	return s.state.Settings
}

// SaveManualRules replaces the manual rules with a normalized copy.
func (s *Store) SaveManualRules(rules []map[string]any) []ManualRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	items := make([]any, 0, len(rules))
	for _, rule := range rules {
		items = append(items, rule)
	}
	s.state.ManualRules = normalizeManualRules(items)
	_ = s.saveLocked()
	out := make([]ManualRule, len(s.state.ManualRules))
	copy(out, s.state.ManualRules)
	return out
}

// PublicState builds the redacted state handed to the renderer.
func (s *Store) PublicState(extra map[string]any) map[string]any {
	s.mu.RLock()
	state := s.state
	s.mu.RUnlock()

	settingsMap := settingsToMap(state.Settings)
	delete(settingsMap, "deviceProfile")
	delete(settingsMap, "mcpToken")

	device := map[string]any{"present": false}
	if state.Settings.DeviceProfile != nil {
		device = map[string]any{
			"present":   true,
			"updatedAt": state.Settings.DeviceProfile.UpdatedAt,
			"source":    state.Settings.DeviceProfile.Source,
		}
	}

	instances := make([]PublicInstance, 0, len(state.Instances))
	for _, inst := range state.Instances {
		instances = append(instances, PublicInstanceOf(inst))
	}

	out := map[string]any{
		"version":       state.Version,
		"settings":      settingsMap,
		"deviceProfile": device,
		"instances":     instances,
		"manualRules":   state.ManualRules,
	}
	for key, value := range extra {
		out[key] = value
	}
	return out
}

// PublicInstance strips the encrypted fields and adds the has* flags.
func PublicInstanceOf(inst Instance) PublicInstance {
	return PublicInstance{
		ID:             inst.ID,
		Name:           inst.Name,
		Enabled:        inst.Enabled,
		AutoStart:      inst.AutoStart,
		Protocol:       inst.Protocol,
		Server:         inst.Server,
		ServerPort:     inst.ServerPort,
		Username:       inst.Username,
		SocksPort:      inst.SocksPort,
		HTTPPort:       inst.HTTPPort,
		Priority:       inst.Priority,
		ExtraRoutes:    inst.ExtraRoutes,
		Forwards:       inst.Forwards,
		BindInterface:  inst.BindInterface,
		LoginDomain:    inst.LoginDomain,
		AuthType:       inst.AuthType,
		ClientDataFile: inst.ClientDataFile,
		Notes:          inst.Notes,
		HasPassword:    inst.PasswordEnc != "",
		HasTOTP:        inst.TOTPSecretEnc != "",
		HasManualTwfid: inst.TwfidEnc != "",
	}
}

// saveLocked persists the state. The caller must hold the write lock.
func (s *Store) saveLocked() error {
	return desktoputil.WriteJSONAtomic(s.file, s.state)
}

// setSecretField writes one of the encrypted fields of an instance.
func (i *Instance) setSecretField(field, value string) {
	switch field {
	case "passwordEnc":
		i.PasswordEnc = value
	case "totpSecretEnc":
		i.TOTPSecretEnc = value
	case "twfidEnc":
		i.TwfidEnc = value
	}
}

// secretField reads one of the encrypted fields of an instance.
func (i Instance) secretField(field string) string {
	switch field {
	case "passwordEnc":
		return i.PasswordEnc
	case "totpSecretEnc":
		return i.TOTPSecretEnc
	case "twfidEnc":
		return i.TwfidEnc
	}
	return ""
}

// isSettingsKey reports whether the key is a known setting.
func isSettingsKey(key string) bool {
	switch key {
	case "pacPort", "upstreamProxy", "autoSystemProxy", "protectProxy", "restoreOnExit",
		"launchAtLogin", "autoConnect", "startMinimized", "closeToTray", "debugLogs",
		"bindInterface", "extraDirect", "mcpEnabled", "mcpPort", "mcpAllowWrites", "mcpToken":
		return true
	}
	return false
}

// applySetting writes one known setting.
func applySetting(s *Settings, key string, value any) {
	switch key {
	case "pacPort":
		if n, ok := jsInteger(value); ok {
			s.PacPort = n
		}
	case "upstreamProxy":
		s.UpstreamProxy = jsString(value)
	case "autoSystemProxy":
		s.AutoSystemProxy = jsBool(value)
	case "protectProxy":
		s.ProtectProxy = jsBool(value)
	case "restoreOnExit":
		s.RestoreOnExit = jsBool(value)
	case "launchAtLogin":
		s.LaunchAtLogin = jsBool(value)
	case "autoConnect":
		s.AutoConnect = jsBool(value)
	case "startMinimized":
		s.StartMinimized = jsBool(value)
	case "closeToTray":
		s.CloseToTray = jsBool(value)
	case "debugLogs":
		s.DebugLogs = jsBool(value)
	case "bindInterface":
		s.BindInterface = jsString(value)
	case "extraDirect":
		s.ExtraDirect = jsStringSlice(value)
	case "mcpEnabled":
		s.MCPEnabled = jsBool(value)
	case "mcpPort":
		if n, ok := jsInteger(value); ok {
			s.MCPPort = n
		}
	case "mcpAllowWrites":
		s.MCPAllowWrites = jsBool(value)
	case "mcpToken":
		s.MCPToken = jsString(value)
	}
}

// settingsToMap converts the settings into the JSON shape used by the renderer.
func settingsToMap(s Settings) map[string]any {
	raw, _ := json.Marshal(s)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

// SettingsToMap converts the settings into the JSON shape used by the renderer.
func SettingsToMap(s Settings) map[string]any { return settingsToMap(s) }

// InstanceToMap converts an instance into its JSON representation.
func InstanceToMap(inst Instance) map[string]any { return instanceToMap(inst) }

// instanceToMap converts an instance into its JSON representation.
func instanceToMap(inst Instance) map[string]any {
	raw, _ := json.Marshal(inst)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

// instanceFromMap converts a raw map into an instance without normalizing it,
// mirroring the lenient behaviour of the Electron implementation.
func instanceFromMap(raw map[string]any) Instance {
	inst := Instance{
		ID:             jsString(raw["id"]),
		Name:           jsString(raw["name"]),
		Enabled:        jsBool(raw["enabled"]),
		AutoStart:      jsBool(raw["autoStart"]),
		Protocol:       jsString(raw["protocol"]),
		Server:         jsString(raw["server"]),
		ServerPort:     jsIntOr(raw["serverPort"], 443),
		Username:       jsString(raw["username"]),
		PasswordEnc:    jsString(raw["passwordEnc"]),
		TOTPSecretEnc:  jsString(raw["totpSecretEnc"]),
		TwfidEnc:       jsString(raw["twfidEnc"]),
		SocksPort:      jsIntOr(raw["socksPort"], 1080),
		HTTPPort:       jsIntOr(raw["httpPort"], 8888),
		Priority:       jsIntOr(raw["priority"], 50),
		ExtraRoutes:    jsStringSlice(raw["extraRoutes"]),
		BindInterface:  jsString(raw["bindInterface"]),
		LoginDomain:    jsString(raw["loginDomain"]),
		AuthType:       jsString(raw["authType"]),
		ClientDataFile: jsString(raw["clientDataFile"]),
		Notes:          jsString(raw["notes"]),
	}
	inst.Forwards = jsForwards(raw["forwards"])
	return inst
}

// jsString coerces a JSON value into a string the way JavaScript would.
func jsString(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		if v {
			return "true"
		}
		return "false"
	case float64:
		return formatJSNumber(v)
	default:
		return ""
	}
}

// jsBool coerces a JSON value into a boolean the way JavaScript would.
func jsBool(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case float64:
		return v != 0 && !math.IsNaN(v)
	case string:
		return v != ""
	default:
		return false
	}
}

// jsNumber mirrors the JavaScript Number() conversion.
func jsNumber(value any) (float64, bool) {
	switch v := value.(type) {
	case nil:
		return 0, true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int8:
		return float64(v), true
	case int16:
		return float64(v), true
	case int32:
		return float64(v), true
	case int64:
		return float64(v), true
	case uint:
		return float64(v), true
	case uint8:
		return float64(v), true
	case uint16:
		return float64(v), true
	case uint32:
		return float64(v), true
	case uint64:
		return float64(v), true
	case string:
		return jsParseNumber(v)
	default:
		return math.NaN(), false
	}
}

// jsParseNumber converts a string into a number the way JavaScript does.
func jsParseNumber(raw string) (float64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, true
	}
	if strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X") {
		return math.NaN(), false
	}
	parsed, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return math.NaN(), false
	}
	return parsed, true
}

// jsInteger mirrors Number.isInteger(Number(value)).
func jsInteger(value any) (int, bool) {
	f, ok := jsNumber(value)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	if math.Trunc(f) != f {
		return 0, false
	}
	return int(f), true
}

// jsIntOr returns the integer value or the fallback.
func jsIntOr(value any, fallback int) int {
	if n, ok := jsInteger(value); ok {
		return n
	}
	return fallback
}

// jsStringSlice converts a JSON value or Go string slice into a list of strings.
func jsStringSlice(value any) []string {
	switch items := value.(type) {
	case []string:
		return append([]string{}, items...)
	case []any:
		out := []string{}
		for _, item := range items {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return out
	default:
		return []string{}
	}
}

// jsForwards converts a JSON value or Go forward slice into the list of port forwards.
func jsForwards(value any) []Forward {
	out := []Forward{}
	switch items := value.(type) {
	case []Forward:
		for _, entry := range items {
			forwardType := "tcp"
			if entry.Type == "udp" {
				forwardType = "udp"
			}
			out = append(out, Forward{Type: forwardType, LocalPort: entry.LocalPort, Remote: entry.Remote})
		}
		return out
	case []map[string]any:
		for _, entry := range items {
			if forward, ok := forwardFromMap(entry); ok {
				out = append(out, forward)
			}
		}
		return out
	case []any:
		for _, item := range items {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if forward, ok := forwardFromMap(entry); ok {
				out = append(out, forward)
			}
		}
		return out
	default:
		return []Forward{}
	}
}

// forwardFromMap converts one raw port-forward map.
func forwardFromMap(entry map[string]any) (Forward, bool) {
	localPort, ok := jsInteger(entry["localPort"])
	if !ok {
		return Forward{}, false
	}
	remote, ok := entry["remote"].(string)
	if !ok {
		return Forward{}, false
	}
	forwardType := "tcp"
	if value, _ := entry["type"].(string); value == "udp" {
		forwardType = "udp"
	}
	return Forward{Type: forwardType, LocalPort: localPort, Remote: remote}, true
}

// formatJSNumber renders a number the way JavaScript would.
func formatJSNumber(value float64) string {
	if math.IsNaN(value) {
		return "NaN"
	}
	if math.IsInf(value, 1) {
		return "Infinity"
	}
	if math.IsInf(value, -1) {
		return "-Infinity"
	}
	if value == math.Trunc(value) && math.Abs(value) < 1e21 {
		return fmt.Sprintf("%d", int64(value))
	}
	return fmt.Sprintf("%v", value)
}

// NewID returns a random RFC 4122 version 4 identifier.
func NewID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand never fails on supported platforms; fall back to a counter
		// derived timestamp so that the application keeps working.
		return fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	hexed := hex.EncodeToString(buf)
	return fmt.Sprintf("%s-%s-%s-%s-%s", hexed[0:8], hexed[8:12], hexed[12:16], hexed[16:20], hexed[20:32])
}

// ValidateInstance checks an instance against the other configured instances.
func ValidateInstance(inst Instance, all []Instance, deviceProfilePresent bool) (errors []string, warnings []string) {
	errors = []string{}
	warnings = []string{}
	if inst.Name == "" {
		errors = append(errors, "名称不能为空")
	}
	if inst.Server == "" {
		errors = append(errors, "服务器地址不能为空")
	} else if strings.ContainsAny(inst.Server, ":/") {
		errors = append(errors, "服务器只填主机名或 IP，端口请单独填写")
	}
	if inst.ServerPort < 1 || inst.ServerPort > 65535 {
		errors = append(errors, "服务器端口必须是 1-65535")
	}
	if inst.Protocol == "easyconnect" && inst.Username == "" && inst.TwfidEnc == "" {
		errors = append(errors, "EasyConnect 需要用户名")
	}
	for _, field := range []struct {
		name  string
		value int
		label string
	}{
		{"socksPort", inst.SocksPort, "SOCKS"},
		{"httpPort", inst.HTTPPort, "HTTP"},
	} {
		if field.value < 1 || field.value > 65535 {
			errors = append(errors, field.label+" 端口不合法")
		}
	}
	if inst.SocksPort == inst.HTTPPort {
		errors = append(errors, "SOCKS 端口和 HTTP 端口不能相同")
	}

	tcpOwners := map[int]string{}
	udpOwners := map[int]string{}
	for _, other := range all {
		if !other.Enabled || other.ID == inst.ID {
			continue
		}
		otherName := other.Name
		if otherName == "" {
			otherName = "未命名"
		}
		tcpOwners[other.SocksPort] = "「" + otherName + "」的 SOCKS 端口"
		tcpOwners[other.HTTPPort] = "「" + otherName + "」的 HTTP 端口"
		for _, forward := range other.Forwards {
			owner := "「" + otherName + "」的端口转发（" + protoLabel(forward.Type) + "）"
			if forward.Type == "udp" {
				udpOwners[forward.LocalPort] = owner
			} else {
				tcpOwners[forward.LocalPort] = owner
			}
		}
	}

	ownProxy := map[int]string{}
	if inst.SocksPort != 0 {
		ownProxy[inst.SocksPort] = "SOCKS 端口"
	}
	if inst.HTTPPort != 0 {
		ownProxy[inst.HTTPPort] = "HTTP 端口"
	}

	seenForward := map[string]bool{}
	for _, forward := range inst.Forwards {
		port := forward.LocalPort
		proto := forward.Type
		if proto != "udp" {
			proto = "tcp"
		}
		if port < 1 || port > 65535 {
			errors = append(errors, fmt.Sprintf("端口转发 %d 不合法", forward.LocalPort))
		} else {
			key := proto + ":" + fmt.Sprintf("%d", port)
			if seenForward[key] {
				errors = append(errors, fmt.Sprintf("端口转发重复：%s %d", protoLabel(proto), port))
			} else {
				seenForward[key] = true
				if proto == "tcp" {
					if owner, ok := ownProxy[port]; ok {
						errors = append(errors, fmt.Sprintf("端口转发 TCP %d 与本实例的 %s冲突", port, owner))
					} else if inst.Enabled {
						if owner, ok := tcpOwners[port]; ok {
							errors = append(errors, fmt.Sprintf("端口转发 %s %d 与%s冲突", protoLabel(proto), port, owner))
						}
					}
				} else if inst.Enabled {
					if owner, ok := udpOwners[port]; ok {
						errors = append(errors, fmt.Sprintf("端口转发 %s %d 与%s冲突", protoLabel(proto), port, owner))
					}
				}
			}
		}
		if !isForwardRemoteValid(forward.Remote) {
			errors = append(errors, "端口转发目标需为 host:port："+forward.Remote)
		}
	}
	for _, field := range []struct {
		value int
		label string
	}{
		{inst.SocksPort, "SOCKS"},
		{inst.HTTPPort, "HTTP"},
	} {
		if owner, ok := tcpOwners[field.value]; ok && inst.Enabled {
			errors = append(errors, fmt.Sprintf("端口 %d 与%s冲突", field.value, owner))
		}
	}
	for _, cidr := range inst.ExtraRoutes {
		if _, ok := routing.ParseCIDR(cidr); !ok {
			errors = append(errors, "补充网段格式不正确："+cidr)
		}
	}
	if inst.Protocol == "easyconnect" && !deviceProfilePresent {
		warnings = append(warnings, "尚未配置设备特征码：若网关要求 HID 认证，连接时会自动读取官方客户端或按官方算法本机计算。")
	}
	return errors, warnings
}

// protoLabel renders the label of a port forward protocol.
func protoLabel(proto string) string {
	if proto == "udp" {
		return "UDP"
	}
	return "TCP"
}

// isForwardRemoteValid reports whether the forward target is a host:port pair.
func isForwardRemoteValid(remote string) bool {
	if matchHostPort(remote) {
		return true
	}
	return matchBracketHostPort(remote)
}

// matchHostPort matches "host:port" without brackets.
func matchHostPort(remote string) bool {
	idx := strings.LastIndex(remote, ":")
	if idx <= 0 {
		return false
	}
	host := remote[:idx]
	port := remote[idx+1:]
	if host == "" || strings.ContainsAny(host, " \t") {
		return false
	}
	if len(port) < 1 || len(port) > 5 {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// matchBracketHostPort matches "[host]:port".
func matchBracketHostPort(remote string) bool {
	if !strings.HasPrefix(remote, "[") {
		return false
	}
	end := strings.Index(remote, "]")
	if end < 0 {
		return false
	}
	host := remote[1:end]
	rest := remote[end+1:]
	if !strings.HasPrefix(rest, ":") {
		return false
	}
	port := rest[1:]
	if host == "" {
		return false
	}
	if len(port) < 1 || len(port) > 5 {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
