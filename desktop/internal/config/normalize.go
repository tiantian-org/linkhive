package config

import (
	"strings"
	"unicode/utf8"
)

// defaultInstanceMap returns the default instance as a raw map.
func defaultInstanceMap() map[string]any {
	return map[string]any{
		"id":             NewID(),
		"name":           "",
		"enabled":        true,
		"autoStart":      true,
		"protocol":       "easyconnect",
		"server":         "",
		"serverPort":     443,
		"username":       "",
		"passwordEnc":    "",
		"totpSecretEnc":  "",
		"twfidEnc":       "",
		"socksPort":      1080,
		"httpPort":       8888,
		"priority":       50,
		"extraRoutes":    []any{},
		"forwards":       []any{},
		"bindInterface":  "",
		"loginDomain":    "Radius",
		"authType":       "",
		"clientDataFile": "",
		"notes":          "",
	}
}

// NewInstance creates an instance from a partial definition.
func NewInstance(overrides map[string]any) Instance {
	merged := defaultInstanceMap()
	for key, value := range overrides {
		merged[key] = value
	}
	return instanceFromMap(merged)
}

// NormalizeState converts a raw config.json document into a State.
func NormalizeState(raw map[string]any) State {
	state := State{
		Version:     Version,
		Settings:    normalizeSettings(raw),
		Instances:   []Instance{},
		ManualRules: []ManualRule{},
	}
	if raw == nil {
		return state
	}
	if items, ok := raw["instances"].([]any); ok {
		for _, item := range items {
			if entry, ok := item.(map[string]any); ok {
				state.Instances = append(state.Instances, NormalizeInstance(entry))
			} else {
				state.Instances = append(state.Instances, NormalizeInstance(nil))
			}
		}
	}
	state.ManualRules = normalizeManualRules(raw["manualRules"])
	return state
}

// normalizeSettings merges the stored settings over the defaults.
func normalizeSettings(raw map[string]any) Settings {
	settings := DefaultSettings()
	if raw == nil {
		return settings
	}
	stored, ok := raw["settings"].(map[string]any)
	if !ok {
		return settings
	}
	for key, value := range stored {
		applySetting(&settings, key, value)
	}
	if upstream, ok := stored["upstreamProxy"].(string); ok {
		settings.UpstreamProxy = strings.TrimSpace(upstream)
	} else {
		settings.UpstreamProxy = ""
	}
	if device, ok := stored["deviceProfile"].(map[string]any); ok {
		enc, _ := device["enc"].(string)
		updatedAt, _ := device["updatedAt"].(string)
		source, _ := device["source"].(string)
		if enc != "" {
			settings.DeviceProfile = &Device{Enc: enc, UpdatedAt: updatedAt, Source: source}
		}
	}
	return settings
}

// NormalizeInstance converts a raw instance into its canonical form.
func NormalizeInstance(raw map[string]any) Instance {
	merged := defaultInstanceMap()
	for key, value := range raw {
		merged[key] = value
	}
	inst := instanceFromMap(merged)

	if id, ok := merged["id"].(string); !ok || id == "" {
		inst.ID = NewID()
	}
	inst.Name = trimString(merged["name"], 40)
	inst.Enabled = jsBool(merged["enabled"])
	inst.AutoStart = jsBool(merged["autoStart"])
	inst.Protocol = "easyconnect"
	if protocol, ok := merged["protocol"].(string); ok && protocol == "atrust" {
		inst.Protocol = "atrust"
	}
	inst.Server = trimString(merged["server"], -1)
	inst.ServerPort = normalizedInt(merged["serverPort"], 443)
	inst.Username = trimString(merged["username"], -1)
	inst.SocksPort = normalizedInt(merged["socksPort"], 1080)
	inst.HTTPPort = normalizedInt(merged["httpPort"], 8888)
	inst.Priority = normalizedInt(merged["priority"], 50)
	if inst.Priority < 0 {
		inst.Priority = 0
	}
	if inst.Priority > 100 {
		inst.Priority = 100
	}
	inst.ExtraRoutes = normalizeExtraRoutes(merged["extraRoutes"])
	inst.Forwards = normalizeForwards(merged["forwards"])
	inst.BindInterface = plainString(merged["bindInterface"])
	inst.LoginDomain = "Radius"
	if domain, ok := merged["loginDomain"].(string); ok {
		inst.LoginDomain = domain
	}
	inst.AuthType = plainString(merged["authType"])
	inst.ClientDataFile = plainString(merged["clientDataFile"])
	inst.Notes = trimString(merged["notes"], 500)
	return inst
}

// normalizeExtraRoutes keeps the string entries of the extra routes list.
func normalizeExtraRoutes(value any) []string {
	if items, ok := value.([]string); ok {
		return append([]string{}, items...)
	}
	items, ok := value.([]any)
	if !ok {
		return []string{}
	}
	out := []string{}
	for _, item := range items {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

// normalizeForwards keeps the valid port forwards and trims their target.
func normalizeForwards(value any) []Forward {
	out := []Forward{}
	if typed, ok := value.([]Forward); ok {
		for _, entry := range typed {
			forwardType := "tcp"
			if entry.Type == "udp" {
				forwardType = "udp"
			}
			out = append(out, Forward{Type: forwardType, LocalPort: entry.LocalPort, Remote: strings.TrimSpace(entry.Remote)})
		}
		return out
	}
	var items []any
	switch typed := value.(type) {
	case []any:
		items = typed
	case []map[string]any:
		for _, entry := range typed {
			items = append(items, entry)
		}
	default:
		return []Forward{}
	}
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		forward, ok := forwardFromMap(entry)
		if !ok {
			continue
		}
		forward.Remote = strings.TrimSpace(forward.Remote)
		out = append(out, forward)
	}
	return out
}

// normalizeManualRules keeps the valid manual rules and normalizes them.
func normalizeManualRules(value any) []ManualRule {
	items, ok := value.([]any)
	if !ok {
		return []ManualRule{}
	}
	out := []ManualRule{}
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ruleValue, ok := entry["value"].(string)
		if !ok {
			continue
		}
		targetID, ok := entry["targetId"].(string)
		if !ok {
			continue
		}
		id := plainString(entry["id"])
		if id == "" {
			id = NewID()
		}
		kind := "cidr"
		if value, ok := entry["kind"].(string); ok && value == "domain" {
			kind = "domain"
		}
		proxyType := "http"
		if value, ok := entry["proxyType"].(string); ok && value == "socks5" {
			proxyType = "socks5"
		}
		note := plainString(entry["note"])
		out = append(out, ManualRule{
			ID:        id,
			Kind:      kind,
			Value:     strings.TrimSpace(ruleValue),
			TargetID:  targetID,
			ProxyType: proxyType,
			Note:      note,
		})
	}
	return out
}

// plainString returns the value when it is a string and an empty string
// otherwise.
func plainString(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}

// trimString trims a string value and truncates it to max characters. A
// negative max keeps the whole string. Non string values become empty.
func trimString(value any, max int) string {
	text, ok := value.(string)
	if !ok {
		return ""
	}
	text = strings.TrimSpace(text)
	if max >= 0 && utf8.RuneCountInString(text) > max {
		text = string([]rune(text)[:max])
	}
	return text
}

// normalizedInt returns the integer value of v or the fallback.
func normalizedInt(value any, fallback int) int {
	if n, ok := jsInteger(value); ok {
		return n
	}
	return fallback
}
