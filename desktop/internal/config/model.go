// Package config owns config.json: the schema, the normalization rules and the
// encrypted secret fields.
//
// The JSON keys are a hard contract with the renderer (desktop/src/renderer)
// and with the previous Electron build, so they must not be renamed.
package config

// Version is the schema version stored in config.json.
const Version = 2

// Settings holds the global preferences of the desktop shell.
type Settings struct {
	PacPort         int      `json:"pacPort"`
	UpstreamProxy   string   `json:"upstreamProxy"`
	AutoSystemProxy bool     `json:"autoSystemProxy"`
	ProtectProxy    bool     `json:"protectProxy"`
	RestoreOnExit   bool     `json:"restoreOnExit"`
	LaunchAtLogin   bool     `json:"launchAtLogin"`
	AutoConnect     bool     `json:"autoConnect"`
	StartMinimized  bool     `json:"startMinimized"`
	CloseToTray     bool     `json:"closeToTray"`
	DebugLogs       bool     `json:"debugLogs"`
	BindInterface   string   `json:"bindInterface"`
	ExtraDirect     []string `json:"extraDirect"`
	MCPEnabled      bool     `json:"mcpEnabled"`
	MCPPort         int      `json:"mcpPort"`
	MCPAllowWrites  bool     `json:"mcpAllowWrites"`
	MCPToken        string   `json:"mcpToken"`
	DeviceProfile   *Device  `json:"deviceProfile,omitempty"`
}

// Device describes the stored device fingerprint.
type Device struct {
	Enc       string `json:"enc"`
	UpdatedAt string `json:"updatedAt"`
	Source    string `json:"source"`
}

// Forward describes a single local port forward.
type Forward struct {
	Type      string `json:"type"`
	LocalPort int    `json:"localPort"`
	Remote    string `json:"remote"`
}

// Instance describes a single VPN gateway.
type Instance struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	AutoStart      bool      `json:"autoStart"`
	Protocol       string    `json:"protocol"`
	Server         string    `json:"server"`
	ServerPort     int       `json:"serverPort"`
	Username       string    `json:"username"`
	PasswordEnc    string    `json:"passwordEnc"`
	TOTPSecretEnc  string    `json:"totpSecretEnc"`
	TwfidEnc       string    `json:"twfidEnc"`
	SocksPort      int       `json:"socksPort"`
	HTTPPort       int       `json:"httpPort"`
	Priority       int       `json:"priority"`
	ExtraRoutes    []string  `json:"extraRoutes"`
	Forwards       []Forward `json:"forwards"`
	BindInterface  string    `json:"bindInterface"`
	LoginDomain    string    `json:"loginDomain"`
	AuthType       string    `json:"authType"`
	ClientDataFile string    `json:"clientDataFile"`
	Notes          string    `json:"notes"`
}

// ManualRule is a user defined routing override.
type ManualRule struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	TargetID  string `json:"targetId"`
	ProxyType string `json:"proxyType"`
	Note      string `json:"note"`
}

// State is the complete content of config.json.
type State struct {
	Version     int          `json:"version"`
	Settings    Settings     `json:"settings"`
	Instances   []Instance   `json:"instances"`
	ManualRules []ManualRule `json:"manualRules"`
}

// PublicInstance is the redacted view of an instance handed to the renderer.
// The encrypted password, TOTP secret and manual TWFID are replaced by the
// boolean flags below.
type PublicInstance struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	AutoStart      bool      `json:"autoStart"`
	Protocol       string    `json:"protocol"`
	Server         string    `json:"server"`
	ServerPort     int       `json:"serverPort"`
	Username       string    `json:"username"`
	SocksPort      int       `json:"socksPort"`
	HTTPPort       int       `json:"httpPort"`
	Priority       int       `json:"priority"`
	ExtraRoutes    []string  `json:"extraRoutes"`
	Forwards       []Forward `json:"forwards"`
	BindInterface  string    `json:"bindInterface"`
	LoginDomain    string    `json:"loginDomain"`
	AuthType       string    `json:"authType"`
	ClientDataFile string    `json:"clientDataFile"`
	Notes          string    `json:"notes"`
	HasPassword    bool      `json:"hasPassword"`
	HasTOTP        bool      `json:"hasTotp"`
	HasManualTwfid bool      `json:"hasManualTwfid"`
}

// Profile is the portable configuration bundle written by ExportProfile.
type Profile struct {
	Kind        string            `json:"kind"`
	Version     int               `json:"version"`
	ExportedAt  string            `json:"exportedAt"`
	Instances   []ProfileInstance `json:"instances"`
	ManualRules []ProfileRule     `json:"manualRules"`
	Settings    ProfileSettings   `json:"settings"`
	Note        string            `json:"note"`
}

// ProfileInstance is an instance inside an exported profile. It never carries
// credentials.
type ProfileInstance struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	AutoStart      bool      `json:"autoStart"`
	Protocol       string    `json:"protocol"`
	Server         string    `json:"server"`
	ServerPort     int       `json:"serverPort"`
	Username       string    `json:"username"`
	SocksPort      int       `json:"socksPort"`
	HTTPPort       int       `json:"httpPort"`
	Priority       int       `json:"priority"`
	ExtraRoutes    []string  `json:"extraRoutes"`
	Forwards       []Forward `json:"forwards"`
	BindInterface  string    `json:"bindInterface"`
	LoginDomain    string    `json:"loginDomain"`
	AuthType       string    `json:"authType"`
	ClientDataFile string    `json:"clientDataFile"`
	Notes          string    `json:"notes"`
}

// ProfileRule is a manual rule inside an exported profile. The target is
// addressed by name so that it survives a remap of the instance identifiers.
type ProfileRule struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Value      string `json:"value"`
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	ProxyType  string `json:"proxyType"`
	Note       string `json:"note"`
}

// ProfileSettings keeps the subset of settings that is worth sharing.
type ProfileSettings struct {
	PacPort     int      `json:"pacPort"`
	ExtraDirect []string `json:"extraDirect"`
}

// ProfileKind is the marker of a VPN Hub configuration bundle.
const ProfileKind = "vpn-hub-profile"

// DefaultSettings returns the built-in preferences.
func DefaultSettings() Settings {
	return Settings{
		PacPort:         18091,
		UpstreamProxy:   "",
		AutoSystemProxy: true,
		ProtectProxy:    true,
		RestoreOnExit:   true,
		LaunchAtLogin:   true,
		AutoConnect:     true,
		StartMinimized:  true,
		CloseToTray:     true,
		DebugLogs:       false,
		BindInterface:   "",
		ExtraDirect:     []string{},
		MCPEnabled:      false,
		MCPPort:         18666,
		MCPAllowWrites:  false,
		MCPToken:        "",
	}
}
