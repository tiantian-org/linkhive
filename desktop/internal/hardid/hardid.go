// Package hardid extracts the device fingerprint (HID) of the local machine.
// It is a direct port of desktop/src/main/hardid.js: the official Sangfor
// client cache is decoded with RC4 and verified against its MD5 checksum,
// the official client log is scanned for the last GETHARDID record and, when
// nothing is available, the fingerprint is computed from the local disk
// serial number, the MAC address, the volume serial number or the host name.
package hardid

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Profile is the device fingerprint handed to the renderer.
type Profile struct {
	HID         string `json:"hid"`
	MAC         string `json:"mac"`
	Host        string `json:"host"`
	DecodedHost string `json:"decodedHost"`
	Source      string `json:"source"`
	SourceFile  string `json:"sourceFile"`
	UpdatedAt   string `json:"updatedAt"`
}

// rc4Key is the key the official client uses to encrypt the cached HID.
var rc4Key = []byte("hardidrc4key")

// Sources reported in Profile.Source.
const (
	SourceClientCache  = "official-client-cache"
	SourceClientLog    = "official-client-log"
	SourceImportedFile = "imported-file"
	SourceComputedDisk = "computed-disk"
	SourceComputedMAC  = "computed-mac"
	SourceComputedVol  = "computed-volume"
	SourceComputedHost = "computed-host"
)

var (
	reHardIDTag  = regexp.MustCompile(`<HardID_V2>\s*([0-9A-Fa-f]+)\s*</HardID_V2>`)
	reHashTag    = regexp.MustCompile(`<Hash_V2>\s*([0-9A-Fa-f]+)\s*</Hash_V2>`)
	reHex64      = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
	reHex32      = regexp.MustCompile(`^[0-9A-Fa-f]{32}$`)
	reHexID      = regexp.MustCompile(`^[0-9A-Fa-f]{16,64}$`)
	reHIDRecord  = regexp.MustCompile(`pTypeInfo=GETHARDID[^\r\n]*?pNote=([0-9a-fA-F]{16,64})\|([0-9A-Fa-f:.-]{11,17})\|([A-Za-z0-9+/=]{8,128})`)
	reLogFile    = regexp.MustCompile(`(?i)\.(log|exebak\.log)$`)
	rePrintable  = regexp.MustCompile(`^[\x20-\x7e]{1,64}$`)
	reHIDField   = regexp.MustCompile(`^[0-9a-fA-F]{16,64}$`)
	reMACField   = regexp.MustCompile(`^[0-9A-Fa-f:.-]{11,17}$`)
	reHostField  = regexp.MustCompile(`^[A-Za-z0-9+/=]{8,128}$`)
	reVolumeHex  = regexp.MustCompile(`^[0-9A-Fa-f]{8}$`)
	reNonHexChar = regexp.MustCompile(`[^0-9A-Fa-f]`)
)

// RC4 encrypts data with key. It is the very same stream cipher the
// official client uses for hardid.xml.
func RC4(key, data []byte) []byte {
	out := make([]byte, len(data))
	if len(key) == 0 {
		return out
	}
	var state [256]byte
	for i := 0; i < 256; i++ {
		state[i] = byte(i)
	}
	j := 0
	for i := 0; i < 256; i++ {
		j = (j + int(state[i]) + int(key[i%len(key)])) & 0xff
		state[i], state[j] = state[j], state[i]
	}
	i, j := 0, 0
	for p := 0; p < len(data); p++ {
		i = (i + 1) & 0xff
		j = (j + int(state[i])) & 0xff
		state[i], state[j] = state[j], state[i]
		out[p] = data[p] ^ state[(int(state[i])+int(state[j]))&0xff]
	}
	return out
}

// MD5Upper returns the MD5 checksum of data as upper case hex.
func MD5Upper(data []byte) string {
	sum := md5.Sum(data)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// latin1Bytes encodes text the way JavaScript's latin1 encoding does: every
// code point contributes its lowest byte.
func latin1Bytes(text string) []byte {
	out := make([]byte, 0, len(text))
	for _, r := range text {
		out = append(out, byte(r&0xff))
	}
	return out
}

// DecodeHost decodes a base64 encoded host name. It returns an empty string
// when the payload is not printable ASCII.
func DecodeHost(base64Host string) string {
	decoded, err := decodeBase64Lenient(base64Host)
	if err != nil {
		return ""
	}
	text := string(decoded)
	if rePrintable.MatchString(text) {
		return text
	}
	return ""
}

// decodeBase64Lenient decodes base64 like Node does: invalid characters are
// ignored and the padding is optional.
func decodeBase64Lenient(text string) ([]byte, error) {
	var cleaned strings.Builder
	for i := 0; i < len(text); i++ {
		char := text[i]
		switch {
		case char >= 'A' && char <= 'Z',
			char >= 'a' && char <= 'z',
			char >= '0' && char <= '9',
			char == '+', char == '/':
			cleaned.WriteByte(char)
		}
	}
	return base64.RawStdEncoding.DecodeString(cleaned.String())
}

// FormatVolumeSerial formats a volume serial number the way the official
// client does: the DWORD is split into bytes 2, 0, 1, 3 and only the first
// byte is written in upper case.
func FormatVolumeSerial(serialHex string) string {
	if !reVolumeHex.MatchString(serialHex) {
		return ""
	}
	value, err := strconv.ParseUint(serialHex, 16, 32)
	if err != nil {
		return ""
	}
	bytes := [4]byte{
		byte(value & 0xff),
		byte((value >> 8) & 0xff),
		byte((value >> 16) & 0xff),
		byte((value >> 24) & 0xff),
	}
	hexByte := func(value byte) string {
		return fmt.Sprintf("%02x", value)
	}
	return hexByte(bytes[2]) + strings.ToUpper(hexByte(bytes[0])) + hexByte(bytes[1]) + hexByte(bytes[3])
}

// NormalizeMAC normalizes a MAC address. It returns the formatted address
// ("aa-bb-cc-dd-ee-ff"), the raw bytes and whether the address is usable.
func NormalizeMAC(text string) (string, []byte, bool) {
	upper := strings.ToUpper(reNonHexChar.ReplaceAllString(text, ""))
	if len(upper) != 12 {
		return "", nil, false
	}
	if upper == "000000000000" {
		return "", nil, false
	}
	raw, err := hex.DecodeString(upper)
	if err != nil {
		return "", nil, false
	}
	parts := make([]string, 0, 6)
	for i := 0; i < len(raw); i++ {
		parts = append(parts, fmt.Sprintf("%02x", raw[i]))
	}
	return strings.Join(parts, "-"), raw, true
}

// ComputeHardid calculates the fingerprint from the local machine data. The
// priority is disk serial number, MAC address, volume serial number and host
// name.
func ComputeHardid(diskSerial, volumeID, hostname string, macRaw []byte) (string, string, bool) {
	if diskSerial != "" {
		return MD5Upper(latin1Bytes(diskSerial)), SourceComputedDisk, true
	}
	if len(macRaw) > 0 {
		return MD5Upper(macRaw), SourceComputedMAC, true
	}
	if volumeID != "" {
		return MD5Upper(latin1Bytes(volumeID)), SourceComputedVol, true
	}
	if hostname != "" {
		return MD5Upper(latin1Bytes(hostname)), SourceComputedHost, true
	}
	return "", "", false
}

// ReadCachedHardid looks for a valid hardid.xml in the given files and
// returns the decoded fingerprint.
func ReadCachedHardid(files []string) (*Profile, bool) {
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		text := string(data)
		encrypted := matchTag(text, reHardIDTag)
		expectedHash := matchTag(text, reHashTag)
		if !reHex64.MatchString(encrypted) || !reHex32.MatchString(expectedHash) {
			continue
		}
		raw, err := hex.DecodeString(encrypted)
		if err != nil {
			continue
		}
		hid := string(RC4(rc4Key, raw))
		if !reHexID.MatchString(hid) {
			continue
		}
		if MD5Upper(latin1Bytes(hid)) != strings.ToUpper(expectedHash) {
			continue
		}
		return &Profile{HID: hid, SourceFile: filepath.Base(file)}, true
	}
	return nil, false
}

// matchTag returns the first capture group of the given expression.
func matchTag(text string, expression *regexp.Regexp) string {
	match := expression.FindStringSubmatch(text)
	if len(match) < 2 {
		return ""
	}
	return match[1]
}

// ParseFile reads a user supplied fingerprint document.
func ParseFile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("无法解析特征码文件: %w", err)
	}
	hid := strings.TrimSpace(jsString(pickValue(raw, "hid", "hardid")))
	mac := strings.TrimSpace(jsString(pickValue(raw, "mac", "macaddress")))
	host := strings.TrimSpace(jsString(pickValue(raw, "host", "hostname")))
	if !reHIDField.MatchString(hid) {
		return nil, errors.New("文件中 hid 字段不合法")
	}
	if !reMACField.MatchString(mac) {
		return nil, errors.New("文件中 mac 字段不合法")
	}
	if !reHostField.MatchString(host) {
		return nil, errors.New("文件中 host 字段不合法")
	}
	return &Profile{
		HID:         hid,
		MAC:         mac,
		Host:        host,
		DecodedHost: DecodeHost(host),
		Source:      SourceImportedFile,
		SourceFile:  filepath.Base(path),
		UpdatedAt:   nowISO(),
	}, nil
}

// Extract reads the fingerprint of the local machine. The official client
// cache and the official client log win over the calculated value.
func Extract() (*Profile, error) {
	if runtime.GOOS == "darwin" {
		return extractDarwin(cachedHardidCandidates(), logRoots(), ecAgentLogPaths(), commandRunner)
	}
	return extractWith(cachedHardidCandidates(), logRoots(), commandRunner)
}

// extractWith is the testable core of Extract.
func extractWith(candidates []string, roots []string, runner CommandRunner) (*Profile, error) {
	cached, cachedOK := ReadCachedHardid(candidates)
	logged := extractFromLogs(roots)
	if cachedOK {
		if logged != nil {
			return &Profile{
				HID:         cached.HID,
				MAC:         logged.MAC,
				Host:        logged.Host,
				DecodedHost: logged.DecodedHost,
				Source:      SourceClientCache,
				SourceFile:  cached.SourceFile,
				UpdatedAt:   nowISO(),
			}, nil
		}
		net := currentNetInfo(runner)
		return &Profile{
			HID:         cached.HID,
			MAC:         net.mac,
			Host:        net.host,
			DecodedHost: net.decodedHost,
			Source:      SourceClientCache,
			SourceFile:  cached.SourceFile,
			UpdatedAt:   nowISO(),
		}, nil
	}
	if logged != nil {
		profile := *logged
		profile.UpdatedAt = nowISO()
		return &profile, nil
	}
	net := currentNetInfo(runner)
	diskSerial := readDiskSerial(runner)
	volumeID := ""
	if diskSerial == "" && len(net.macRaw) == 0 {
		volumeID = readVolumeID(runner)
	}
	hid, source, ok := ComputeHardid(diskSerial, volumeID, net.decodedHost, net.macRaw)
	if !ok {
		return nil, errors.New("无法获取设备特征码")
	}
	return &Profile{
		HID:         hid,
		MAC:         net.mac,
		Host:        net.host,
		DecodedHost: net.decodedHost,
		Source:      source,
		SourceFile:  "",
		UpdatedAt:   nowISO(),
	}, nil
}

// cachedHardidCandidates lists the hardid.xml locations of the official
// client.
func cachedHardidCandidates() []string {
	candidates := []string{}
	if dir := os.Getenv("ProgramData"); dir != "" {
		candidates = append(candidates, filepath.Join(dir, "Sangfor", "SSL", "hardid.xml"))
	}
	if dir := os.Getenv("ALLUSERSPROFILE"); dir != "" {
		candidates = append(candidates, filepath.Join(dir, "Sangfor", "SSL", "hardid.xml"))
	}
	if dir := os.Getenv("APPDATA"); dir != "" {
		candidates = append(candidates, filepath.Join(dir, "Sangfor", "SSL", "hardid.xml"))
	}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates, "/Library/Sangfor/SSL/hardid.xml")
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates,
				filepath.Join(home, "Library", "Sangfor", "SSL", "hardid.xml"),
				filepath.Join(home, "Library", "Application Support", "Sangfor", "SSL", "hardid.xml"),
			)
		}
	}
	return uniqueStrings(candidates)
}

// logRoots lists the log directories of the official client.
func logRoots() []string {
	roots := []string{}
	if dir := os.Getenv("APPDATA"); dir != "" {
		roots = append(roots, filepath.Join(dir, "Sangfor", "SSL", "Log"))
	}
	if dir := os.Getenv("ProgramData"); dir != "" {
		roots = append(roots, filepath.Join(dir, "Sangfor", "SSL", "Log"))
	}
	if runtime.GOOS == "darwin" {
		roots = append(roots, "/Library/Sangfor/SSL/Log")
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			roots = append(roots, filepath.Join(home, "Library", "Sangfor", "SSL", "Log"))
		}
	}
	return roots
}

// extractFromLogs scans the official client logs for the last GETHARDID
// record.
func extractFromLogs(roots []string) *Profile {
	for _, file := range logCandidates(roots) {
		text, err := readTail(file, 4*1024*1024)
		if err != nil {
			continue
		}
		match := findHIDRecord(text)
		if match == nil {
			continue
		}
		return &Profile{
			HID:         match[1],
			MAC:         match[2],
			Host:        match[3],
			DecodedHost: DecodeHost(match[3]),
			Source:      SourceClientLog,
			SourceFile:  filepath.Base(file),
		}
	}
	return nil
}

// logCandidates lists the log files of the official client, newest first.
func logCandidates(roots []string) []string {
	files := []string{}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if !reLogFile.MatchString(name) {
				continue
			}
			if !strings.Contains(strings.ToLower(name), "sangforcsclient") &&
				!strings.Contains(strings.ToLower(name), "easyconnect") {
				continue
			}
			files = append(files, filepath.Join(root, name))
		}
	}
	sortByModTime(files)
	return files
}

// sortByModTime sorts files by their modification time, newest first.
func sortByModTime(files []string) {
	times := make(map[string]int64, len(files))
	for _, file := range files {
		info, err := os.Stat(file)
		if err != nil {
			times[file] = 0
			continue
		}
		times[file] = info.ModTime().UnixNano()
	}
	sort.SliceStable(files, func(left, right int) bool {
		return times[files[left]] > times[files[right]]
	})
}

// findHIDRecord searches the last GETHARDID record of a log tail.
func findHIDRecord(text string) []string {
	index := strings.LastIndex(text, "pTypeInfo=GETHARDID")
	for index != -1 {
		end := index + 600
		if end > len(text) {
			end = len(text)
		}
		if match := reHIDRecord.FindStringSubmatch(text[index:end]); match != nil {
			return match
		}
		if index == 0 {
			return nil
		}
		index = strings.LastIndex(text[:index], "pTypeInfo=GETHARDID")
	}
	return nil
}

// readTail reads the last maxBytes of a file.
func readTail(file string, maxBytes int64) (string, error) {
	info, err := os.Stat(file)
	if err != nil {
		return "", err
	}
	start := int64(0)
	if info.Size() > maxBytes {
		start = info.Size() - maxBytes
	}
	handle, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer handle.Close()
	buffer := make([]byte, info.Size()-start)
	if len(buffer) > 0 {
		read, err := handle.ReadAt(buffer, start)
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		buffer = buffer[:read]
	}
	return string(buffer), nil
}

// machineInfo holds the network information of the local machine.
type machineInfo struct {
	mac         string
	macRaw      []byte
	host        string
	decodedHost string
}

// currentNetInfo reads the host name and the MAC address of the default
// route.
func currentNetInfo(runner CommandRunner) machineInfo {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}
	info := machineInfo{
		host:        base64.StdEncoding.EncodeToString([]byte(hostname)),
		decodedHost: hostname,
	}
	if mac, raw, ok := readDefaultRouteMAC(runner); ok {
		info.mac = mac
		info.macRaw = raw
	}
	return info
}

// readDefaultRouteMAC returns the MAC address of the interface that owns the
// default route. The PowerShell query is the primary source, the interface
// list of the Go runtime is the fallback.
func readDefaultRouteMAC(runner CommandRunner) (string, []byte, bool) {
	if mac, raw, ok := NormalizeMAC(runPowerShell(runner, defaultRouteScript)); ok {
		return mac, raw, true
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", nil, false
	}
	if runtime.GOOS == "darwin" {
		if runner != nil {
			if out, runErr := runner("/sbin/route", []string{"-n", "get", "default"}); runErr == nil {
				if name := parseRouteInterface(out); name != "" {
					for _, item := range interfaces {
						if item.Name == name && len(item.HardwareAddr) > 0 {
							if mac, raw, ok := NormalizeMAC(item.HardwareAddr.String()); ok {
								return mac, raw, true
							}
						}
					}
				}
			}
		}
	}
	for _, item := range interfaces {
		if item.Flags&net.FlagLoopback != 0 {
			continue
		}
		if runtime.GOOS == "darwin" && isVirtualInterfaceName(item.Name) {
			continue
		}
		if len(item.HardwareAddr) == 0 {
			continue
		}
		if mac, raw, ok := NormalizeMAC(item.HardwareAddr.String()); ok {
			return mac, raw, true
		}
	}
	return "", nil, false
}

func isVirtualInterfaceName(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"utun", "bridge", "awdl", "llw", "tun", "tap", "gif", "stf", "ipsec"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

var routeInterfaceRe = regexp.MustCompile(`(?m)^\s*interface:\s*(\S+)`)

// parseRouteInterface extracts the interface name from `route -n get default`.
func parseRouteInterface(out string) string {
	m := routeInterfaceRe.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return m[1]
}

// readDiskSerial reads the serial number of the first disk drive.
func readDiskSerial(runner CommandRunner) string {
	out := runPowerShell(runner, diskSerialScript)
	out = strings.NewReplacer("\r", "", "\n", "").Replace(out)
	return strings.TrimSpace(out)
}

// readVolumeID reads the serial number of the first local volume.
func readVolumeID(runner CommandRunner) string {
	return FormatVolumeSerial(runPowerShell(runner, volumeSerialScript))
}

// pickValue returns the first truthy value of the given keys.
func pickValue(raw map[string]any, keys ...string) any {
	for _, key := range keys {
		value, ok := raw[key]
		if !ok || !truthyJS(value) {
			continue
		}
		return value
	}
	return nil
}

// truthyJS mimics the JavaScript truthiness.
func truthyJS(value any) bool {
	switch typed := value.(type) {
	case nil:
		return false
	case bool:
		return typed
	case string:
		return typed != ""
	case float64:
		return typed != 0
	case int:
		return typed != 0
	case json.Number:
		return typed.String() != "0"
	default:
		return true
	}
}

// jsString converts a JSON value the way JavaScript's String() does.
func jsString(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case json.Number:
		return typed.String()
	default:
		return fmt.Sprintf("%v", typed)
	}
}

// uniqueStrings removes duplicates while keeping the order.
func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// nowISO returns the current time in the ISO 8601 form used by JavaScript.
func nowISO() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}
