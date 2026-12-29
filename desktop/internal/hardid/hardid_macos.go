package hardid

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// macHardIDChars is the lookup table of Sangfor's AddHardId mixer.
const macHardIDChars = "0123456789ABCDEF"

var (
	ecNoteJSONRe  = regexp.MustCompile(`"note"\s*:\s*"((?:\\.|[^"\\])*)"`)
	ecRawHardidRe = regexp.MustCompile(`\[hardid\] hardid = ([0-9A-Fa-f]{32})\|([0-9A-Fa-f:.-]{11,17})\|([A-Za-z0-9+/=]{8,128})`)
	ioSerialStrRe = regexp.MustCompile(`"IOPlatformSerialNumber"\s*=\s*"([^"]+)"`)
	ioSerialHexRe = regexp.MustCompile(`"serial-number"\s*=\s*<([0-9A-Fa-f]+)>`)
	macAddressRe  = regexp.MustCompile(`Ethernet Address:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})`)
)

// ecAgentLogPaths lists the official EasyConnect ECAgent log locations on macOS.
// ECAgent caches the computed fingerprint in memory and writes both the raw
// tuple and the final QueryGetHardId JSON to this log.
func ecAgentLogPaths() []string {
	paths := []string{"/Library/Logs/Sangfor/EasyConnect/ECAgent.log"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, "Library", "Logs", "Sangfor", "EasyConnect", "ECAgent.log"))
	}
	return paths
}

// addHardIDMix implements Sangfor's AddHardId(a, b): each character's ASCII
// code is reduced modulo 16, summed, reduced modulo 16 again and mapped
// through "0123456789ABCDEF". Inputs must both be 32 characters long.
func addHardIDMix(a, b string) string {
	if len(a) != 32 || len(b) != 32 {
		return ""
	}
	out := make([]byte, 32)
	for i := 0; i < 32; i++ {
		x := int(a[i]) % 16
		y := int(b[i]) % 16
		out[i] = macHardIDChars[(x+y)%16]
	}
	return string(out)
}

// extractDarwin extracts the official fingerprint on macOS: hardid.xml cache,
// EasyConnect ECAgent log, legacy Sangfor log, then pure local computation
// matching ECAgent's getOriginalHardId (serial MD5 mixed with hardware MAC MD5).
func extractDarwin(candidates, logRoots, ecLogs []string, runner CommandRunner) (*Profile, error) {
	if cached, ok := ReadCachedHardid(candidates); ok {
		if logged := extractFromLogs(logRoots); logged != nil {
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
	if profile := extractFromECAgentLogs(ecLogs); profile != nil {
		return profile, nil
	}
	if logged := extractFromLogs(logRoots); logged != nil {
		profile := *logged
		profile.UpdatedAt = nowISO()
		return &profile, nil
	}
	if profile, ok := computeDarwinHardid(runner); ok {
		return profile, nil
	}
	// Last-resort fallback to the legacy network/hostname computation so a
	// machine without readable IOKit serials still behaves as before.
	return extractWith(nil, nil, runner)
}

// extractFromECAgentLogs parses the last QueryGetHardId result (or raw
// getOriginalHardId tuple) from ECAgent.log files, newest first.
func extractFromECAgentLogs(files []string) *Profile {
	ordered := append([]string(nil), files...)
	sortByModTime(ordered)
	for _, file := range ordered {
		text, err := readTail(file, 4*1024*1024)
		if err != nil {
			continue
		}
		if profile := parseECAgentLogText(text); profile != nil {
			profile.SourceFile = filepath.Base(file)
			return profile
		}
	}
	return nil
}

func parseECAgentLogText(text string) *Profile {
	notes := ecNoteJSONRe.FindAllStringSubmatch(text, -1)
	for i := len(notes) - 1; i >= 0; i-- {
		decoded, err := strconv.Unquote(`"` + notes[i][1] + `"`)
		if err != nil {
			continue
		}
		var payload struct {
			HID        string `json:"hid"`
			HostName   string `json:"hostName"`
			MACAddress string `json:"macAddress"`
		}
		if json.Unmarshal([]byte(decoded), &payload) != nil {
			continue
		}
		if !reHIDField.MatchString(payload.HID) || !reMACField.MatchString(payload.MACAddress) {
			continue
		}
		return &Profile{
			HID:         payload.HID,
			MAC:         payload.MACAddress,
			Host:        payload.HostName,
			DecodedHost: DecodeHost(payload.HostName),
			Source:      SourceClientLog,
			UpdatedAt:   nowISO(),
		}
	}

	raw := ecRawHardidRe.FindAllStringSubmatch(text, -1)
	for i := len(raw) - 1; i >= 0; i-- {
		// getOriginalHardId logs <MID>|<mac>|<hostB64>; the reported HID is MD5(MID).
		hid := MD5Upper([]byte(raw[i][1]))
		return &Profile{
			HID:         hid,
			MAC:         raw[i][2],
			Host:        raw[i][3],
			DecodedHost: DecodeHost(raw[i][3]),
			Source:      SourceClientLog,
			UpdatedAt:   nowISO(),
		}
	}
	return nil
}

// computeDarwinHardid computes the exact fingerprint produced by ECAgent's
// getOriginalHardId on macOS using only built-in system tools (no EasyConnect
// installation required).
func computeDarwinHardid(runner CommandRunner) (*Profile, bool) {
	if runner == nil {
		return nil, false
	}
	serial := readMacSerialNumber(runner)
	diskMD5 := ""
	if serial != "" {
		diskMD5 = MD5Upper([]byte(serial))
	}

	mac := ""
	macMD5 := ""
	if out, ok := runMacTool(runner, "networksetup", "-getmacaddress", "en0"); ok {
		mac = parseNetworksetupMAC(out)
	}
	for _, dev := range []string{"en1", "en2"} {
		if mac != "" {
			break
		}
		if out, ok := runMacTool(runner, "networksetup", "-getmacaddress", dev); ok {
			mac = parseNetworksetupMAC(out)
		}
	}
	if mac != "" {
		macMD5 = MD5Upper([]byte(mac))
	}

	acc := ""
	if diskMD5 != "" {
		acc = diskMD5
	}
	// Motherboard ID is not implemented by Sangfor on macOS, so it is skipped.
	// getHardId calls getOriginalHardId with includeMAC = true.
	if macMD5 != "" {
		if acc == "" {
			acc = macMD5
		} else {
			acc = addHardIDMix(acc, macMD5)
		}
	}
	if acc == "" {
		return nil, false
	}

	hid := MD5Upper([]byte(acc))
	host, decodedHost := macComputerNameInfo(runner)
	source := SourceComputedDisk
	if diskMD5 == "" {
		source = SourceComputedMAC
	}
	return &Profile{
		HID:         hid,
		MAC:         mac,
		Host:        host,
		DecodedHost: decodedHost,
		Source:      source,
		UpdatedAt:   nowISO(),
	}, true
}

func runMacTool(runner CommandRunner, name string, args ...string) (string, bool) {
	out, err := runner("/usr/sbin/"+name, args)
	if err != nil {
		out, err = runner(name, args)
	}
	if err != nil {
		return "", false
	}
	return out, true
}

func readMacSerialNumber(runner CommandRunner) string {
	out, ok := runMacTool(runner, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	if !ok {
		return ""
	}
	if m := ioSerialStrRe.FindStringSubmatch(out); m != nil {
		return strings.TrimSpace(m[1])
	}
	if m := ioSerialHexRe.FindStringSubmatch(out); m != nil {
		if raw, err := hex.DecodeString(m[1]); err == nil {
			if idx := strings.IndexByte(string(raw), 0); idx >= 0 {
				raw = raw[:idx]
			}
			return strings.TrimSpace(string(raw))
		}
	}
	return ""
}

func parseNetworksetupMAC(out string) string {
	m := macAddressRe.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return strings.ToLower(strings.ReplaceAll(m[1], ":", "-"))
}

func macComputerNameInfo(runner CommandRunner) (string, string) {
	out, ok := runMacTool(runner, "scutil", "--get", "ComputerName")
	if !ok {
		return "", ""
	}
	// scutil prints one line plus a trailing newline; official getComputerName
	// keeps the newline and converts the bytes with kCFStringEncodingGB_18030_2000.
	if idx := strings.IndexByte(out, '\n'); idx >= 0 {
		out = out[:idx+1]
	}
	encoded, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(out))
	if err != nil {
		return "", strings.TrimSpace(out)
	}
	return base64.StdEncoding.EncodeToString(encoded), strings.TrimSpace(out)
}
