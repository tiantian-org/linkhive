package hardid

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddHardIDMixOfficialVector(t *testing.T) {
	got := addHardIDMix("2EC71902ABCF97005BB96725981594A2", "01601780BED14E8E6F1D6104B058CC8D")
	if got != "269720823777DC85B83DC829B86DC796" {
		t.Fatalf("addHardIDMix = %q", got)
	}
	if addHardIDMix("abc", "def") != "" || addHardIDMix("", "") != "" {
		t.Fatal("addHardIDMix must reject non-32-char inputs")
	}
}

func syntheticMacRunner(serialHexKeyPresent bool, en0OK bool) CommandRunner {
	return func(name string, args []string) (string, error) {
		base := filepath.Base(name)
		switch base {
		case "ioreg":
			if serialHexKeyPresent {
				return `      "serial-number" = <433032584b304142433132330000000000000000000000000000000000000000000000>` + "\n", nil
			}
			return `      "IOPlatformSerialNumber" = "C02XK0ABC123"` + "\n", nil
		case "networksetup":
			dev := args[len(args)-1]
			if dev == "en0" && !en0OK {
				return "networksetup: Device en0 is not a network device", errors.New("exit status 1")
			}
			mac := "3C:22:2B:01:02:03"
			if dev == "en1" {
				mac = "F8:4D:89:5C:03:FE"
			}
			return "Ethernet Address: " + mac + " (Device: " + dev + ")\n", nil
		case "scutil":
			return "测试MacBook Pro\n", nil
		}
		return "", errors.New("unexpected command: " + name)
	}
}

func TestComputeDarwinHardidMatchesOfficialFormula(t *testing.T) {
	profile, ok := computeDarwinHardid(syntheticMacRunner(false, true))
	if !ok {
		t.Fatal("computeDarwinHardid returned false")
	}
	if profile.HID != "D9E48BC81CD2449249F1A036E396F917" {
		t.Fatalf("hid = %q", profile.HID)
	}
	if profile.MAC != "3c-22-2b-01-02-03" {
		t.Fatalf("mac = %q", profile.MAC)
	}
	if profile.Host != "suLK1E1hY0Jvb2sgUHJvCg==" {
		t.Fatalf("host = %q", profile.Host)
	}
	if profile.DecodedHost != "测试MacBook Pro" || profile.Source != SourceComputedDisk {
		t.Fatalf("unexpected profile: %+v", profile)
	}
}

func TestComputeDarwinHardidFallbacks(t *testing.T) {
	// serial-number hex blob fallback + en0 rejection -> en1 hardware MAC.
	profile, ok := computeDarwinHardid(syntheticMacRunner(true, false))
	if !ok || profile.MAC != "f8-4d-89-5c-03-fe" || profile.HID == "" {
		t.Fatalf("fallback compute failed: %+v ok=%v", profile, ok)
	}

	// No serial and no MAC at all must report not ok.
	failing := func(name string, args []string) (string, error) {
		return "", errors.New("unavailable")
	}
	if _, ok := computeDarwinHardid(failing); ok {
		t.Fatal("expected false when all hardware sources fail")
	}
}

func TestParseECAgentLogTextFormats(t *testing.T) {
	jsonLine := `[2026-12-29 16:09:38][I][ 657][QueryGetHardId]QueryGetHardId s_strHardid = {"type":"GETHARDID","argument":"1","note":"{\"hid\":\"89EE721C4091BB25539A765F99E37274\",\"hostName\":\"1dS80sDWtcRNYWNCb29rIFBybwo=\",\"macAddress\":\"f8-4d-89-5c-03-fe\"}"}`
	p := parseECAgentLogText(jsonLine)
	if p == nil || p.HID != "89EE721C4091BB25539A765F99E37274" || p.MAC != "f8-4d-89-5c-03-fe" || p.Host != "1dS80sDWtcRNYWNCb29rIFBybwo=" {
		t.Fatalf("unexpected JSON parse result: %+v", p)
	}

	rawLine := `[2026-12-29 16:05:18][I][ 666][getOriginalHardId][hardid] hardid = 269720823777DC85B83DC829B86DC796|f8-4d-89-5c-03-fe|1dS80sDWtcRNYWNCb29rIFBybwo=.`
	p2 := parseECAgentLogText(rawLine)
	if p2 == nil || p2.HID != "89EE721C4091BB25539A765F99E37274" || p2.MAC != "f8-4d-89-5c-03-fe" {
		t.Fatalf("unexpected raw parse result: %+v", p2)
	}
	if parseECAgentLogText("nothing relevant here") != nil {
		t.Fatal("expected nil for unrelated log text")
	}
}

func TestExtractDarwinPrefersECAgentLogOverLocalCompute(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "ECAgent.log")
	line := `QueryGetHardId s_strHardid = {"type":"GETHARDID","argument":"1","note":"{\"hid\":\"89EE721C4091BB25539A765F99E37274\",\"hostName\":\"1dS80sDWtcRNYWNCb29rIFBybwo=\",\"macAddress\":\"f8-4d-89-5c-03-fe\"}"}` + "\n"
	if err := os.WriteFile(logFile, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	called := false
	runner := func(name string, args []string) (string, error) {
		called = true
		return "", errors.New("should not compute locally when official log exists")
	}
	p, err := extractDarwin(nil, nil, []string{logFile}, runner)
	if err != nil {
		t.Fatal(err)
	}
	if p.HID != "89EE721C4091BB25539A765F99E37274" || p.Source != SourceClientLog || p.SourceFile != "ECAgent.log" {
		t.Fatalf("unexpected profile: %+v", p)
	}
	if called {
		t.Fatal("runner should not be invoked for local compute when official log matched")
	}
}

func TestExtractDarwinComputesWithoutEasyConnect(t *testing.T) {
	// No hardid.xml, no logs -> pure local system computation.
	p, err := extractDarwin(nil, nil, nil, syntheticMacRunner(false, true))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(p.HID, "D9E48BC81CD2449249F1A036E396F917") || p.Source != SourceComputedDisk {
		t.Fatalf("unexpected locally computed profile: %+v", p)
	}
}
