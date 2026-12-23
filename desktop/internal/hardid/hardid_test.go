package hardid

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hexString renders bytes as lower case hex.
func hexString(data []byte) string {
	return hex.EncodeToString(data)
}

// base64Encode renders a string as standard base64.
func base64Encode(text string) string {
	return base64.StdEncoding.EncodeToString([]byte(text))
}

// md5Upper mirrors the helper of the Electron test suite.
func md5Upper(text string) string {
	return MD5Upper(latin1Bytes(text))
}

// writeHardidXML writes a hardid.xml cache into dir.
func writeHardidXML(t *testing.T, dir, hid, hash, encrypted string) string {
	t.Helper()
	file := filepath.Join(dir, "hardid.xml")
	content := strings.Join([]string{
		`<?xml version="1.0" encoding="UTF-8" ?>`,
		"<Conf>",
		"    <HardID_V2>" + encrypted + "</HardID_V2>",
		"    <Hash_V2>" + hash + "</Hash_V2>",
		"</Conf>",
		"",
	}, "\r\n")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return file
}

func TestCachedHardidIsDecodedAndVerified(t *testing.T) {
	dir := t.TempDir()
	hid := "0123456789ABCDEF0123456789ABCDEF"
	encrypted := strings.ToUpper(hexString(RC4([]byte("hardidrc4key"), []byte(hid))))
	file := writeHardidXML(t, dir, hid, md5Upper(hid), encrypted)

	cached, ok := ReadCachedHardid([]string{file})
	if !ok {
		t.Fatal("ReadCachedHardid() reported no cache")
	}
	if cached.HID != hid {
		t.Errorf("hid = %q, want %q", cached.HID, hid)
	}
	if cached.SourceFile != "hardid.xml" {
		t.Errorf("sourceFile = %q, want hardid.xml", cached.SourceFile)
	}
}

func TestCachedHardidWithAMismatchedHashIsIgnored(t *testing.T) {
	dir := t.TempDir()
	hid := "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
	encrypted := strings.ToUpper(hexString(RC4([]byte("hardidrc4key"), []byte(hid))))
	file := writeHardidXML(t, dir, hid, strings.Repeat("0", 32), encrypted)

	if _, ok := ReadCachedHardid([]string{file}); ok {
		t.Error("ReadCachedHardid() accepted a cache with a wrong Hash_V2")
	}
}

func TestVolumeSerialUsesTheOfficialByteOrderAndCaseMix(t *testing.T) {
	if got := FormatVolumeSerial("884BE25C"); got != "4b5Ce288" {
		t.Errorf("FormatVolumeSerial() = %q, want 4b5Ce288", got)
	}
	if got := FormatVolumeSerial(""); got != "" {
		t.Errorf("FormatVolumeSerial(\"\") = %q, want empty", got)
	}
	if got := FormatVolumeSerial("XYZ"); got != "" {
		t.Errorf("FormatVolumeSerial(\"XYZ\") = %q, want empty", got)
	}
}

func TestHostnameBase64RoundTrips(t *testing.T) {
	host := "DESKTOP-TEST01"
	encoded := base64Encode(host)
	if got := DecodeHost(encoded); got != host {
		t.Errorf("DecodeHost() = %q, want %q", got, host)
	}
}

func TestNormalizeMAC(t *testing.T) {
	mac, raw, ok := NormalizeMAC("AA:BB:CC:DD:EE:FF")
	if !ok {
		t.Fatal("NormalizeMAC() failed")
	}
	if mac != "aa-bb-cc-dd-ee-ff" {
		t.Errorf("mac = %q, want aa-bb-cc-dd-ee-ff", mac)
	}
	if len(raw) != 6 || raw[0] != 0xaa || raw[5] != 0xff {
		t.Errorf("raw = %v", raw)
	}
	if _, _, ok := NormalizeMAC("00:00:00:00:00:00"); ok {
		t.Error("NormalizeMAC() accepted the all zero address")
	}
	if _, _, ok := NormalizeMAC("AA:BB:CC"); ok {
		t.Error("NormalizeMAC() accepted a short address")
	}
	if _, _, ok := NormalizeMAC(""); ok {
		t.Error("NormalizeMAC() accepted an empty address")
	}
}

func TestParseFileRejectsInvalidFields(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		return file
	}
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"bad-hid.json", `{"hid":"zz","mac":"AA:BB:CC:DD:EE:FF","host":"REVTS1RPUC1URVNUMDE="}`, "文件中 hid 字段不合法"},
		{"bad-mac.json", `{"hid":"0123456789ABCDEF0123456789ABCDEF","mac":"nope","host":"REVTS1RPUC1URVNUMDE="}`, "文件中 mac 字段不合法"},
		{"bad-host.json", `{"hid":"0123456789ABCDEF0123456789ABCDEF","mac":"AA:BB:CC:DD:EE:FF","host":"###"}`, "文件中 host 字段不合法"},
	}
	for _, item := range cases {
		_, err := ParseFile(write(item.name, item.content))
		if err == nil {
			t.Errorf("%s: ParseFile() returned no error", item.name)
			continue
		}
		if err.Error() != item.want {
			t.Errorf("%s: error = %q, want %q", item.name, err.Error(), item.want)
		}
	}
}

func TestParseFileAcceptsTheAlternativeFieldNames(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "hardid.json")
	content := `{"hardid":"0123456789ABCDEF0123456789ABCDEF","macaddress":"AA:BB:CC:DD:EE:FF","hostname":"REVTS1RPUC1URVNUMDE="}`
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	profile, err := ParseFile(file)
	if err != nil {
		t.Fatalf("ParseFile() error = %v", err)
	}
	if profile.HID != "0123456789ABCDEF0123456789ABCDEF" {
		t.Errorf("hid = %q", profile.HID)
	}
	if profile.MAC != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("mac = %q", profile.MAC)
	}
	if profile.DecodedHost != "DESKTOP-TEST01" {
		t.Errorf("decodedHost = %q", profile.DecodedHost)
	}
	if profile.Source != SourceImportedFile {
		t.Errorf("source = %q", profile.Source)
	}
	if profile.SourceFile != "hardid.json" {
		t.Errorf("sourceFile = %q", profile.SourceFile)
	}
	if profile.UpdatedAt == "" {
		t.Error("updatedAt is empty")
	}
}

func TestComputeHardidPrefersTheDiskSerial(t *testing.T) {
	hid, source, ok := ComputeHardid("SERIAL", "VOLUME", "HOST", []byte{1, 2, 3, 4, 5, 6})
	if !ok {
		t.Fatal("ComputeHardid() failed")
	}
	if source != SourceComputedDisk {
		t.Errorf("source = %q, want %q", source, SourceComputedDisk)
	}
	if hid != md5Upper("SERIAL") {
		t.Errorf("hid = %q, want %q", hid, md5Upper("SERIAL"))
	}

	hid, source, ok = ComputeHardid("", "VOLUME", "HOST", []byte{1, 2, 3, 4, 5, 6})
	if !ok || source != SourceComputedMAC {
		t.Errorf("source = %q, want %q", source, SourceComputedMAC)
	}
	if hid != MD5Upper([]byte{1, 2, 3, 4, 5, 6}) {
		t.Errorf("hid = %q", hid)
	}

	hid, source, ok = ComputeHardid("", "VOLUME", "HOST", nil)
	if !ok || source != SourceComputedVol {
		t.Errorf("source = %q, want %q", source, SourceComputedVol)
	}
	if hid != md5Upper("VOLUME") {
		t.Errorf("hid = %q", hid)
	}

	hid, source, ok = ComputeHardid("", "", "HOST", nil)
	if !ok || source != SourceComputedHost {
		t.Errorf("source = %q, want %q", source, SourceComputedHost)
	}
	if hid != md5Upper("HOST") {
		t.Errorf("hid = %q", hid)
	}

	if _, _, ok := ComputeHardid("", "", "", nil); ok {
		t.Error("ComputeHardid() succeeded without any input")
	}
}

func TestRC4MatchesTheReferenceImplementation(t *testing.T) {
	// "Plaintext" encrypted with the key "Key" is BBF316E8D940AF0AD3.
	got := hexString(RC4([]byte("Key"), []byte("Plaintext")))
	if got != "bbf316e8d940af0ad3" {
		t.Errorf("RC4() = %q, want bbf316e8d940af0ad3", got)
	}
}

func TestExtractPrefersTheClientCache(t *testing.T) {
	dir := t.TempDir()
	hid := "0123456789ABCDEF0123456789ABCDEF"
	encrypted := strings.ToUpper(hexString(RC4([]byte("hardidrc4key"), []byte(hid))))
	file := writeHardidXML(t, dir, hid, md5Upper(hid), encrypted)

	runner := func(name string, args []string) (string, error) {
		if strings.Contains(lastArg(args), "Get-NetRoute") {
			return "AA:BB:CC:DD:EE:FF\n", nil
		}
		return "", nil
	}
	profile, err := extractWith([]string{file}, nil, runner)
	if err != nil {
		t.Fatalf("extractWith() error = %v", err)
	}
	if profile.HID != hid {
		t.Errorf("hid = %q, want %q", profile.HID, hid)
	}
	if profile.Source != SourceClientCache {
		t.Errorf("source = %q, want %q", profile.Source, SourceClientCache)
	}
	if profile.SourceFile != "hardid.xml" {
		t.Errorf("sourceFile = %q", profile.SourceFile)
	}
	if profile.MAC != "aa-bb-cc-dd-ee-ff" {
		t.Errorf("mac = %q", profile.MAC)
	}
	if profile.DecodedHost == "" {
		t.Error("decodedHost is empty")
	}
	if profile.UpdatedAt == "" {
		t.Error("updatedAt is empty")
	}
}

func TestExtractReadsTheClientLog(t *testing.T) {
	logDir := t.TempDir()
	hid := "0123456789ABCDEF0123456789ABCDEF"
	line := "pTypeInfo=GETHARDID something pNote=" + hid + "|AA:BB:CC:DD:EE:FF|REVTS1RPUC1URVNUMDE=\r\n"
	if err := os.WriteFile(filepath.Join(logDir, "SangforCSClient.log"), []byte(line), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	runner := func(name string, args []string) (string, error) { return "", nil }
	profile, err := extractWith(nil, []string{logDir}, runner)
	if err != nil {
		t.Fatalf("extractWith() error = %v", err)
	}
	if profile.HID != hid {
		t.Errorf("hid = %q, want %q", profile.HID, hid)
	}
	if profile.Source != SourceClientLog {
		t.Errorf("source = %q, want %q", profile.Source, SourceClientLog)
	}
	if profile.MAC != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("mac = %q", profile.MAC)
	}
	if profile.DecodedHost != "DESKTOP-TEST01" {
		t.Errorf("decodedHost = %q", profile.DecodedHost)
	}
	if profile.SourceFile != "SangforCSClient.log" {
		t.Errorf("sourceFile = %q", profile.SourceFile)
	}
}

func TestExtractComputesTheFingerprintWithoutTheOfficialClient(t *testing.T) {
	runner := func(name string, args []string) (string, error) {
		script := lastArg(args)
		switch {
		case strings.Contains(script, "Win32_DiskDrive"):
			return "SERIAL123\n", nil
		case strings.Contains(script, "Get-NetRoute"):
			return "AA:BB:CC:DD:EE:FF\n", nil
		}
		return "", nil
	}
	profile, err := extractWith(nil, nil, runner)
	if err != nil {
		t.Fatalf("extractWith() error = %v", err)
	}
	if profile.Source != SourceComputedDisk {
		t.Errorf("source = %q, want %q", profile.Source, SourceComputedDisk)
	}
	if profile.HID != md5Upper("SERIAL123") {
		t.Errorf("hid = %q", profile.HID)
	}
	if profile.SourceFile != "" {
		t.Errorf("sourceFile = %q, want empty", profile.SourceFile)
	}
	if profile.MAC != "aa-bb-cc-dd-ee-ff" {
		t.Errorf("mac = %q", profile.MAC)
	}
}

func TestProfileJSONFieldNames(t *testing.T) {
	profile := Profile{HID: "0123456789ABCDEF", MAC: "AA:BB", Host: "aG9zdA=="}
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	for _, field := range []string{
		"\"hid\"", "\"mac\"", "\"host\"", "\"decodedHost\"",
		"\"source\"", "\"sourceFile\"", "\"updatedAt\"",
	} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("profile JSON %s misses %s", raw, field)
		}
	}
}

// lastArg returns the last argument of a command.
func lastArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[len(args)-1]
}
