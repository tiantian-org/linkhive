package routing

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const rcXML = `<?xml version="1.0" encoding="utf-8"?>
<Resource><Rcs>
<Rc id="1" name="a" type="2" proto="0" svc="HTTP" host="10.40.11.12" port="32241~32241" />
<Rc id="2" name="b" type="2" proto="0" svc="HTTP" host="10.40.10.0~10.40.10.255" port="80~80" />
<Rc id="3" name="c" type="2" proto="0" svc="HTTP" host="10.0.0.0/8" port="80~80" />
<Rc id="4" name="d" type="2" proto="0" svc="HTTP" host="https://app.example.com:8443/path" port="443~443" />
<Rc id="5" name="e" type="1" proto="-1" svc="Other" host="*.internal.example.com" port="1~65535" />
<Rc id="6" name="f" type="3" proto="0" svc="Other" host="9.9.9.9" port="80~80" />
</Rcs></Resource>`

func testInstances() []InstanceSpec {
	return []InstanceSpec{
		{ID: "a", Name: "履职", Enabled: true, SocksPort: 1080, HTTPPort: 8890, Priority: 50, Running: true},
		{ID: "b", Name: "兆维", Enabled: true, SocksPort: 1081, HTTPPort: 8891, Priority: 50, Running: true},
		{ID: "c", Name: "备用", Enabled: true, SocksPort: 1082, HTTPPort: 8892, Priority: 60, Running: false},
	}
}

func testResources() map[string]ResourceSet {
	return map[string]ResourceSet{
		"a": {Ranges: []IPRange{{Start: 0x0a280a00, End: 0x0a280aff}}, Domains: []string{"app.example.com"}},
		"b": {Ranges: []IPRange{{Start: 0x0a000000, End: 0x0affffff}}, Domains: []string{}},
		"c": {Ranges: []IPRange{{Start: 0x0a000000, End: 0x0affffff}}, Domains: []string{}},
	}
}

func TestParseCIDRNormalizesToNetworkRange(t *testing.T) {
	cidr, ok := ParseCIDR("10.0.0.5/8")
	if !ok {
		t.Fatal("expected 10.0.0.5/8 to parse")
	}
	if cidr.Start != 0x0a000000 || cidr.End != 0x0affffff || cidr.Prefix != 8 {
		t.Fatalf("unexpected cidr: %+v", cidr)
	}

	cidr, ok = ParseCIDR("192.168.1.10")
	if !ok {
		t.Fatal("expected 192.168.1.10 to parse")
	}
	if cidr.Start != 0xc0a8010a || cidr.End != 0xc0a8010a || cidr.Prefix != 32 {
		t.Fatalf("unexpected cidr: %+v", cidr)
	}

	if _, ok := ParseCIDR("256.1.1.1/24"); ok {
		t.Fatal("expected 256.1.1.1/24 to fail")
	}
	if _, ok := ParseCIDR("10.0.0.0/33"); ok {
		t.Fatal("expected 10.0.0.0/33 to fail")
	}
}

func TestParseHostEntryHandlesFormats(t *testing.T) {
	cases := []struct {
		raw    string
		kind   string
		start  uint32
		end    uint32
		domain string
	}{
		{raw: "10.40.10.20", kind: "range", start: 0x0a280a14, end: 0x0a280a14},
		{raw: "10.40.10.0~10.40.10.255", kind: "range", start: 0x0a280a00, end: 0x0a280aff},
		{raw: "10.40.0.0/16", kind: "range", start: 0x0a280000, end: 0x0a28ffff},
		{raw: "https://10.40.10.20:443/x", kind: "range", start: 0x0a280a14, end: 0x0a280a14},
		{raw: "*.foo.example.com", kind: "domain", domain: "foo.example.com"},
	}
	for _, tc := range cases {
		entry, ok := ParseHostEntry(tc.raw)
		if !ok {
			t.Fatalf("expected %q to parse", tc.raw)
		}
		if entry.Type != tc.kind {
			t.Fatalf("%q: type = %q, want %q", tc.raw, entry.Type, tc.kind)
		}
		if tc.kind == "range" {
			if entry.Start != tc.start || entry.End != tc.end {
				t.Fatalf("%q: range = %d-%d, want %d-%d", tc.raw, entry.Start, entry.End, tc.start, tc.end)
			}
		} else if entry.Domain != tc.domain {
			t.Fatalf("%q: domain = %q, want %q", tc.raw, entry.Domain, tc.domain)
		}
	}

	if _, ok := ParseHostEntry("fe80::1"); ok {
		t.Fatal("expected fe80::1 to be rejected")
	}
}

func TestParseRCXMLExtractsRangesAndDomains(t *testing.T) {
	parsed := ParseRCXML(rcXML)
	wantRanges := []IPRange{
		{Start: 0x0a000000, End: 0x0affffff},
		{Start: 0x0a280a00, End: 0x0a280aff},
		{Start: 0x0a280b0c, End: 0x0a280b0c},
	}
	if len(parsed.Ranges) != len(wantRanges) {
		t.Fatalf("ranges = %+v, want %+v", parsed.Ranges, wantRanges)
	}
	for i, want := range wantRanges {
		if parsed.Ranges[i] != want {
			t.Fatalf("ranges[%d] = %+v, want %+v", i, parsed.Ranges[i], want)
		}
	}
	wantDomains := []string{"app.example.com", "internal.example.com"}
	if len(parsed.Domains) != len(wantDomains) {
		t.Fatalf("domains = %v, want %v", parsed.Domains, wantDomains)
	}
	for i, want := range wantDomains {
		if parsed.Domains[i] != want {
			t.Fatalf("domains[%d] = %q, want %q", i, parsed.Domains[i], want)
		}
	}
}

func TestSpecificRangesBeatBroadRanges(t *testing.T) {
	rules := BuildRules(BuildInput{
		Instances:    testInstances(),
		Resources:    testResources(),
		ManualRules:  nil,
		LocalSubnets: []string{"10.160.26.0/24"},
		ExtraDirect:  []string{},
		RunningOnly:  true,
	})
	if hit := ResolveHost("10.40.10.20", rules); hit.TargetName != "履职" {
		t.Fatalf("target = %q, want 履职", hit.TargetName)
	}
	if hit := ResolveHost("10.99.0.1", rules); hit.TargetName != "兆维" {
		t.Fatalf("target = %q, want 兆维", hit.TargetName)
	}
	if hit := ResolveHost("10.160.26.5", rules); hit.Action != "DIRECT" {
		t.Fatalf("action = %q, want DIRECT", hit.Action)
	}
}

func TestEqualRangeConflictUsesPriority(t *testing.T) {
	tied := []InstanceSpec{
		{ID: "b", Name: "兆维", Enabled: true, HTTPPort: 8891, Priority: 40, Running: true},
		{ID: "c", Name: "备用", Enabled: true, HTTPPort: 8892, Priority: 60, Running: true},
	}
	res := map[string]ResourceSet{
		"b": {Ranges: []IPRange{{Start: 0x0a000000, End: 0x0affffff}}, Domains: []string{}},
		"c": {Ranges: []IPRange{{Start: 0x0a000000, End: 0x0affffff}}, Domains: []string{}},
	}
	rules := BuildRules(BuildInput{Instances: tied, Resources: res, RunningOnly: true})
	if hit := ResolveHost("10.1.2.3", rules); hit.TargetName != "备用" {
		t.Fatalf("target = %q, want 备用", hit.TargetName)
	}

	stopped := []InstanceSpec{
		{ID: "b", Name: "兆维", Enabled: true, HTTPPort: 8891, Priority: 40, Running: true},
		{ID: "c", Name: "备用", Enabled: true, HTTPPort: 8892, Priority: 60, Running: false},
	}
	rules2 := BuildRules(BuildInput{Instances: stopped, Resources: res, RunningOnly: true})
	if hit := ResolveHost("10.1.2.3", rules2); hit.TargetName != "兆维" {
		t.Fatalf("target = %q, want 兆维", hit.TargetName)
	}

	overlaps := ComputeOverlaps(rules, 200)
	if len(overlaps) < 1 {
		t.Fatal("expected at least one overlap")
	}
	if overlaps[0].Winner != "备用" {
		t.Fatalf("winner = %q, want 备用", overlaps[0].Winner)
	}
}

func TestManualRulesOverrideAutomaticRules(t *testing.T) {
	manual := []ManualRuleSpec{
		{Kind: "cidr", Value: "10.40.10.0/24", TargetID: "b"},
		{Kind: "domain", Value: "app.example.com", TargetID: "DIRECT"},
	}
	rules := BuildRules(BuildInput{
		Instances:   testInstances(),
		Resources:   testResources(),
		ManualRules: manual,
		RunningOnly: true,
	})
	if hit := ResolveHost("10.40.10.20", rules); hit.TargetName != "兆维" {
		t.Fatalf("target = %q, want 兆维", hit.TargetName)
	}
	if hit := ResolveIP(0x0a280a14, rules); hit.Reason != "手动规则" {
		t.Fatalf("reason = %q, want 手动规则", hit.Reason)
	}
	if hit := ResolveHost("app.example.com", rules); hit.Action != "DIRECT" {
		t.Fatalf("action = %q, want DIRECT", hit.Action)
	}
	if hit := ResolveHost("x.app.example.com", rules); hit.Action != "DIRECT" {
		t.Fatalf("action = %q, want DIRECT", hit.Action)
	}
}

func TestManualRuleToStoppedInstanceIsSkipped(t *testing.T) {
	manual := []ManualRuleSpec{{Kind: "cidr", Value: "10.40.10.0/24", TargetID: "c"}}
	rules := BuildRules(BuildInput{
		Instances:   testInstances(),
		Resources:   testResources(),
		ManualRules: manual,
		RunningOnly: true,
	})
	if hit := ResolveHost("10.40.10.20", rules); hit.TargetName != "履职" {
		t.Fatalf("target = %q, want 履职", hit.TargetName)
	}
}

func TestManualRuleCanSelectSocks5(t *testing.T) {
	manual := []ManualRuleSpec{{Kind: "cidr", Value: "172.32.10.1", TargetID: "a", ProxyType: "socks5"}}
	rules := BuildRules(BuildInput{
		Instances:    testInstances(),
		Resources:    testResources(),
		ManualRules:  manual,
		LocalSubnets: []string{},
		RunningOnly:  true,
	})
	hit := ResolveHost("172.32.10.1", rules)
	if hit.Proxy != "SOCKS5 127.0.0.1:1080" {
		t.Fatalf("proxy = %q, want SOCKS5 127.0.0.1:1080", hit.Proxy)
	}
	if got := evalPAC(t, GeneratePAC(rules), "172.32.10.1"); got != "SOCKS5 127.0.0.1:1080" {
		t.Fatalf("pac = %q, want SOCKS5 127.0.0.1:1080", got)
	}
}

func TestGeneratedPACRoutesCorrectly(t *testing.T) {
	rules := BuildRules(BuildInput{
		Instances:    testInstances(),
		Resources:    testResources(),
		ManualRules:  nil,
		LocalSubnets: []string{"10.160.26.0/24"},
		ExtraDirect:  []string{},
		RunningOnly:  true,
	})
	pac := GeneratePAC(rules)
	cases := map[string]string{
		"10.40.10.20":         "PROXY 127.0.0.1:8890",
		"10.99.0.1":           "PROXY 127.0.0.1:8891",
		"10.160.26.5":         "DIRECT",
		"8.8.8.8":             "DIRECT",
		"app.example.com":     "PROXY 127.0.0.1:8890",
		"sub.app.example.com": "PROXY 127.0.0.1:8890",
		"example.org":         "DIRECT",
	}
	for host, want := range cases {
		if got := evalPAC(t, pac, host); got != want {
			t.Fatalf("pac(%s) = %q, want %q", host, got, want)
		}
	}
}

func TestNormalizeUpstreamAcceptsValidForms(t *testing.T) {
	if _, ok := NormalizeUpstream(""); ok {
		t.Fatal("expected empty upstream to be rejected")
	}
	if _, ok := NormalizeUpstream("   "); ok {
		t.Fatal("expected blank upstream to be rejected")
	}
	if _, ok := NormalizeUpstream("direct"); ok {
		t.Fatal("expected direct upstream to be rejected")
	}

	up, ok := NormalizeUpstream("7897")
	if !ok {
		t.Fatal("expected 7897 to parse")
	}
	if up.Kind != "PROXY" || up.Host != "127.0.0.1" || up.Port != 7897 || up.Clause != "PROXY 127.0.0.1:7897; DIRECT" {
		t.Fatalf("unexpected upstream: %+v", up)
	}

	for _, raw := range []string{"127.0.0.1:7890", "PROXY 127.0.0.1:7890", "proxy 127.0.0.1:7890;"} {
		up, ok := NormalizeUpstream(raw)
		if !ok || up.Port != 7890 {
			t.Fatalf("%q: got %+v ok=%v", raw, up, ok)
		}
	}

	up, ok = NormalizeUpstream("SOCKS5 127.0.0.1:7891")
	if !ok {
		t.Fatal("expected SOCKS5 upstream to parse")
	}
	if up.Kind != "SOCKS5" || up.Host != "127.0.0.1" || up.Port != 7891 || up.Clause != "SOCKS5 127.0.0.1:7891; DIRECT" {
		t.Fatalf("unexpected upstream: %+v", up)
	}

	up, ok = NormalizeUpstream("mihomo.local:7897")
	if !ok || up.Host != "mihomo.local" {
		t.Fatalf("unexpected upstream: %+v ok=%v", up, ok)
	}
}

func TestNormalizeUpstreamRejectsMalformed(t *testing.T) {
	for _, raw := range []string{"abc", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:99999", "SOCKS 127.0.0.1:7897", "0.0.0.0:7897"} {
		if up, ok := NormalizeUpstream(raw); ok {
			t.Fatalf("%q: expected rejection, got %+v", raw, up)
		}
	}
}

func TestUnmatchedHostsFallBackToUpstream(t *testing.T) {
	rules := BuildRules(BuildInput{
		Instances:    testInstances(),
		Resources:    testResources(),
		ManualRules:  nil,
		LocalSubnets: []string{"10.160.26.0/24"},
		Upstream:     "127.0.0.1:7897",
		RunningOnly:  true,
	})
	pac := GeneratePAC(rules)
	for _, host := range []string{"8.8.8.8", "example.org", "github.com"} {
		if got := evalPAC(t, pac, host); got != "PROXY 127.0.0.1:7897; DIRECT" {
			t.Fatalf("pac(%s) = %q", host, got)
		}
	}
}

func TestResourceRulesBeatUpstreamAndLoopbackNeverReachesIt(t *testing.T) {
	rules := BuildRules(BuildInput{
		Instances:    testInstances(),
		Resources:    testResources(),
		ManualRules:  nil,
		LocalSubnets: []string{"10.160.26.0/24"},
		Upstream:     "7897",
		RunningOnly:  true,
	})
	pac := GeneratePAC(rules)
	cases := map[string]string{
		"10.40.10.20":     "PROXY 127.0.0.1:8890",
		"app.example.com": "PROXY 127.0.0.1:8890",
		"10.160.26.5":     "DIRECT",
		"127.0.0.1":       "DIRECT",
		"example.org":     "PROXY 127.0.0.1:7897; DIRECT",
	}
	for host, want := range cases {
		if got := evalPAC(t, pac, host); got != want {
			t.Fatalf("pac(%s) = %q, want %q", host, got, want)
		}
	}
}

func TestManualDirectRuleIsNotOverriddenByUpstream(t *testing.T) {
	rules := BuildRules(BuildInput{
		Instances:   testInstances(),
		Resources:   testResources(),
		ManualRules: []ManualRuleSpec{{Kind: "domain", Value: "mirror.internal", TargetID: "DIRECT"}},
		Upstream:    "7897",
		RunningOnly: true,
	})
	pac := GeneratePAC(rules)
	if got := evalPAC(t, pac, "mirror.internal"); got != "DIRECT" {
		t.Fatalf("pac(mirror.internal) = %q, want DIRECT", got)
	}
	if got := evalPAC(t, pac, "other.example.com"); got != "PROXY 127.0.0.1:7897; DIRECT" {
		t.Fatalf("pac(other.example.com) = %q", got)
	}
}

func TestRoutePreviewReportsUpstream(t *testing.T) {
	rules := BuildRules(BuildInput{
		Instances:   testInstances(),
		Resources:   testResources(),
		ManualRules: nil,
		Upstream:    "7897",
		RunningOnly: true,
	})
	hit := ResolveHost("example.org", rules)
	if hit.Action != "PROXY" {
		t.Fatalf("action = %q, want PROXY", hit.Action)
	}
	if hit.Proxy != "PROXY 127.0.0.1:7897" {
		t.Fatalf("proxy = %q", hit.Proxy)
	}
	if hit.TargetName != "上游代理" {
		t.Fatalf("targetName = %q", hit.TargetName)
	}
	if hit.Reason != "上游兜底" {
		t.Fatalf("reason = %q", hit.Reason)
	}
	if hit := ResolveIP(0x08080808, rules); hit.Reason != "上游兜底" {
		t.Fatalf("reason = %q", hit.Reason)
	}
}

func TestWithoutUpstreamTheFallbackStaysDirect(t *testing.T) {
	rules := BuildRules(BuildInput{
		Instances:   testInstances(),
		Resources:   testResources(),
		ManualRules: nil,
		RunningOnly: true,
	})
	if rules.Fallback != "DIRECT" {
		t.Fatalf("fallback = %q, want DIRECT", rules.Fallback)
	}
	hit := ResolveHost("example.org", rules)
	if hit.Action != "DIRECT" {
		t.Fatalf("action = %q, want DIRECT", hit.Action)
	}
	if hit.Reason != "未命中任何规则" {
		t.Fatalf("reason = %q", hit.Reason)
	}
}

// --- helpers ---------------------------------------------------------------

var (
	rePACLocalDirect  = regexp.MustCompile(`(?s)var LD = \[(.*?)\];`)
	rePACManualDomain = regexp.MustCompile(`(?s)var MD = \[(.*?)\];`)
	rePACManualIP     = regexp.MustCompile(`(?s)var MI = \[(.*?)\];`)
	rePACRange        = regexp.MustCompile(`(?s)var R = \[(.*?)\];`)
	rePACDomain       = regexp.MustCompile(`(?s)var D = \[(.*?)\];`)
	rePACFallback     = regexp.MustCompile(`var FB = "([^"]*)";`)
	reEntryPair       = regexp.MustCompile(`\[\s*"?([^",]+)"?\s*,\s*"?([^",]+)"?\s*\]`)
	reEntryTriple     = regexp.MustCompile(`\[\s*(\d+)\s*,\s*(\d+)\s*,\s*"([^"]*)"\s*\]`)
)

// evalPAC evaluates the generated PAC script for a host. It re-implements the
// matching rules of the generated FindProxyForURL function so that the emitted
// script can be verified without a JavaScript engine.
func evalPAC(t *testing.T, pac string, host string) string {
	t.Helper()
	if !strings.Contains(pac, "function FindProxyForURL") {
		t.Fatal("generated PAC does not define FindProxyForURL")
	}

	localDirect := parseUintPairs(t, rePACLocalDirect, pac)
	manualDomain := parseStringPairs(t, rePACManualDomain, pac)
	manualIP := parseTripleEntries(t, rePACManualIP, pac)
	ranges := parseTripleEntries(t, rePACRange, pac)
	domains := parseStringPairs(t, rePACDomain, pac)
	fallback := rePACFallback.FindStringSubmatch(pac)
	if fallback == nil {
		t.Fatal("generated PAC does not define FB")
	}

	host = strings.ToLower(host)
	if ip, ok := IPToInt(host); ok {
		for _, pair := range localDirect {
			if inRange(uint64(ip), pair[0], pair[1]) {
				return "DIRECT"
			}
		}
		for _, entry := range manualIP {
			if inRange(uint64(ip), entry.start, entry.end) {
				return entry.proxy
			}
		}
		for _, entry := range ranges {
			if inRange(uint64(ip), entry.start, entry.end) {
				return entry.proxy
			}
		}
		return fallback[1]
	}
	for _, entry := range manualDomain {
		if domainIs(host, entry[0]) {
			return entry[1]
		}
	}
	for _, entry := range domains {
		if domainIs(host, entry[0]) {
			return entry[1]
		}
	}
	return fallback[1]
}

// domainIs mirrors the helper of the generated PAC script.
func domainIs(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, domain)
}

// inRange mirrors the helper of the generated PAC script.
func inRange(value, start, end uint64) bool {
	return value >= start && value <= end
}

// parseUintPairs extracts the [[start, end], ...] arrays of the PAC script.
func parseUintPairs(t *testing.T, re *regexp.Regexp, pac string) [][2]uint64 {
	t.Helper()
	block := re.FindStringSubmatch(pac)
	if block == nil {
		t.Fatalf("array %s not found in PAC", re.String())
	}
	out := [][2]uint64{}
	for _, match := range reEntryPair.FindAllStringSubmatch(block[1], -1) {
		start, err := strconv.ParseUint(strings.TrimSpace(match[1]), 10, 64)
		if err != nil {
			t.Fatalf("bad start value %q: %v", match[1], err)
		}
		end, err := strconv.ParseUint(strings.TrimSpace(match[2]), 10, 64)
		if err != nil {
			t.Fatalf("bad end value %q: %v", match[2], err)
		}
		out = append(out, [2]uint64{start, end})
	}
	return out
}

// parseStringPairs extracts the [["domain", "proxy"], ...] arrays.
func parseStringPairs(t *testing.T, re *regexp.Regexp, pac string) [][2]string {
	t.Helper()
	block := re.FindStringSubmatch(pac)
	if block == nil {
		t.Fatalf("array %s not found in PAC", re.String())
	}
	out := [][2]string{}
	for _, match := range reEntryPair.FindAllStringSubmatch(block[1], -1) {
		out = append(out, [2]string{strings.TrimSpace(match[1]), strings.TrimSpace(match[2])})
	}
	return out
}

// pacTriple is one [start, end, "proxy"] entry of a generated PAC array.
type pacTriple struct {
	start uint64
	end   uint64
	proxy string
}

// parseTripleEntries extracts the [[start, end, "proxy"], ...] arrays.
func parseTripleEntries(t *testing.T, re *regexp.Regexp, pac string) []pacTriple {
	t.Helper()
	block := re.FindStringSubmatch(pac)
	if block == nil {
		t.Fatalf("array %s not found in PAC", re.String())
	}
	out := []pacTriple{}
	for _, match := range reEntryTriple.FindAllStringSubmatch(block[1], -1) {
		start, _ := strconv.ParseUint(match[1], 10, 64)
		end, _ := strconv.ParseUint(match[2], 10, 64)
		out = append(out, pacTriple{start: start, end: end, proxy: match[3]})
	}
	return out
}

// fmtRanges is used by the failure messages of the overlap assertions.
func fmtRanges(rules Rules) string {
	return fmt.Sprintf("%d ranges / %d domains", len(rules.Ranges), len(rules.Domains))
}
