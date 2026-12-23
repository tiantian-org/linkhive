// Package routing turns gateway resources into PAC rules. It is a direct port
// of desktop/src/main/routing.js and must keep the exact same ordering and
// matching semantics, because the generated PAC decides which traffic goes
// through which VPN.
package routing

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// IPRange is an inclusive IPv4 range.
type IPRange struct {
	Start uint32 `json:"start"`
	End   uint32 `json:"end"`
}

// CIDR is a normalized IPv4 network.
type CIDR struct {
	Start  uint32
	End    uint32
	Prefix int
}

// HostEntry is a single host specification found in a resource list.
type HostEntry struct {
	Type   string // "range" or "domain"
	Start  uint32
	End    uint32
	Domain string
}

// ResourceSet holds the resources published by one gateway.
type ResourceSet struct {
	Ranges  []IPRange `json:"ranges"`
	Domains []string  `json:"domains"`
}

// InstanceSpec is the subset of an instance that routing cares about.
type InstanceSpec struct {
	ID        string
	Name      string
	Enabled   bool
	SocksPort int
	HTTPPort  int
	Priority  int
	Running   bool
}

// ManualRuleSpec is a user defined routing override.
type ManualRuleSpec struct {
	Kind      string
	Value     string
	TargetID  string
	ProxyType string
}

// Upstream is the parsed upstream proxy configuration.
type Upstream struct {
	Kind   string
	Host   string
	Port   int
	Clause string
}

// BuildInput carries everything needed to compute the routing table.
type BuildInput struct {
	Instances    []InstanceSpec
	Resources    map[string]ResourceSet
	ManualRules  []ManualRuleSpec
	LocalSubnets []string
	ExtraDirect  []string
	Upstream     string
	RunningOnly  bool
}

// Target describes where a matched rule sends the traffic.
type Target struct {
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	Proxy      string `json:"proxy"`
}

// RangeRule is an automatically discovered network range.
type RangeRule struct {
	Start      uint32 `json:"start"`
	End        uint32 `json:"end"`
	Size       uint32 `json:"size"`
	Proxy      string `json:"proxy"`
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	Priority   int    `json:"priority"`
	Order      int    `json:"order"`
	Source     string `json:"source"`
}

// DomainRule is an automatically discovered domain.
type DomainRule struct {
	Domain     string `json:"domain"`
	Proxy      string `json:"proxy"`
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	Priority   int    `json:"priority"`
	Order      int    `json:"order"`
	Source     string `json:"source"`
}

// ManualIPRule is a user defined network range.
type ManualIPRule struct {
	Start      uint32 `json:"start"`
	End        uint32 `json:"end"`
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	Proxy      string `json:"proxy"`
	Source     string `json:"source"`
	Value      string `json:"value"`
}

// ManualDomainRule is a user defined domain.
type ManualDomainRule struct {
	Domain     string `json:"domain"`
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	Proxy      string `json:"proxy"`
	Source     string `json:"source"`
}

// Rules is the complete routing table.
type Rules struct {
	LocalDirect   []IPRange          `json:"localDirect"`
	ManualIP      []ManualIPRule     `json:"manualIp"`
	ManualDomains []ManualDomainRule `json:"manualDomain"`
	Ranges        []RangeRule        `json:"ranges"`
	Domains       []DomainRule       `json:"domains"`
	Upstream      *Upstream          `json:"upstream,omitempty"`
	Fallback      string             `json:"fallback"`
}

// RuleCount summarizes the routing table.
type RuleCount struct {
	Ranges        int    `json:"ranges"`
	Domains       int    `json:"domains"`
	ManualIP      int    `json:"manualIp"`
	ManualDomain  int    `json:"manualDomain"`
	LocalDirect   int    `json:"localDirect"`
	Fallback      string `json:"fallback"`
}

// Resolution is the answer of the route preview.
type Resolution struct {
	Action     string `json:"action"`
	Proxy      string `json:"proxy,omitempty"`
	TargetID   string `json:"targetId,omitempty"`
	TargetName string `json:"targetName,omitempty"`
	Reason     string `json:"reason"`
}

// Overlap describes a conflict between two gateways.
type Overlap struct {
	Pair        string   `json:"pair"`
	Winner      string   `json:"winner"`
	WinnerID    string   `json:"winnerId"`
	OverlapSize uint32   `json:"overlapSize"`
	Examples    []string `json:"examples"`
	Members     []string `json:"members"`
	OverlapText string   `json:"overlapText"`
}

var (
	reIPv4     = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	reHostPart = regexp.MustCompile(`^\d{1,3}$`)
	reRcTag    = regexp.MustCompile(`<Rc\b([^>]*)/?>`)
	reRcType   = regexp.MustCompile(`type\s*=\s*"([^"]*)"`)
	reRcProto  = regexp.MustCompile(`proto\s*=\s*"([^"]*)"`)
	reRcHost   = regexp.MustCompile(`host\s*=\s*"([^"]*)"`)
	reDomain   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)
	reUpstream = regexp.MustCompile(`(?i)^([a-z0-9]+)\s+(.*)$`)
	reHostOnly = regexp.MustCompile(`^[a-z0-9._-]+$`)
	reUpHost   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	reDigits   = regexp.MustCompile(`^\d{1,5}$`)
)

// IPToInt converts a dotted quad into its numeric representation.
func IPToInt(ip string) (uint32, bool) {
	parts := strings.Split(strings.TrimSpace(ip), ".")
	if len(parts) != 4 {
		return 0, false
	}
	value := uint32(0)
	for _, part := range parts {
		if !reHostPart.MatchString(part) {
			return 0, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n > 255 {
			return 0, false
		}
		value = value*256 + uint32(n)
	}
	return value, true
}

// IntToIP converts a numeric IPv4 address into its dotted representation.
func IntToIP(value uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		(value>>24)&0xff, (value>>16)&0xff, (value>>8)&0xff, value&0xff)
}

// ParseCIDR parses an IPv4 network such as "10.0.0.5/8" into its range.
func ParseCIDR(value string) (CIDR, bool) {
	raw := strings.TrimSpace(value)
	ip := raw
	prefix := 32
	if idx := strings.Index(raw, "/"); idx >= 0 {
		ip = raw[:idx]
		prefixText := raw[idx+1:]
		if !reHostPart.MatchString(prefixText) {
			return CIDR{}, false
		}
		parsed, err := strconv.Atoi(prefixText)
		if err != nil || parsed < 0 || parsed > 32 {
			return CIDR{}, false
		}
		prefix = parsed
	}
	if !reIPv4.MatchString(ip) {
		return CIDR{}, false
	}
	value32, ok := IPToInt(ip)
	if !ok {
		return CIDR{}, false
	}
	var mask uint32
	if prefix != 0 {
		mask = ^uint32(0) << (32 - prefix)
	}
	start := value32 & mask
	end := start | ^mask
	return CIDR{Start: start, End: end, Prefix: prefix}, true
}

// ParseHostEntry parses one host specification of a resource list.
func ParseHostEntry(raw string) (HostEntry, bool) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return HostEntry{}, false
	}
	if strings.Contains(host, "~") {
		parts := strings.SplitN(host, "~", 2)
		start, okStart := IPToInt(strings.TrimSpace(parts[0]))
		end, okEnd := IPToInt(strings.TrimSpace(parts[1]))
		if !okStart || !okEnd || end < start {
			return HostEntry{}, false
		}
		return HostEntry{Type: "range", Start: start, End: end}, true
	}
	host = reUpHost.ReplaceAllString(host, "")
	if idx := strings.IndexAny(host, "?#"); idx >= 0 {
		host = host[:idx]
	}
	if cidr, ok := parseHostCIDR(host); ok {
		return HostEntry{Type: "range", Start: cidr.Start, End: cidr.End}, true
	}
	if idx := strings.Index(host, "/"); idx >= 0 {
		host = host[:idx]
	}
	host = strings.ReplaceAll(host, "*", "")
	if strings.HasPrefix(host, "[") {
		return HostEntry{}, false
	}
	if strings.Contains(host, ":") {
		idx := strings.LastIndex(host, ":")
		tail := host[idx+1:]
		if tail != "" && isAllDigits(tail) {
			host = host[:idx]
		}
	}
	host = strings.ToLower(strings.TrimLeft(strings.TrimSpace(host), "."))
	if host == "" {
		return HostEntry{}, false
	}
	if ip, ok := IPToInt(host); ok {
		return HostEntry{Type: "range", Start: ip, End: ip}, true
	}
	if reDomain.MatchString(host) {
		return HostEntry{Type: "domain", Domain: host}, true
	}
	return HostEntry{}, false
}

// parseHostCIDR parses the "a.b.c.d/nn" form, optionally followed by a suffix.
func parseHostCIDR(host string) (CIDR, bool) {
	idx := strings.Index(host, "/")
	if idx < 0 {
		return CIDR{}, false
	}
	prefix := host[:idx]
	rest := host[idx+1:]
	cut := strings.Index(rest, "/")
	if cut >= 0 {
		rest = rest[:cut]
	}
	cidr, ok := ParseCIDR(prefix + "/" + rest)
	return cidr, ok
}

// ParseRCXML extracts the network ranges and domains of a resource list.
func ParseRCXML(xml string) ResourceSet {
	ranges := map[string]IPRange{}
	domains := map[string]bool{}
	for _, match := range reRcTag.FindAllStringSubmatch(xml, -1) {
		text := match[1]
		typ := attrValue(reRcType, text)
		proto := attrValue(reRcProto, text)
		if typ != "1" && typ != "2" {
			continue
		}
		if proto != "0" && proto != "-1" {
			continue
		}
		for _, rawHost := range strings.Split(attrValue(reRcHost, text), ";") {
			entry, ok := ParseHostEntry(rawHost)
			if !ok {
				continue
			}
			if entry.Type == "range" {
				key := fmt.Sprintf("%d-%d", entry.Start, entry.End)
				ranges[key] = IPRange{Start: entry.Start, End: entry.End}
			} else {
				domains[entry.Domain] = true
			}
		}
	}
	out := ResourceSet{Ranges: []IPRange{}, Domains: []string{}}
	keys := make([]string, 0, len(ranges))
	for key := range ranges {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := ranges[keys[i]], ranges[keys[j]]
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.End < b.End
	})
	for _, key := range keys {
		out.Ranges = append(out.Ranges, ranges[key])
	}
	for domain := range domains {
		out.Domains = append(out.Domains, domain)
	}
	sort.Strings(out.Domains)
	return out
}

// attrValue extracts a double quoted attribute from a raw tag body.
func attrValue(re *regexp.Regexp, text string) string {
	match := re.FindStringSubmatch(text)
	if len(match) < 2 {
		return ""
	}
	return match[1]
}

// NormalizeLocalSubnets converts CIDR strings into ranges.
func NormalizeLocalSubnets(subnets []string) []IPRange {
	out := []IPRange{}
	for _, value := range subnets {
		if cidr, ok := ParseCIDR(value); ok {
			out = append(out, IPRange{Start: cidr.Start, End: cidr.End})
		}
	}
	return out
}

// ProxyFor renders the PAC proxy clause of an instance.
func ProxyFor(inst InstanceSpec, proxyType string) string {
	if proxyType == "socks5" {
		return fmt.Sprintf("SOCKS5 127.0.0.1:%d", inst.SocksPort)
	}
	return fmt.Sprintf("PROXY 127.0.0.1:%d", inst.HTTPPort)
}

// NormalizeUpstream parses the upstream proxy setting.
func NormalizeUpstream(raw string) (Upstream, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return Upstream{}, false
	}
	kind := "PROXY"
	if match := reUpstream.FindStringSubmatch(value); match != nil {
		name := strings.ToUpper(match[1])
		if name != "PROXY" && name != "SOCKS5" {
			return Upstream{}, false
		}
		kind = name
		value = strings.TrimSpace(match[2])
	}
	value = strings.TrimSpace(strings.TrimRight(value, ";"))
	if value == "" || strings.EqualFold(value, "direct") {
		return Upstream{}, false
	}
	host := ""
	port := 0
	if reDigits.MatchString(value) {
		host = "127.0.0.1"
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return Upstream{}, false
		}
		port = parsed
	} else {
		idx := strings.LastIndex(value, ":")
		if idx <= 0 {
			return Upstream{}, false
		}
		host = strings.ToLower(strings.TrimSpace(value[:idx]))
		parsed, err := strconv.Atoi(value[idx+1:])
		if err != nil {
			return Upstream{}, false
		}
		port = parsed
	}
	if !reHostOnly.MatchString(host) {
		return Upstream{}, false
	}
	if host == "0.0.0.0" || host == "::" {
		return Upstream{}, false
	}
	if port < 1 || port > 65535 {
		return Upstream{}, false
	}
	return Upstream{
		Kind:   kind,
		Host:   host,
		Port:   port,
		Clause: fmt.Sprintf("%s %s:%d; DIRECT", kind, host, port),
	}, true
}

// BuildRules computes the routing table.
func BuildRules(in BuildInput) Rules {
	resolved, hasUpstream := NormalizeUpstream(in.Upstream)

	byID := make(map[string]int, len(in.Instances))
	for index, inst := range in.Instances {
		byID[inst.ID] = index
	}
	isActive := func(inst InstanceSpec) bool {
		if !inst.Enabled {
			return false
		}
		return !in.RunningOnly || inst.Running
	}

	localDirect := []IPRange{
		{Start: 0x7f000000, End: 0x7fffffff},
		{Start: 0xa9fe0000, End: 0xa9feffff},
	}
	localDirect = append(localDirect, NormalizeLocalSubnets(in.LocalSubnets)...)
	localDirect = append(localDirect, NormalizeLocalSubnets(in.ExtraDirect)...)
	sort.Slice(localDirect, func(i, j int) bool {
		if localDirect[i].Start != localDirect[j].Start {
			return localDirect[i].Start < localDirect[j].Start
		}
		return localDirect[i].End < localDirect[j].End
	})

	manualIP := []ManualIPRule{}
	manualDomains := []ManualDomainRule{}
	for _, rule := range in.ManualRules {
		target := Target{}
		if rule.TargetID == "DIRECT" {
			target = Target{TargetID: "DIRECT", TargetName: "直连", Proxy: "DIRECT"}
		} else {
			index, ok := byID[rule.TargetID]
			if !ok {
				continue
			}
			inst := in.Instances[index]
			if !isActive(inst) {
				continue
			}
			target = Target{
				TargetID:   inst.ID,
				TargetName: inst.Name,
				Proxy:      ProxyFor(inst, rule.ProxyType),
			}
		}
		if rule.Kind == "domain" {
			domain := strings.TrimLeft(strings.ToLower(strings.TrimSpace(rule.Value)), ".")
			if domain != "" {
				manualDomains = append(manualDomains, ManualDomainRule{
					Domain:     domain,
					TargetID:   target.TargetID,
					TargetName: target.TargetName,
					Proxy:      target.Proxy,
					Source:     "manual",
				})
			}
			continue
		}
		if cidr, ok := ParseCIDR(rule.Value); ok {
			manualIP = append(manualIP, ManualIPRule{
				Start:      cidr.Start,
				End:        cidr.End,
				TargetID:   target.TargetID,
				TargetName: target.TargetName,
				Proxy:      target.Proxy,
				Source:     "manual",
				Value:      rule.Value,
			})
		}
	}

	ranges := []RangeRule{}
	domains := []DomainRule{}
	for index, inst := range in.Instances {
		if !isActive(inst) {
			continue
		}
		res, ok := in.Resources[inst.ID]
		if !ok {
			continue
		}
		for _, item := range res.Ranges {
			ranges = append(ranges, RangeRule{
				Start:      item.Start,
				End:        item.End,
				Size:       item.End - item.Start + 1,
				Proxy:      ProxyFor(inst, "http"),
				TargetID:   inst.ID,
				TargetName: inst.Name,
				Priority:   inst.Priority,
				Order:      index,
				Source:     "auto",
			})
		}
		for _, domain := range res.Domains {
			domains = append(domains, DomainRule{
				Domain:     domain,
				Proxy:      ProxyFor(inst, "http"),
				TargetID:   inst.ID,
				TargetName: inst.Name,
				Priority:   inst.Priority,
				Order:      index,
				Source:     "auto",
			})
		}
	}
	sort.SliceStable(ranges, func(i, j int) bool {
		a, b := ranges[i], ranges[j]
		if a.Size != b.Size {
			return a.Size < b.Size
		}
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Order != b.Order {
			return a.Order < b.Order
		}
		return a.Start < b.Start
	})
	sort.SliceStable(domains, func(i, j int) bool {
		a, b := domains[i], domains[j]
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Order != b.Order {
			return a.Order < b.Order
		}
		return localeCompare(a.Domain, b.Domain) < 0
	})

	rules := Rules{
		LocalDirect:   localDirect,
		ManualIP:      manualIP,
		ManualDomains: manualDomains,
		Ranges:        ranges,
		Domains:       domains,
	}
	if hasUpstream {
		rules.Upstream = &resolved
		rules.Fallback = resolved.Clause
	} else {
		rules.Fallback = "DIRECT"
	}
	return rules
}

// localeCompare approximates the JavaScript String.prototype.localeCompare for
// ASCII host names: the primary comparison ignores case, the tie break prefers
// upper case letters.
func localeCompare(a, b string) int {
	la, lb := strings.ToLower(a), strings.ToLower(b)
	if la != lb {
		if la < lb {
			return -1
		}
		return 1
	}
	if a == b {
		return 0
	}
	if a < b {
		return -1
	}
	return 1
}

// DomainMatches reports whether host is the domain itself or a subdomain.
func DomainMatches(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// ResolveHost explains where the traffic of a host would be routed.
func ResolveHost(host string, rules Rules) Resolution {
	name := strings.ToLower(strings.TrimSpace(host))
	if name == "" {
		return Resolution{Action: "DIRECT", Reason: "空主机名"}
	}
	if ip, ok := IPToInt(name); ok {
		return ResolveIP(ip, rules)
	}
	for _, rule := range rules.ManualDomains {
		if DomainMatches(name, rule.Domain) {
			action := "PROXY"
			if rule.Proxy == "DIRECT" {
				action = "DIRECT"
			}
			return Resolution{
				Action:     action,
				Proxy:      rule.Proxy,
				TargetID:   rule.TargetID,
				TargetName: rule.TargetName,
				Reason:     "手动规则",
			}
		}
	}
	for _, rule := range rules.Domains {
		if DomainMatches(name, rule.Domain) {
			return Resolution{
				Action:     "PROXY",
				Proxy:      rule.Proxy,
				TargetID:   rule.TargetID,
				TargetName: rule.TargetName,
				Reason:     "资源域名",
			}
		}
	}
	return upstreamResult(rules)
}

// ResolveIP explains where the traffic of an IPv4 address would be routed.
func ResolveIP(ip uint32, rules Rules) Resolution {
	for _, item := range rules.LocalDirect {
		if ip >= item.Start && ip <= item.End {
			return Resolution{Action: "DIRECT", Reason: "本机直连网段", TargetName: "本机"}
		}
	}
	for _, rule := range rules.ManualIP {
		if ip >= rule.Start && ip <= rule.End {
			action := "PROXY"
			if rule.Proxy == "DIRECT" {
				action = "DIRECT"
			}
			return Resolution{
				Action:     action,
				Proxy:      rule.Proxy,
				TargetID:   rule.TargetID,
				TargetName: rule.TargetName,
				Reason:     "手动规则",
			}
		}
	}
	for _, rule := range rules.Ranges {
		if ip >= rule.Start && ip <= rule.End {
			return Resolution{
				Action:     "PROXY",
				Proxy:      rule.Proxy,
				TargetID:   rule.TargetID,
				TargetName: rule.TargetName,
				Reason:     "资源网段",
			}
		}
	}
	return upstreamResult(rules)
}

// upstreamResult returns the upstream fallback resolution.
func upstreamResult(rules Rules) Resolution {
	if rules.Upstream == nil {
		return Resolution{Action: "DIRECT", Reason: "未命中任何规则"}
	}
	return Resolution{
		Action:     "PROXY",
		Proxy:      fmt.Sprintf("%s %s:%d", rules.Upstream.Kind, rules.Upstream.Host, rules.Upstream.Port),
		TargetID:   "upstream",
		TargetName: "上游代理",
		Reason:     "上游兜底",
	}
}

// ComputeOverlaps reports the network ranges claimed by more than one gateway.
func ComputeOverlaps(rules Rules, limit int) []Overlap {
	if limit <= 0 {
		limit = 200
	}
	ranges := make([]RangeRule, 0, len(rules.Ranges))
	for _, rule := range rules.Ranges {
		if rule.Size > 0 {
			ranges = append(ranges, rule)
		}
	}
	type group struct {
		item Overlap
	}
	groups := map[string]*group{}
	order := []string{}
	limitIdx := 400
	if len(ranges) < limitIdx {
		limitIdx = len(ranges)
	}
	for i := 0; i < limitIdx; i++ {
		for j := i + 1; j < limitIdx; j++ {
			a, b := ranges[i], ranges[j]
			if a.TargetID == b.TargetID {
				continue
			}
			start := a.Start
			if b.Start > start {
				start = b.Start
			}
			end := a.End
			if b.End < end {
				end = b.End
			}
			if start > end {
				continue
			}
			mid := start + (end-start)/2
			winner := ResolveIP(mid, rules)
			names := []string{a.TargetName, b.TargetName}
			sort.Strings(names)
			pair := names[0] + " ⨯ " + names[1]
			winnerName := winner.TargetName
			if winnerName == "" {
				winnerName = "DIRECT"
			}
			key := pair + "→" + winnerName
			g, ok := groups[key]
			if !ok {
				winnerID := winner.TargetID
				if winnerID == "" {
					winnerID = "DIRECT"
				}
				g = &group{item: Overlap{
					Pair:        pair,
					Winner:      winnerName,
					WinnerID:    winnerID,
					OverlapSize: 0,
					Examples:    []string{},
					Members:     []string{a.TargetName, b.TargetName},
				}}
				groups[key] = g
				order = append(order, key)
			}
			g.item.OverlapSize += end - start + 1
			if len(g.item.Examples) < 3 {
				g.item.Examples = append(g.item.Examples, fmt.Sprintf("%s - %s", IntToIP(start), IntToIP(end)))
			}
		}
	}
	out := make([]Overlap, 0, len(order))
	for _, key := range order {
		out = append(out, groups[key].item)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].OverlapSize > out[j].OverlapSize })
	if len(out) > limit {
		out = out[:limit]
	}
	for i := range out {
		out[i].OverlapText = FormatSize(out[i].OverlapSize)
	}
	return out
}

// FormatSize renders a number of addresses in a human readable way.
func FormatSize(size uint32) string {
	switch {
	case size >= 16777216:
		return fmt.Sprintf("%.1f 个 /8", float64(size)/16777216)
	case size >= 65536:
		return fmt.Sprintf("%.1f 个 /16", float64(size)/65536)
	case size >= 256:
		return fmt.Sprintf("%.1f 个 /24", float64(size)/256)
	default:
		return fmt.Sprintf("%d 个地址", size)
	}
}

// jsQuote renders a string as a JavaScript string literal.
func jsQuote(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				b.WriteString(fmt.Sprintf(`\u%04x`, r))
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// GeneratePAC renders the routing table as a PAC script.
func GeneratePAC(rules Rules) string {
	lines := []string{}
	lines = append(lines, "// VPN Hub generated PAC")
	lines = append(lines, "var LD = [")
	lines = append(lines, joinPAC(rules.LocalDirect, func(item IPRange) string {
		return fmt.Sprintf("  [%d, %d]", item.Start, item.End)
	}))
	lines = append(lines, "];")
	lines = append(lines, "var MD = [")
	lines = append(lines, joinPAC(rules.ManualDomains, func(rule ManualDomainRule) string {
		return fmt.Sprintf("  [%s, %s]", jsQuote(rule.Domain), jsQuote(rule.Proxy))
	}))
	lines = append(lines, "];")
	lines = append(lines, "var MI = [")
	lines = append(lines, joinPAC(rules.ManualIP, func(rule ManualIPRule) string {
		return fmt.Sprintf("  [%d, %d, %s]", rule.Start, rule.End, jsQuote(rule.Proxy))
	}))
	lines = append(lines, "];")
	lines = append(lines, "var R = [")
	lines = append(lines, joinPAC(rules.Ranges, func(rule RangeRule) string {
		return fmt.Sprintf("  [%d, %d, %s]", rule.Start, rule.End, jsQuote(rule.Proxy))
	}))
	lines = append(lines, "];")
	lines = append(lines, "var D = [")
	lines = append(lines, joinPAC(rules.Domains, func(rule DomainRule) string {
		return fmt.Sprintf("  [%s, %s]", jsQuote(rule.Domain), jsQuote(rule.Proxy))
	}))
	lines = append(lines, "];")
	lines = append(lines, fmt.Sprintf("var FB = %s;", jsQuote(rules.Fallback)))
	lines = append(lines, `
function domainIs(host, domain) {
  return host === domain || host.lastIndexOf(domain, host.length - domain.length) !== -1;
}
function ip2int(ip) {
  var p = ip.split('.');
  return ((+p[0]) * 16777216 + (+p[1]) * 65536 + (+p[2]) * 256 + (+p[3])) >>> 0;
}
function inRange(v, start, end) {
  return v >= start && v <= end;
}
function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  var i;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    var v = ip2int(host);
    for (i = 0; i < LD.length; i++) if (inRange(v, LD[i][0], LD[i][1])) return "DIRECT";
    for (i = 0; i < MI.length; i++) if (inRange(v, MI[i][0], MI[i][1])) return MI[i][2];
    for (i = 0; i < R.length; i++) if (inRange(v, R[i][0], R[i][1])) return R[i][2];
  } else {
    for (i = 0; i < MD.length; i++) if (domainIs(host, MD[i][0])) return MD[i][1];
    for (i = 0; i < D.length; i++) if (domainIs(host, D[i][0])) return D[i][1];
  }
  return FB;
}
`)
	return strings.Join(lines, "\n")
}

// joinPAC renders the entries of one PAC array.
func joinPAC[T any](items []T, render func(T) string) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, render(item))
	}
	return strings.Join(parts, ",\n")
}

// PACRuleCount summarizes the routing table.
func PACRuleCount(rules Rules) RuleCount {
	fallback := rules.Fallback
	if fallback == "" {
		fallback = "DIRECT"
	}
	return RuleCount{
		Ranges:       len(rules.Ranges),
		Domains:      len(rules.Domains),
		ManualIP:     len(rules.ManualIP),
		ManualDomain: len(rules.ManualDomains),
		LocalDirect:  len(rules.LocalDirect),
		Fallback:     fallback,
	}
}

// isAllDigits reports whether s consists of decimal digits only.
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
