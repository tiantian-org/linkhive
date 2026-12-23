package routing

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"testing"
)

// runPACInNode executes a PAC script in Node.js and returns FindProxyForURL for
// each host, so PAC syntax or runtime errors are caught by a real JS engine.
func runPACInNode(t *testing.T, pac string, hosts []string) ([]string, error) {
	t.Helper()
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	payload, err := json.Marshal(hosts)
	if err != nil {
		return nil, err
	}
	driver := pac + "\n" +
		"const hosts = JSON.parse(process.argv[1]);\n" +
		"const out = hosts.map(h => FindProxyForURL('http://' + h + '/', h));\n" +
		"process.stdout.write(JSON.stringify(out));\n"
	cmd := exec.Command(nodePath, "-e", driver, string(payload))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Logf("node stderr: %s", stderr.String())
		return nil, err
	}
	var results []string
	if err := json.Unmarshal(stdout, &results); err != nil {
		return nil, err
	}
	return results, nil
}

func TestGeneratedPACRunsInRealJavaScriptEngine(t *testing.T) {
	localCIDR, ok := ParseCIDR("192.168.0.0/16")
	if !ok {
		t.Fatal("parse local cidr failed")
	}
	manualIPCIDR, _ := ParseCIDR("10.20.0.0/16")
	rangeCIDR, _ := ParseCIDR("10.30.0.0/24")

	rules := Rules{
		LocalDirect: []IPRange{{Start: localCIDR.Start, End: localCIDR.End}},
		ManualIP: []ManualIPRule{{
			Start: manualIPCIDR.Start, End: manualIPCIDR.End, Proxy: "PROXY 127.0.0.1:7897; DIRECT",
		}},
		ManualDomains: []ManualDomainRule{{
			Domain: "corp.internal", Proxy: "SOCKS5 127.0.0.1:11080; DIRECT",
		}},
		Ranges: []RangeRule{{
			Start: rangeCIDR.Start, End: rangeCIDR.End, Size: rangeCIDR.End - rangeCIDR.Start + 1,
			Proxy: "SOCKS5 127.0.0.1:11081; DIRECT",
		}},
		Domains: []DomainRule{{
			Domain: "example.com", Proxy: "SOCKS5 127.0.0.1:11082; DIRECT",
		}},
		Fallback: "DIRECT",
	}
	pac := GeneratePAC(rules)

	hosts := []string{
		"192.168.1.50",
		"10.20.1.2",
		"10.30.0.15",
		"10.99.0.1",
		"corp.internal",
		"sub.corp.internal",
		"App.Example.COM",
		"notexample.com",
		"www.other.org",
	}
	nodeResults, err := runPACInNode(t, pac, hosts)
	if err != nil {
		t.Fatalf("executing PAC in Node failed: %v", err)
	}
	if len(nodeResults) != len(hosts) {
		t.Fatalf("node returned %d results for %d hosts", len(nodeResults), len(hosts))
	}
	for i, host := range hosts {
		want := evalPAC(t, pac, host)
		if nodeResults[i] != want {
			t.Errorf("host %s: node FindProxyForURL = %q, evalPAC = %q", host, nodeResults[i], want)
		}
	}

	if _, err := runPACInNode(t, "var broken = [", []string{"example.com"}); err == nil {
		t.Fatal("runPACInNode must report a syntax error for invalid JavaScript")
	}
}
