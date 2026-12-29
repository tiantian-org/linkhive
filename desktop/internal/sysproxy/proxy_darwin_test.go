//go:build darwin

package sysproxy

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeMacNet struct {
	mu       sync.Mutex
	services map[string]map[string]string
	pacOn    map[string]bool
	routes   map[string]string
}

func newFakeMacNet() *fakeMacNet {
	return &fakeMacNet{
		services: map[string]map[string]string{
			"Wi-Fi": {
				"-getautoproxyurl":       "Enabled: Yes\nURL: http://corp.example/pac\n",
				"-getwebproxy":           "Enabled: Yes\nServer: 127.0.0.1\nPort: 8080\n",
				"-getsecurewebproxy":     "Enabled: No\nServer: \nPort: 0\n",
				"-getsocksfirewallproxy": "Enabled: No\nServer: \nPort: 0\n",
			},
			"Ethernet": {
				"-getautoproxyurl":       "Enabled: No\nURL: \n",
				"-getwebproxy":           "Enabled: No\nServer: \nPort: 0\n",
				"-getsecurewebproxy":     "Enabled: No\nServer: \nPort: 0\n",
				"-getsocksfirewallproxy": "Enabled: No\nServer: \nPort: 0\n",
			},
		},
		pacOn: map[string]bool{"Wi-Fi": true},
		routes: map[string]string{
			"Wi-Fi":    "http://corp.example/pac",
			"Ethernet": "",
		},
	}
}

func (f *fakeMacNet) exec(name string, args []string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasSuffix(name, "scutil") {
		var b strings.Builder
		b.WriteString("<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n")
		pacURL := f.routes["Wi-Fi"]
		enabled := 0
		if f.pacOn["Wi-Fi"] {
			enabled = 1
		}
		if pacURL != "" {
			fmt.Fprintf(&b, "  ProxyAutoConfigURLString : %s\n", pacURL)
		}
		fmt.Fprintf(&b, "  ProxyAutoConfigEnable : %d\n", enabled)
		if f.routes["HTTPProxy"] != "" {
			fmt.Fprintf(&b, "  HTTPProxy : %s\n  HTTPPort : %s\n", f.routes["HTTPProxy"], f.routes["HTTPPort"])
		}
		b.WriteString("}\n")
		return b.String(), nil
	}
	if len(args) == 0 {
		return "", fmt.Errorf("empty args")
	}
	switch args[0] {
	case "-listallnetworkservices":
		return "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nEthernet\n*Disabled Service\n", nil
	case "-getautoproxyurl", "-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy":
		svc, ok := f.services[args[1]]
		if !ok {
			return "", fmt.Errorf("service %s not found", args[1])
		}
		return svc[args[0]], nil
	case "-setautoproxyurl":
		svc := args[1]
		f.routes[svc] = args[2]
		s := f.services[svc]["-getautoproxyurl"]
		lines := strings.Split(s, "\n")
		out := []string{}
		for _, l := range lines {
			if strings.HasPrefix(l, "URL:") {
				out = append(out, "URL: "+args[2])
			} else {
				out = append(out, l)
			}
		}
		f.services[svc]["-getautoproxyurl"] = strings.Join(out, "\n")
		return "", nil
	case "-setautoproxystate":
		on := args[2] == "on"
		f.pacOn[args[1]] = on
		s := f.services[args[1]]["-getautoproxyurl"]
		val := "No"
		if on {
			val = "Yes"
		}
		lines := strings.Split(s, "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "Enabled:") {
				lines[i] = "Enabled: " + val
			}
		}
		f.services[args[1]]["-getautoproxyurl"] = strings.Join(lines, "\n")
		return "", nil
	case "-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate":
		return "", nil
	}
	return "", nil
}

func newTestMacProxy(t *testing.T) (*macProxy, *fakeMacNet) {
	t.Helper()
	net := newFakeMacNet()
	dir := t.TempDir()
	p := &macProxy{
		dir:  dir,
		file: dir + "/proxy-backup.json",
		run: func(name string, args []string, _ time.Duration) (string, error) {
			return net.exec(name, args)
		},
	}
	return p, net
}

func TestParseScutilProxyAndServiceParsers(t *testing.T) {
	dict := ParseScutilProxy("<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://127.0.0.1:18080/routes.pac\n  ExceptionsList : <array> {\n    0 : 192.168.0.0/16\n  }\n}\n")
	if dict["ProxyAutoConfigEnable"] != "1" || dict["ProxyAutoConfigURLString"] != "http://127.0.0.1:18080/routes.pac" {
		t.Fatalf("dict = %v", dict)
	}
	if _, ok := dict["0"]; ok {
		t.Fatalf("nested array key leaked: %v", dict)
	}
	services := ParseEnabledServices("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*USB 10/100/1000 LAN\nThunderbolt Bridge\n")
	if len(services) != 2 || services[0] != "Wi-Fi" || services[1] != "Thunderbolt Bridge" {
		t.Fatalf("services = %v", services)
	}
	if v, ok := parseEnabled("Enabled: Yes\nURL: x\n"); !ok || !v {
		t.Fatal("parseEnabled Yes failed")
	}
	if got := parseAutoProxyURL("Enabled: Yes\nURL: http://a.b/c.pac \n"); got != "http://a.b/c.pac" {
		t.Fatalf("parseAutoProxyURL = %q", got)
	}
}

func TestMacProxyEnableUpdateRestoreCycle(t *testing.T) {
	p, net := newTestMacProxy(t)
	res, err := p.Enable("http://127.0.0.1:18080/routes.pac")
	if err != nil {
		t.Fatal(err)
	}
	if res["foreign"] != true || res["previous"] != "http://corp.example/pac" {
		t.Fatalf("enable result = %v", res)
	}
	backup, ok := p.ReadBackup()
	if !ok || backup.Ours != "http://127.0.0.1:18080/routes.pac" {
		t.Fatalf("ReadBackup = %+v, %v", backup, ok)
	}
	st, err := p.State()
	if err != nil || !st.Ours || !st.Active || !st.BackupExists {
		t.Fatalf("state = %+v, err=%v", st, err)
	}

	// Re-enable and update must not clobber the saved corporate original.
	if _, err := p.Enable("http://127.0.0.1:18080/routes.pac"); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.UpdateURL("http://127.0.0.1:18081/routes.pac"); err != nil || !ok {
		t.Fatalf("UpdateURL = %v, %v", ok, err)
	}
	if net.routes["Wi-Fi"] != "http://127.0.0.1:18081/routes.pac" || net.pacOn["Wi-Fi"] != true {
		t.Fatalf("fake net after update: %v %v", net.routes, net.pacOn)
	}

	res, err = p.Restore([]string{"http://127.0.0.1:"})
	if err != nil || res["restored"] != true {
		t.Fatalf("Restore = %v, %v", res, err)
	}
	if net.routes["Wi-Fi"] != "http://corp.example/pac" || !net.pacOn["Wi-Fi"] {
		t.Fatalf("Wi-Fi not restored: routes=%v pacOn=%v", net.routes, net.pacOn)
	}
	if net.pacOn["Ethernet"] || net.routes["Ethernet"] != "" {
		t.Fatalf("Ethernet not restored: routes=%v pacOn=%v", net.routes, net.pacOn)
	}
	if _, ok := p.ReadBackup(); ok {
		t.Fatal("backup should be removed after restore")
	}
}

func TestMacProxyRestoreSkipsForeignAndWatchdog(t *testing.T) {
	p, net := newTestMacProxy(t)
	if _, err := p.Enable("http://127.0.0.1:18080/routes.pac"); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{"http://127.0.0.1:18080/", "http://127.0.0.1:18081/"}

	// Healthy state: watchdog reports no change.
	check, err := p.WatchdogCheck()
	if err != nil || check["changed"] != false {
		t.Fatalf("healthy check = %v, %v", check, err)
	}

	// User turns PAC switch off: watchdog sees changed=true even with same URL.
	net.pacOn["Wi-Fi"] = false
	check, _ = p.WatchdogCheck()
	if check["changed"] != true || check["foreign"] != false {
		t.Fatalf("disabled switch check = %v", check)
	}
	if d := WatchDecision(InitialWatchState(), check, WatchOptions{Protect: true}); d.Action != "none" {
		t.Fatalf("first switch-off should not immediately fix: %+v", d)
	}
	net.pacOn["Wi-Fi"] = true

	// Foreign tool (e.g. Clash on another port) replaces PAC URL.
	net.routes["Wi-Fi"] = "http://10.0.0.5:7897/clash.pac"
	check, _ = p.WatchdogCheck()
	d := WatchDecision(InitialWatchState(), check, WatchOptions{Protect: true})
	if d.Action != "notify-foreign" {
		t.Fatalf("foreign PAC decision = %+v", d)
	}

	res, err := p.Restore(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	if res["skipped"] != true || res["foreign"] != "http://10.0.0.5:7897/clash.pac" {
		t.Fatalf("foreign Restore = %v", res)
	}
	if net.routes["Wi-Fi"] != "http://10.0.0.5:7897/clash.pac" {
		t.Fatalf("foreign PAC was overwritten: %v", net.routes)
	}
	if _, ok := p.ReadBackup(); ok {
		t.Fatal("backup should be dropped when foreign proxy owns PAC")
	}
}
