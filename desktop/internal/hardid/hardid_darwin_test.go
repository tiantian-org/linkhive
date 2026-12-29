//go:build darwin

package hardid

import (
	"errors"
	"net"
	"testing"
)

func TestParseRouteInterface(t *testing.T) {
	out := "   route to: default\ndestination: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY>\n"
	if got := parseRouteInterface(out); got != "en0" {
		t.Fatalf("parseRouteInterface = %q", got)
	}
	if got := parseRouteInterface("no route to host"); got != "" {
		t.Fatalf("expected empty interface, got %q", got)
	}
}

func TestReadDefaultRouteMACUsesRouteInterface(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	target := ""
	for _, item := range interfaces {
		if item.Flags&net.FlagLoopback == 0 && len(item.HardwareAddr) == 6 {
			target = item.Name
			break
		}
	}
	if target == "" {
		t.Skip("no non-loopback interface with MAC available")
	}
	runner := func(name string, args []string) (string, error) {
		if name == "/sbin/route" {
			return "destination: default\ninterface: " + target + "\n", nil
		}
		return "", errors.New("unexpected command: " + name)
	}
	mac, raw, ok := readDefaultRouteMAC(runner)
	if !ok || mac == "" || len(raw) != 6 {
		t.Fatalf("readDefaultRouteMAC = %q, %x, %v", mac, raw, ok)
	}

	// Fallback when route fails must still find a physical MAC.
	failing := func(name string, args []string) (string, error) {
		return "", errors.New("route unavailable")
	}
	mac2, _, ok2 := readDefaultRouteMAC(failing)
	if !ok2 || mac2 == "" {
		t.Fatalf("fallback MAC failed: %q %v", mac2, ok2)
	}
}
