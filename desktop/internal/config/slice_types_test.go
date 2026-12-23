package config

import (
	"reflect"
	"testing"

	"github.com/tiantian-org/linkhive/desktop/internal/secret"
)

func TestSaveInstancePreservesGoStringSlices(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir, secret.NewWithDataDir(dir))
	if _, err := store.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}

	routes := []string{"10.40.10.0/24", "10.41.0.0/16"}
	forwards := []Forward{{Type: "tcp", LocalPort: 18080, Remote: " 10.0.0.8:80 "}}
	saved, err := store.SaveInstance(map[string]any{
		"name":        "slice-test",
		"server":      "vpn.example.com",
		"extraRoutes": routes,
		"forwards":    forwards,
	})
	if err != nil {
		t.Fatalf("save instance: %v", err)
	}
	if !reflect.DeepEqual(saved.ExtraRoutes, routes) {
		t.Fatalf("saved ExtraRoutes = %v, want %v", saved.ExtraRoutes, routes)
	}

	store.UpdateSettings(map[string]any{"extraDirect": []string{"10.0.0.0/8", "192.168.0.0/16"}})

	reloaded := NewStore(dir, secret.NewWithDataDir(dir))
	if _, err := reloaded.Load(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	inst := reloaded.FindInstance(saved.ID)
	if inst == nil {
		t.Fatal("reloaded instance missing")
	}
	if !reflect.DeepEqual(inst.ExtraRoutes, routes) {
		t.Fatalf("reloaded ExtraRoutes = %v, want %v", inst.ExtraRoutes, routes)
	}
	wantForwards := []Forward{{Type: "tcp", LocalPort: 18080, Remote: "10.0.0.8:80"}}
	if !reflect.DeepEqual(inst.Forwards, wantForwards) {
		t.Fatalf("reloaded Forwards = %v, want %v", inst.Forwards, wantForwards)
	}
	if !reflect.DeepEqual(reloaded.Settings().ExtraDirect, []string{"10.0.0.0/8", "192.168.0.0/16"}) {
		t.Fatalf("reloaded ExtraDirect = %v", reloaded.Settings().ExtraDirect)
	}
}

func TestNormalizeInstanceAcceptsGoSlices(t *testing.T) {
	inst := NormalizeInstance(map[string]any{
		"extraRoutes": []string{"10.40.10.0/24"},
		"forwards":    []Forward{{Type: "udp", LocalPort: 5353, Remote: "10.1.1.1:53"}},
	})
	if !reflect.DeepEqual(inst.ExtraRoutes, []string{"10.40.10.0/24"}) {
		t.Fatalf("NormalizeInstance ExtraRoutes = %v", inst.ExtraRoutes)
	}
	if len(inst.Forwards) != 1 || inst.Forwards[0].Type != "udp" {
		t.Fatalf("NormalizeInstance Forwards = %v", inst.Forwards)
	}
}
