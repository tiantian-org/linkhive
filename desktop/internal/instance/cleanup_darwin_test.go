//go:build darwin

package instance

import (
	"reflect"
	"testing"
)

func TestLeftoverDarwinPIDsFiltersExactMarker(t *testing.T) {
	dir := "/Users/test/Library/Application Support/VPN Hub"
	ps := `    1 /sbin/launchd
  501 /Applications/VPN Hub.app/Contents/Resources/bin/linkhive -c /Users/test/Library/Application Support/VPN Hub/generated/gw1.toml
  502 /Applications/VPN Hub.app/Contents/Resources/bin/linkhive -c /Users/other/generated/gw1.toml
  503 /usr/local/bin/other-tool -c /Users/test/Library/Application Support/VPN Hub/generated/gw1.toml
  504 VPNHub /Users/test/Library/Application Support/VPN Hub/generated
  999 /usr/local/bin/linkhive -c /Users/test/Library/Application Support/VPN Hub/generated/gw9.toml
`
	got := leftoverDarwinPIDs(ps, dir, 999)
	want := []int{501}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("leftoverDarwinPIDs = %v, want %v", got, want)
	}
}
