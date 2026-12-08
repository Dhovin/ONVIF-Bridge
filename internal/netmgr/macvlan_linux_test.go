//go:build linux

package netmgr

import (
	"net"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
)

// TestMacvlanSourceRouting needs NET_ADMIN in a throwaway network namespace, e.g.:
//
//	ONVIF_NETNS_TEST=1 unshare -rn go test ./internal/netmgr -run SourceRouting
func TestMacvlanSourceRouting(t *testing.T) {
	if os.Getenv("ONVIF_NETNS_TEST") != "1" {
		t.Skip("set ONVIF_NETNS_TEST=1 and run inside `unshare -rn` (modifies network config)")
	}
	lo, _ := netlink.LinkByName("lo")
	_ = netlink.LinkSetUp(lo)

	// A veth end stands in for the host NIC (eth0) the macvlan hangs off.
	parent := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "pdummy0"}, PeerName: "ppeer0"}
	if err := netlink.LinkAdd(parent); err != nil {
		t.Skipf("kernel cannot create test interfaces here: %v", err)
	}
	if peer, err := netlink.LinkByName("ppeer0"); err == nil {
		_ = netlink.LinkSetUp(peer)
	}
	pa, _ := netlink.ParseAddr("192.168.77.78/24")
	if err := netlink.AddrAdd(parent, pa); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(parent); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: parent.Attrs().Index, Gw: net.ParseIP("192.168.77.1")}); err != nil {
		t.Fatalf("default route: %v", err)
	}

	warnings, err := ensureMacvlanInterface("pdummy0", "ov_test", "192.168.77.187", "02:00:00:00:01:87")
	if err != nil {
		t.Fatalf("ensureMacvlanInterface: %v", err)
	}
	t.Logf("warnings: %v", warnings)

	ip := net.ParseIP("192.168.77.187").To4()
	table := SourceRouteTable(ip)
	if table != 10000+77*256+187 {
		t.Fatalf("unexpected table %d", table)
	}
	if !hasRule(t, ip, table) {
		t.Fatalf("missing rule from %s lookup %d", ip, table)
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	mv, _ := netlink.LinkByName("ov_test")
	var subnetOK, defaultOK bool
	for _, r := range routes {
		if r.LinkIndex != mv.Attrs().Index {
			t.Fatalf("route %v not via the macvlan", r)
		}
		if r.Dst != nil && r.Dst.String() == "192.168.77.0/24" && r.Src.Equal(ip) {
			subnetOK = true
		}
		if r.Gw != nil && r.Gw.Equal(net.ParseIP("192.168.77.1")) {
			defaultOK = true
		}
	}
	if !subnetOK || !defaultOK {
		t.Fatalf("table %d routes incomplete: %+v", table, routes)
	}

	// The kernel must now pick the macvlan for traffic sourced from the camera IP.
	got, err := netlink.RouteGetWithOptions(net.ParseIP("192.168.77.9"), &netlink.RouteGetOptions{SrcAddr: ip})
	if err != nil || len(got) == 0 || got[0].LinkIndex != mv.Attrs().Index {
		t.Fatalf("route lookup from %s does not use ov_test: %+v %v", ip, got, err)
	}

	// Recreating the interface must not stack duplicate rules.
	if _, err := ensureMacvlanInterface("pdummy0", "ov_test", "192.168.77.187", "02:00:00:00:01:87"); err != nil {
		t.Fatalf("re-create: %v", err)
	}
	if n := countRules(t, ip, table); n != 1 {
		t.Fatalf("expected exactly 1 rule after re-create, got %d", n)
	}

	if err := removeMacvlanInterface("ov_test"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if hasRule(t, ip, table) {
		t.Fatalf("rule not cleaned up after remove")
	}
}

func hasRule(t *testing.T, ip net.IP, table int) bool { return countRules(t, ip, table) > 0 }

func countRules(t *testing.T, ip net.IP, table int) int {
	t.Helper()
	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rules {
		if r.Table == table && r.Src != nil && r.Src.IP.Equal(ip) {
			n++
		}
	}
	return n
}
