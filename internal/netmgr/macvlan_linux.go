//go:build linux

package netmgr

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
)

// sourceRuleTableBase is the first policy-routing table used for per-camera source routing.
// Each camera IP gets its own table (base + last two octets), which keeps tables stable
// across restarts and unique within a /16.
const sourceRuleTableBase = 10000

func ensureMacvlanInterface(parentName, ifaceName, ipCIDR, macStr string) ([]string, error) {
	parent, err := netlink.LinkByName(parentName)
	if err != nil {
		return nil, fmt.Errorf("find parent interface %q: %w", parentName, err)
	}

	// Remove stale interface with the same name if present.
	if existing, err := netlink.LinkByName(ifaceName); err == nil {
		removeSourceRouting(existing)
		_ = netlink.LinkDel(existing)
	}

	hwAddr, err := net.ParseMAC(macStr)
	if err != nil {
		return nil, fmt.Errorf("invalid MAC %q: %w", macStr, err)
	}

	if !strings.Contains(ipCIDR, "/") {
		ipCIDR += "/24"
	}
	addr, err := netlink.ParseAddr(ipCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid IP CIDR %q: %w", ipCIDR, err)
	}

	mv := &netlink.Macvlan{
		LinkAttrs: netlink.LinkAttrs{
			Name:         ifaceName,
			ParentIndex:  parent.Attrs().Index,
			HardwareAddr: hwAddr,
		},
		Mode: netlink.MACVLAN_MODE_BRIDGE,
	}

	if err := netlink.LinkAdd(mv); err != nil {
		return nil, fmt.Errorf("add macvlan link %q: %w", ifaceName, err)
	}
	if err := netlink.AddrAdd(mv, addr); err != nil {
		_ = netlink.LinkDel(mv)
		return nil, fmt.Errorf("assign IP %s to %q: %w", ipCIDR, ifaceName, err)
	}
	if err := netlink.LinkSetUp(mv); err != nil {
		_ = netlink.LinkDel(mv)
		return nil, fmt.Errorf("bring up %q: %w", ifaceName, err)
	}

	// The parent and the macvlan share one network namespace and subnet. Without the
	// steps below Linux answers ARP for the camera IP on the parent too ("ARP flux") and
	// sends the camera's replies out of the parent with the host's MAC, so the router sees
	// the camera IP flip between MACs. Both steps are best effort: failures are returned
	// as warnings, because the camera still works on a quiet network.
	var warnings []string
	if w := setARPSysctls(parentName, ifaceName); w != "" {
		warnings = append(warnings, w)
	}
	if err := addSourceRouting(mv, addr, parent); err != nil {
		warnings = append(warnings, fmt.Sprintf("per-source routing for %s not set: %v", addr.IP, err))
	}
	return warnings, nil
}

// setARPSysctls makes the parent and the macvlan only answer ARP for their own
// addresses (arp_ignore=1) and use the matching source address (arp_announce=2).
func setARPSysctls(ifaces ...string) string {
	var failed []string
	for _, ifc := range ifaces {
		for key, val := range map[string]string{"arp_ignore": "1", "arp_announce": "2"} {
			p := filepath.Join("/proc/sys/net/ipv4/conf", ifc, key)
			if err := os.WriteFile(p, []byte(val), 0o644); err != nil {
				failed = append(failed, ifc+"/"+key)
			}
		}
	}
	if len(failed) == 0 {
		return ""
	}
	return fmt.Sprintf("could not set ARP sysctls (%s); /proc/sys is usually read-only in containers, "+
		"so set net.ipv4.conf.all.arp_ignore=1 and net.ipv4.conf.all.arp_announce=2 on the host "+
		"to stop the camera IP moving between MAC addresses", strings.Join(failed, ", "))
}

// SourceRouteTable returns the policy-routing table used for a camera IP.
func SourceRouteTable(ip net.IP) int {
	v4 := ip.To4()
	if v4 == nil {
		return sourceRuleTableBase
	}
	return sourceRuleTableBase + int(v4[2])<<8 + int(v4[3])
}

// addSourceRouting sends traffic sourced from the camera IP out of its own macvlan:
// "ip rule add from <ip> lookup <table>" with the subnet and the parent's default
// gateway in that table.
func addSourceRouting(mv netlink.Link, addr *netlink.Addr, parent netlink.Link) error {
	ip := addr.IP.To4()
	if ip == nil {
		return fmt.Errorf("only IPv4 is supported")
	}
	table := SourceRouteTable(ip)
	subnet := &net.IPNet{IP: ip.Mask(addr.Mask), Mask: addr.Mask}

	if err := netlink.RouteReplace(&netlink.Route{
		LinkIndex: mv.Attrs().Index,
		Dst:       subnet,
		Src:       ip,
		Scope:     netlink.SCOPE_LINK,
		Table:     table,
	}); err != nil {
		return fmt.Errorf("subnet route in table %d: %w", table, err)
	}

	if gw := defaultGateway(parent); gw != nil && subnet.Contains(gw) {
		if err := netlink.RouteReplace(&netlink.Route{
			LinkIndex: mv.Attrs().Index,
			Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			Gw:        gw,
			Src:       ip,
			Table:     table,
		}); err != nil {
			return fmt.Errorf("default route in table %d: %w", table, err)
		}
	}

	deleteSourceRules(ip)
	rule := netlink.NewRule()
	rule.Src = &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
	rule.Table = table
	rule.Family = netlink.FAMILY_V4
	if err := netlink.RuleAdd(rule); err != nil {
		return fmt.Errorf("rule from %s lookup %d: %w", ip, table, err)
	}
	return nil
}

// defaultGateway returns the IPv4 default gateway of the main table via parent, if any.
func defaultGateway(parent netlink.Link) net.IP {
	routes, err := netlink.RouteList(parent, netlink.FAMILY_V4)
	if err != nil {
		return nil
	}
	for _, r := range routes {
		if r.Gw != nil && (r.Dst == nil || r.Dst.IP.IsUnspecified()) {
			return r.Gw
		}
	}
	return nil
}

// deleteSourceRules removes every "from <ip>/32" rule pointing at the camera's table.
func deleteSourceRules(ip net.IP) {
	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return
	}
	table := SourceRouteTable(ip)
	for _, r := range rules {
		if r.Table == table && r.Src != nil && r.Src.IP.Equal(ip) {
			rr := r
			_ = netlink.RuleDel(&rr)
		}
	}
}

// removeSourceRouting drops the policy rules for every IPv4 address on link. The
// table's routes disappear together with the link.
func removeSourceRouting(link netlink.Link) {
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return
	}
	for _, a := range addrs {
		deleteSourceRules(a.IP)
	}
}

func removeMacvlanInterface(ifaceName string) error {
	link, err := netlink.LinkByName(ifaceName)
	if err != nil {
		return nil
	}
	removeSourceRouting(link)
	return netlink.LinkDel(link)
}
