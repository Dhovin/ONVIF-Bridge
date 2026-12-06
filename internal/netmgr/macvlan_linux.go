//go:build linux

package netmgr

import (
	"fmt"
	"net"
	"strings"

	"github.com/vishvananda/netlink"
)

func ensureMacvlanInterface(parentName, ifaceName, ipCIDR, macStr string) error {
	parent, err := netlink.LinkByName(parentName)
	if err != nil {
		return fmt.Errorf("find parent interface %q: %w", parentName, err)
	}

	// Remove stale interface with the same name if present.
	if existing, err := netlink.LinkByName(ifaceName); err == nil {
		_ = netlink.LinkDel(existing)
	}

	hwAddr, err := net.ParseMAC(macStr)
	if err != nil {
		return fmt.Errorf("invalid MAC %q: %w", macStr, err)
	}

	if !strings.Contains(ipCIDR, "/") {
		ipCIDR += "/24"
	}
	addr, err := netlink.ParseAddr(ipCIDR)
	if err != nil {
		return fmt.Errorf("invalid IP CIDR %q: %w", ipCIDR, err)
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
		return fmt.Errorf("add macvlan link %q: %w", ifaceName, err)
	}
	if err := netlink.AddrAdd(mv, addr); err != nil {
		_ = netlink.LinkDel(mv)
		return fmt.Errorf("assign IP %s to %q: %w", ipCIDR, ifaceName, err)
	}
	if err := netlink.LinkSetUp(mv); err != nil {
		_ = netlink.LinkDel(mv)
		return fmt.Errorf("bring up %q: %w", ifaceName, err)
	}
	return nil
}

func removeMacvlanInterface(ifaceName string) error {
	link, err := netlink.LinkByName(ifaceName)
	if err != nil {
		return nil
	}
	return netlink.LinkDel(link)
}
