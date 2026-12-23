package main

import (
	"net"
	"net/netip"
	"sort"

	"marmot/internal/wire"
)

func outboundAddr(target string) netip.Addr {
	c, err := net.Dial("udp", target)
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

func usableLocalAddr(addr netip.Addr, network wire.Network) bool {
	switch {
	case !addr.IsValid(), addr.IsLoopback(), addr.IsLinkLocalUnicast(), addr.IsMulticast(), addr.IsUnspecified():
		return false
	case network.Subnet.Contains(addr), network.Prefix6().Contains(addr):
		return false
	}
	return true
}

func overlappingLocalPrefix(subnet netip.Prefix, skipInterface string) (netip.Prefix, bool) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return netip.Prefix{}, false
	}
	for _, iface := range interfaces {
		if iface.Name == skipInterface {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipnet.IP)
			ones, _ := ipnet.Mask.Size()
			if !ok || !addr.Unmap().Is4() {
				continue
			}
			local := netip.PrefixFrom(addr.Unmap(), ones).Masked()
			if local.Overlaps(subnet) {
				return local, true
			}
		}
	}
	return netip.Prefix{}, false
}

func localAddrs(skipInterface string, network wire.Network) []netip.Addr {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var found []netip.Addr
	for _, iface := range interfaces {
		if iface.Name == skipInterface || iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipnet.IP)
			if ok && usableLocalAddr(addr.Unmap(), network) {
				found = append(found, addr.Unmap())
			}
		}
	}
	preferred := map[netip.Addr]bool{outboundAddr("192.0.2.1:9"): true, outboundAddr("[2001:db8::1]:9"): true}
	rank := func(a netip.Addr) int {
		switch {
		case preferred[a] && a.Is4():
			return 0
		case preferred[a]:
			return 1
		case a.Is4():
			return 2
		}
		return 3
	}
	sort.SliceStable(found, func(i, j int) bool { return rank(found[i]) < rank(found[j]) })
	if len(found) > 5 {
		found = found[:5]
	}
	return found
}
