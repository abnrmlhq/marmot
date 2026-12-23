package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

type Network struct {
	Root   Key
	Subnet netip.Prefix
}

func NewNetwork(subnet netip.Prefix) (Network, Key, error) {
	var n Network
	rootSeed, err := NewSigningSeed()
	if err != nil {
		return n, rootSeed, err
	}
	n.Root = rootSeed.SigningPublic()
	if !subnet.IsValid() {
		second := n.derive("marmot default subnet")[0]
		subnet = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, second, 0, 0}), 16)
	}
	n.Subnet = subnet.Masked()
	return n, rootSeed, n.Validate()
}

func (n Network) Validate() error {
	if n.Root.IsZero() {
		return errors.New("network root key is empty")
	}
	if !n.Subnet.Addr().Is4() || n.Subnet.Bits() < 8 || n.Subnet.Bits() > 24 {
		return fmt.Errorf("subnet %v must be IPv4 between /8 and /24", n.Subnet)
	}
	return nil
}

func (n Network) derive(label string, parts ...[]byte) Key { return keyed(n.Root, label, parts...) }

func (n Network) Prefix6() netip.Prefix {
	id := n.derive("marmot prefix6")
	var raw [16]byte
	raw[0] = 0xfd
	copy(raw[1:8], id[:7])
	return netip.PrefixFrom(netip.AddrFrom16(raw), 64)
}

func (n Network) Addr6(pub Key) netip.Addr {
	raw := n.Prefix6().Addr().As16()
	host := n.derive("marmot addr6", pub[:])
	copy(raw[8:], host[:8])
	raw[8] |= 0x80
	return netip.AddrFrom16(raw)
}

func (n Network) Addr4(pub Key) netip.Addr {
	hostBits := 32 - n.Subnet.Bits()
	span := uint32(1)<<hostBits - 2
	host := n.derive("marmot addr4", pub[:])
	base := n.Subnet.Masked().Addr().As4()
	value := binary.BigEndian.Uint32(base[:]) + 1 + binary.BigEndian.Uint32(host[:4])%span
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], value)
	return netip.AddrFrom4(raw)
}

func (n Network) append(b []byte) []byte {
	addr := n.Subnet.Addr().As4()
	b = append(b, n.Root[:]...)
	b = append(b, addr[:]...)
	return append(b, byte(n.Subnet.Bits()))
}

const networkLen = 32 + 4 + 1

func parseNetwork(b []byte) (Network, bool) {
	var n Network
	if len(b) < networkLen {
		return n, false
	}
	copy(n.Root[:], b[:32])
	n.Subnet = netip.PrefixFrom(netip.AddrFrom4([4]byte(b[32:36])), int(b[36]))
	return n, n.Validate() == nil
}
