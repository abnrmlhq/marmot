package stun

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
)

const (
	headerLen       = 20
	bindingRequest  = 0x0001
	bindingResponse = 0x0101
	attrMapped      = 0x0001
	attrXorMapped   = 0x0020
	familyV4        = 0x01
	familyV6        = 0x02
	TxIDLen         = 12
)

var cookie = [4]byte{0x21, 0x12, 0xa4, 0x42}

type TxID [TxIDLen]byte

func NewTxID() TxID {
	var id TxID
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	return id
}

func Request(id TxID) []byte {
	b := make([]byte, headerLen)
	binary.BigEndian.PutUint16(b[0:], bindingRequest)
	copy(b[4:8], cookie[:])
	copy(b[8:], id[:])
	return b
}

func header(b []byte, kind uint16) (TxID, []byte, bool) {
	var id TxID
	if len(b) < headerLen || binary.BigEndian.Uint16(b[0:]) != kind || [4]byte(b[4:8]) != cookie {
		return id, nil, false
	}
	length := int(binary.BigEndian.Uint16(b[2:]))
	if length != len(b)-headerLen {
		return id, nil, false
	}
	copy(id[:], b[8:headerLen])
	return id, b[headerLen:], true
}

func ParseRequest(b []byte) (TxID, bool) {
	id, _, ok := header(b, bindingRequest)
	return id, ok
}

func Response(id TxID, mapped netip.AddrPort) []byte {
	addr := mapped.Addr().Unmap()
	raw := addr.AsSlice()
	family := byte(familyV4)
	if addr.Is6() {
		family = familyV6
	}
	b := make([]byte, headerLen, headerLen+8+len(raw))
	binary.BigEndian.PutUint16(b[0:], bindingResponse)
	binary.BigEndian.PutUint16(b[2:], uint16(8+len(raw)))
	copy(b[4:8], cookie[:])
	copy(b[8:], id[:])
	b = binary.BigEndian.AppendUint16(b, attrXorMapped)
	b = binary.BigEndian.AppendUint16(b, uint16(4+len(raw)))
	b = append(b, 0, family)
	b = binary.BigEndian.AppendUint16(b, mapped.Port()^binary.BigEndian.Uint16(cookie[:2]))
	mask := append(append([]byte{}, cookie[:]...), id[:]...)
	for i := range raw {
		b = append(b, raw[i]^mask[i])
	}
	return b
}

func ParseResponse(b []byte) (TxID, netip.AddrPort, bool) {
	id, attrs, ok := header(b, bindingResponse)
	if !ok {
		return id, netip.AddrPort{}, false
	}
	var plain netip.AddrPort
	for len(attrs) >= 4 {
		kind := binary.BigEndian.Uint16(attrs[0:])
		size := int(binary.BigEndian.Uint16(attrs[2:]))
		padded := (size + 3) &^ 3
		if len(attrs) < 4+size {
			break
		}
		value := attrs[4 : 4+size]
		if kind == attrXorMapped || kind == attrMapped {
			if ap, ok := mappedAddress(value, kind == attrXorMapped, id); ok {
				if kind == attrXorMapped {
					return id, ap, true
				}
				plain = ap
			}
		}
		if len(attrs) < 4+padded {
			break
		}
		attrs = attrs[4+padded:]
	}
	return id, plain, plain.IsValid()
}

func mappedAddress(value []byte, xored bool, id TxID) (netip.AddrPort, bool) {
	if len(value) < 8 {
		return netip.AddrPort{}, false
	}
	size := 4
	if value[1] == familyV6 {
		size = 16
	} else if value[1] != familyV4 {
		return netip.AddrPort{}, false
	}
	if len(value) < 4+size {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(value[2:])
	raw := append([]byte{}, value[4:4+size]...)
	if xored {
		port ^= binary.BigEndian.Uint16(cookie[:2])
		mask := append(append([]byte{}, cookie[:]...), id[:]...)
		for i := range raw {
			raw[i] ^= mask[i]
		}
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr, port), true
}
