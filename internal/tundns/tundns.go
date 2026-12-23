package tundns

import (
	"encoding/binary"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	Domain       = "marmot"
	ttlSeconds   = 30
	ipv6Header   = 40
	udpHeader    = 8
	protocolUDP  = 17
	dnsPort      = 53
	writeOffset  = 16
	maxReplySize = 1232
)

type Answer struct {
	Addr6 netip.Addr
	Addr4 netip.Addr
}

type Lookup func(label string) (Answer, bool)

func ServiceAddr(prefix netip.Prefix) netip.Addr {
	raw := prefix.Masked().Addr().As16()
	raw[15] = 0x53
	return netip.AddrFrom16(raw)
}

type device struct {
	tun.Device
	service netip.Addr
	lookup  Lookup
}

func Wrap(inner tun.Device, service netip.Addr, lookup Lookup) tun.Device {
	return &device{Device: inner, service: service, lookup: lookup}
}

func (d *device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := d.Device.Read(bufs, sizes, offset)
		kept := 0
		for i := 0; i < n; i++ {
			packet := bufs[i][offset : offset+sizes[i]]
			reply, ours := d.handle(packet)
			if ours {
				if reply != nil {
					framed := make([]byte, writeOffset+len(reply))
					copy(framed[writeOffset:], reply)
					d.Device.Write([][]byte{framed}, writeOffset)
				}
				continue
			}
			if kept != i {
				copy(bufs[kept][offset:], packet)
				sizes[kept] = sizes[i]
			}
			kept++
		}
		if kept > 0 || err != nil {
			return kept, err
		}
	}
}

func (d *device) handle(packet []byte) (reply []byte, ours bool) {
	if len(packet) < ipv6Header || packet[0]>>4 != 6 {
		return nil, false
	}
	dst, _ := netip.AddrFromSlice(packet[24:40])
	if dst != d.service {
		return nil, false
	}
	if packet[6] != protocolUDP || len(packet) < ipv6Header+udpHeader {
		return nil, true
	}
	udp := packet[ipv6Header:]
	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if binary.BigEndian.Uint16(udp[2:4]) != dnsPort || length < udpHeader || length > len(udp) {
		return nil, true
	}
	answer := Respond(udp[udpHeader:length], d.lookup)
	if answer == nil {
		return nil, true
	}
	return datagram(packet[24:40], packet[8:24], dnsPort, binary.BigEndian.Uint16(udp[0:2]), answer), true
}

func datagram(src, dst []byte, srcPort, dstPort uint16, payload []byte) []byte {
	out := make([]byte, ipv6Header+udpHeader+len(payload))
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(udpHeader+len(payload)))
	out[6] = protocolUDP
	out[7] = 64
	copy(out[8:24], src)
	copy(out[24:40], dst)
	udp := out[ipv6Header:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpHeader+len(payload)))
	copy(udp[udpHeader:], payload)
	binary.BigEndian.PutUint16(udp[6:8], Checksum(out))
	return out
}

func Checksum(packet []byte) uint16 {
	udp := packet[ipv6Header:]
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(packet[8:40])
	sum += uint32(len(udp)) + protocolUDP
	add(udp[:6])
	add(udp[8:])
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	if folded := ^uint16(sum); folded != 0 {
		return folded
	}
	return 0xffff
}

func Respond(query []byte, lookup Lookup) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	reply := dnsmessage.Header{
		ID:                 header.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   header.RecursionDesired,
		RecursionAvailable: true,
	}
	name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	label := strings.TrimSuffix(name, "."+Domain)
	var answer Answer
	found := false
	switch {
	case name == Domain:
		found = true
	case label == name:
		reply.RCode = dnsmessage.RCodeRefused
	case strings.Contains(label, "."):
		reply.RCode = dnsmessage.RCodeNameError
	default:
		if answer, found = lookup(label); !found {
			reply.RCode = dnsmessage.RCodeNameError
		}
	}
	builder := dnsmessage.NewBuilder(make([]byte, 0, 512), reply)
	builder.EnableCompression()
	if builder.StartQuestions() != nil || builder.Question(question) != nil || builder.StartAnswers() != nil {
		return nil
	}
	resource := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: ttlSeconds}
	if found && question.Class == dnsmessage.ClassINET {
		switch {
		case question.Type == dnsmessage.TypeAAAA && answer.Addr6.IsValid():
			builder.AAAAResource(resource, dnsmessage.AAAAResource{AAAA: answer.Addr6.As16()})
		case question.Type == dnsmessage.TypeA && answer.Addr4.IsValid():
			builder.AResource(resource, dnsmessage.AResource{A: answer.Addr4.As4()})
		}
	}
	out, err := builder.Finish()
	if err != nil || len(out) > maxReplySize {
		return nil
	}
	return out
}
