package tundns

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

var (
	prefix  = netip.MustParsePrefix("fd12:3456:789a:bcde::/64")
	service = ServiceAddr(prefix)
	client  = netip.MustParseAddr("fd12:3456:789a:bcde:8000::7")
	laptop  = Answer{Addr6: netip.MustParseAddr("fd12:3456:789a:bcde:9000::1"), Addr4: netip.MustParseAddr("10.9.0.5")}
	noIPv4  = Answer{Addr6: netip.MustParseAddr("fd12:3456:789a:bcde:9000::2")}
)

func lookup(label string) (Answer, bool) {
	switch label {
	case "laptop":
		return laptop, true
	case "clash":
		return noIPv4, true
	}
	return Answer{}, false
}

func query(t *testing.T, name string, kind dnsmessage.Type) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}},
	}
	packed, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

func resolve(t *testing.T, name string, kind dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	raw := Respond(query(t, name, kind), lookup)
	if raw == nil {
		t.Fatalf("no reply for %s", name)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	if reply.ID != 0x4242 || !reply.Response {
		t.Fatalf("reply header %+v", reply.Header)
	}
	return reply
}

func TestNamesResolveToBothAddressFamilies(t *testing.T) {
	v6 := resolve(t, "laptop.marmot.", dnsmessage.TypeAAAA)
	if len(v6.Answers) != 1 || netip.AddrFrom16(v6.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA) != laptop.Addr6 {
		t.Fatalf("AAAA answers %+v", v6.Answers)
	}
	v4 := resolve(t, "LAPTOP.Marmot.", dnsmessage.TypeA)
	if len(v4.Answers) != 1 || netip.AddrFrom4(v4.Answers[0].Body.(*dnsmessage.AResource).A) != laptop.Addr4 {
		t.Fatalf("A answers %+v", v4.Answers)
	}
}

func TestDeviceWithoutIPv4AnswersEmptyNotMissing(t *testing.T) {
	reply := resolve(t, "clash.marmot.", dnsmessage.TypeA)
	if reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 0 {
		t.Fatalf("got %v with %d answers", reply.RCode, len(reply.Answers))
	}
}

func TestUnknownAndForeignNames(t *testing.T) {
	if rcode := resolve(t, "nobody.marmot.", dnsmessage.TypeAAAA).RCode; rcode != dnsmessage.RCodeNameError {
		t.Fatalf("unknown device answered %v", rcode)
	}
	if rcode := resolve(t, "a.laptop.marmot.", dnsmessage.TypeAAAA).RCode; rcode != dnsmessage.RCodeNameError {
		t.Fatalf("nested name answered %v", rcode)
	}
	if rcode := resolve(t, "example.com.", dnsmessage.TypeAAAA).RCode; rcode != dnsmessage.RCodeRefused {
		t.Fatalf("a name outside the domain answered %v", rcode)
	}
	if Respond([]byte{1, 2, 3}, lookup) != nil {
		t.Fatal("garbage got a reply")
	}
}

func packetTo(dst netip.Addr, port uint16, payload []byte) []byte {
	src := client.As16()
	to := dst.As16()
	return datagram(src[:], to[:], 40000, port, payload)
}

func TestQueriesToTheServiceAddressAreAnsweredInsideTheTunnel(t *testing.T) {
	channel := tuntest.NewChannelTUN()
	wrapped := Wrap(channel.TUN(), service, lookup)
	defer wrapped.Close()

	elsewhere := packetTo(laptop.Addr6, 53, []byte("not for us"))
	go func() {
		channel.Outbound <- packetTo(service, 53, query(t, "laptop.marmot.", dnsmessage.TypeAAAA))
		channel.Outbound <- packetTo(service, 9999, []byte("wrong port"))
		channel.Outbound <- elsewhere
	}()

	passed := make(chan []byte, 1)
	go func() {
		bufs := [][]byte{make([]byte, 2048)}
		sizes := make([]int, 1)
		n, err := wrapped.Read(bufs, sizes, 16)
		if err == nil && n == 1 {
			passed <- append([]byte{}, bufs[0][16:16+sizes[0]]...)
		}
	}()

	var reply []byte
	select {
	case reply = <-channel.Inbound:
	case <-time.After(5 * time.Second):
		t.Fatal("no reply was written back to the tunnel device")
	}
	src, _ := netip.AddrFromSlice(reply[8:24])
	dst, _ := netip.AddrFromSlice(reply[24:40])
	if src != service || dst != client || binary.BigEndian.Uint16(reply[42:44]) != 40000 {
		t.Fatalf("reply addressed %v -> %v", src, dst)
	}
	if binary.BigEndian.Uint16(reply[46:48]) != Checksum(reply) {
		t.Fatal("reply has a bad UDP checksum")
	}
	var message dnsmessage.Message
	if err := message.Unpack(reply[48:]); err != nil || len(message.Answers) != 1 {
		t.Fatalf("reply did not carry the answer: %v", err)
	}

	select {
	case got := <-passed:
		if string(got) != string(elsewhere) {
			t.Fatal("the packet for another device was altered on its way to WireGuard")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a packet for another device never reached WireGuard")
	}
}

func TestServiceAddressCannotCollideWithADevice(t *testing.T) {
	if !prefix.Contains(service) || service.As16()[8]&0x80 != 0 {
		t.Fatalf("service address %v could be a device address", service)
	}
}
