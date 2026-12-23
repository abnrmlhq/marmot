package mesh

import (
	"net/netip"
	"testing"
	"time"
)

func TestSwappedSocketKeepsItsPortAndItsBlockedReader(t *testing.T) {
	first, port, err := ListenUDP(0)
	if err != nil {
		t.Fatal(err)
	}
	conn := NewSwappableConn(first, func() (PacketConn, error) {
		c, _, err := ListenUDP(port)
		return c, err
	})
	defer conn.Close()
	sender, _, err := ListenUDP(0)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	received := make(chan string, 4)
	go func() {
		buf := make([]byte, 64)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				close(received)
				return
			}
			received <- string(buf[:n])
		}
	}()
	target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	expect := func(want string) {
		t.Helper()
		if err := sender.WriteTo([]byte(want), target); err != nil {
			t.Fatal(err)
		}
		select {
		case got, open := <-received:
			if !open || got != want {
				t.Fatalf("got %q (open %v), want %q", got, open, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%q never arrived", want)
		}
	}
	expect("before")
	time.Sleep(50 * time.Millisecond)
	if err := conn.Swap(); err != nil {
		t.Fatal(err)
	}
	expect("after")
	conn.Close()
	select {
	case _, open := <-received:
		if open {
			t.Fatal("reader produced a packet after close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reader did not stop when the socket was closed")
	}
}
