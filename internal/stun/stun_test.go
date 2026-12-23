package stun

import (
	"net/netip"
	"testing"
)

func TestResponseRoundTrip(t *testing.T) {
	for _, mapped := range []string{"203.0.113.7:54321", "[2001:db8::7]:54321"} {
		id := NewTxID()
		gotID, got, ok := ParseResponse(Response(id, netip.MustParseAddrPort(mapped)))
		if !ok || gotID != id || got.String() != mapped {
			t.Fatalf("got %v %v %v, want %s", gotID, got, ok, mapped)
		}
	}
}

func TestRequestIsRecognised(t *testing.T) {
	id := NewTxID()
	if got, ok := ParseRequest(Request(id)); !ok || got != id {
		t.Fatal("request did not parse")
	}
	if _, _, ok := ParseResponse(Request(id)); ok {
		t.Fatal("a request parsed as a response")
	}
}

func TestWireGuardHandshakeIsNotSTUN(t *testing.T) {
	packet := make([]byte, 148)
	packet[0] = 1
	if _, _, ok := ParseResponse(packet); ok {
		t.Fatal("a WireGuard initiation parsed as STUN")
	}
}
