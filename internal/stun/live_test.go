package stun

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLiveServersAnswer(t *testing.T) {
	servers := strings.Fields(os.Getenv("MARMOT_LIVE_STUN"))
	if len(servers) == 0 {
		t.Skip("set MARMOT_LIVE_STUN to a space-separated list of host:port to query real servers")
	}
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ports := map[uint16]bool{}
	for _, server := range servers {
		addr, err := net.ResolveUDPAddr("udp4", server)
		if err != nil {
			t.Fatal(err)
		}
		id := NewTxID()
		if _, err := c.WriteToUDP(Request(id), addr); err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1500)
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("%s: %v", server, err)
		}
		gotID, mapped, ok := ParseResponse(buf[:n])
		if !ok || gotID != id || !mapped.IsValid() {
			t.Fatalf("%s: unusable answer", server)
		}
		ports[mapped.Port()] = true
	}
	t.Logf("%d servers answered; %d distinct mapped ports", len(servers), len(ports))
}
