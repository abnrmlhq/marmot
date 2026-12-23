package dht

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type storedItem struct {
	seq   uint64
	value []byte
	sig   []byte
	key   []byte
}

type fakeNode struct {
	id       ID
	conn     *net.UDPConn
	addr     netip.AddrPort
	swarm    *swarm
	oldStyle atomic.Bool
	forges   atomic.Bool

	mu    sync.Mutex
	items map[ID]storedItem
}

type swarm struct {
	t     *testing.T
	nodes []*fakeNode
	open  chan struct{}
}

func newSwarm(t *testing.T, size int) *swarm {
	t.Helper()
	s := &swarm{t: t, open: make(chan struct{})}
	for i := 0; i < size; i++ {
		s.add()
	}
	close(s.open)
	return s
}

func (s *swarm) add() *fakeNode {
	s.t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		s.t.Fatal(err)
	}
	n := &fakeNode{conn: conn, addr: conn.LocalAddr().(*net.UDPAddr).AddrPort(), swarm: s, items: map[ID]storedItem{}}
	rand.Read(n.id[:])
	s.nodes = append(s.nodes, n)
	s.t.Cleanup(func() { conn.Close() })
	go n.serve()
	return n
}

func (s *swarm) client(entry ...*fakeNode) *Client {
	c := &Client{Patience: 5 * time.Second, Bootstrap: []string{}}
	c.Listen = func() (net.PacketConn, error) { return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}) }
	for _, n := range entry {
		c.Bootstrap = append(c.Bootstrap, n.addr.String())
	}
	return c
}

func (s *swarm) nearest(target ID, limit int) []*fakeNode {
	out := append([]*fakeNode{}, s.nodes...)
	sort.Slice(out, func(i, j int) bool { return closer(target, out[i].id, out[j].id) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *swarm) holders(target ID) int {
	count := 0
	for _, n := range s.nodes {
		n.mu.Lock()
		if _, ok := n.items[target]; ok {
			count++
		}
		n.mu.Unlock()
	}
	return count
}

func (n *fakeNode) token(from *net.UDPAddr) []byte {
	return append([]byte("tok"), from.IP.To4()...)
}

func (n *fakeNode) serve() {
	<-n.swarm.open
	buf := make([]byte, 2048)
	for {
		size, from, err := n.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		message, err := decode(buf[:size])
		if err != nil || string(bytesAt(message, "y")) != "q" {
			continue
		}
		args := dictAt(message, "a")
		method := string(bytesAt(message, "q"))
		reply := map[string]any{"id": n.id[:]}
		fail := func(code int64, text string) {
			n.conn.WriteToUDP(encode(nil, map[string]any{"t": bytesAt(message, "t"), "y": "e", "e": []any{code, text}}), from)
		}
		switch method {
		case "find_node", "get":
			if method == "get" && n.oldStyle.Load() {
				fail(204, "method unknown")
				continue
			}
			var target ID
			copy(target[:], bytesAt(args, "target"))
			var nodes []byte
			for _, near := range n.swarm.nearest(target, closest) {
				ip := near.addr.Addr().As4()
				nodes = append(nodes, near.id[:]...)
				nodes = append(nodes, ip[:]...)
				nodes = append(nodes, byte(near.addr.Port()>>8), byte(near.addr.Port()))
			}
			reply["nodes"] = nodes
			if method == "get" {
				reply["token"] = n.token(from)
				n.mu.Lock()
				item, ok := n.items[target]
				n.mu.Unlock()
				if ok {
					reply["v"], reply["seq"], reply["sig"], reply["k"] = item.value, int64(item.seq), item.sig, item.key
				}
				if n.forges.Load() {
					reply["v"], reply["seq"], reply["sig"] = []byte("forged"), int64(1)<<60, make([]byte, 64)
				}
			}
		case "put":
			if !bytes.Equal(bytesAt(args, "token"), n.token(from)) {
				fail(203, "bad token")
				continue
			}
			key, salt, value, sig := bytesAt(args, "k"), bytesAt(args, "salt"), bytesAt(args, "v"), bytesAt(args, "sig")
			seq, _ := args["seq"].(int64)
			if len(key) != 32 || !ed25519.Verify(key, signable(salt, uint64(seq), value), sig) {
				fail(206, "invalid signature")
				continue
			}
			target := Target([32]byte(key), salt)
			n.mu.Lock()
			if old, ok := n.items[target]; ok && old.seq > uint64(seq) {
				n.mu.Unlock()
				fail(302, "sequence number less than current")
				continue
			}
			n.items[target] = storedItem{uint64(seq), append([]byte{}, value...), append([]byte{}, sig...), append([]byte{}, key...)}
			n.mu.Unlock()
		default:
			fail(204, "method unknown")
			continue
		}
		n.conn.WriteToUDP(encode(nil, map[string]any{"t": bytesAt(message, "t"), "y": "r", "r": reply}), from)
	}
}

func newSeed(t *testing.T) (seed, public [32]byte) {
	t.Helper()
	rand.Read(seed[:])
	copy(public[:], ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
	return seed, public
}

func TestPublishedValueIsFoundByAnotherClientEnteringElsewhere(t *testing.T) {
	s := newSwarm(t, 60)
	seed, public := newSeed(t)
	salt := []byte("a salt")
	stored, err := s.client(s.nodes[0]).Publish(context.Background(), seed, salt, 7, []byte("where i am"))
	if err != nil {
		t.Fatal(err)
	}
	if stored != closest {
		t.Fatalf("stored on %d nodes, want %d", stored, closest)
	}
	target := Target(public, salt)
	for _, n := range s.nearest(target, closest) {
		n.mu.Lock()
		_, has := n.items[target]
		n.mu.Unlock()
		if !has {
			t.Fatalf("one of the %d nodes nearest the target does not hold the value", closest)
		}
	}
	value, seq, err := s.client(s.nodes[59]).Lookup(context.Background(), public, salt)
	if err != nil {
		t.Fatal(err)
	}
	if string(value) != "where i am" || seq != 7 {
		t.Fatalf("found %q at seq %d", value, seq)
	}
}

func TestLookupReturnsTheNewestEntryWhenNodesDisagree(t *testing.T) {
	s := newSwarm(t, 30)
	seed, public := newSeed(t)
	if _, err := s.client(s.nodes[0]).Publish(context.Background(), seed, nil, 1, []byte("old")); err != nil {
		t.Fatal(err)
	}
	target := Target(public, nil)
	private := ed25519.NewKeyFromSeed(seed[:])
	fresh := s.nearest(target, 3)[2]
	fresh.mu.Lock()
	fresh.items[target] = storedItem{2, []byte("new"), ed25519.Sign(private, signable(nil, 2, []byte("new"))), public[:]}
	fresh.mu.Unlock()
	value, seq, err := s.client(s.nodes[5]).Lookup(context.Background(), public, nil)
	if err != nil || string(value) != "new" || seq != 2 {
		t.Fatalf("found %q at seq %d, err %v", value, seq, err)
	}
}

func TestOlderEntryDoesNotReplaceANewerOne(t *testing.T) {
	s := newSwarm(t, 30)
	seed, public := newSeed(t)
	ctx := context.Background()
	if _, err := s.client(s.nodes[0]).Publish(ctx, seed, nil, 9, []byte("current")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.client(s.nodes[1]).Publish(ctx, seed, nil, 3, []byte("replayed")); err == nil {
		t.Fatal("publishing an older sequence number succeeded")
	}
	value, _, err := s.client(s.nodes[2]).Lookup(ctx, public, nil)
	if err != nil || string(value) != "current" {
		t.Fatalf("found %q, err %v", value, err)
	}
}

func TestForgedAnswersAreIgnored(t *testing.T) {
	s := newSwarm(t, 30)
	seed, public := newSeed(t)
	ctx := context.Background()
	for _, n := range s.nodes[:10] {
		n.forges.Store(true)
	}
	if _, _, err := s.client(s.nodes[0]).Lookup(ctx, public, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lookup among forgers: %v, want not found", err)
	}
	if _, err := s.client(s.nodes[20]).Publish(ctx, seed, nil, 4, []byte("genuine")); err != nil {
		t.Fatal(err)
	}
	for _, n := range s.nodes {
		n.forges.Store(true)
	}
	_, _, err := s.client(s.nodes[0]).Lookup(ctx, public, nil)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("every node forging: %v, want not found", err)
	}
}

func TestEntryPointsThatOnlyKnowFindNodeStillLeadIn(t *testing.T) {
	s := newSwarm(t, 30)
	seed, public := newSeed(t)
	ctx := context.Background()
	for _, n := range s.nodes[:6] {
		n.oldStyle.Store(true)
	}
	if _, err := s.client(s.nodes[0]).Publish(ctx, seed, nil, 1, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	value, _, err := s.client(s.nodes[1]).Lookup(ctx, public, nil)
	if err != nil || string(value) != "hello" {
		t.Fatalf("found %q, err %v", value, err)
	}
}

func TestSaltSeparatesEntriesUnderOneKey(t *testing.T) {
	s := newSwarm(t, 30)
	seed, public := newSeed(t)
	ctx := context.Background()
	if _, err := s.client(s.nodes[0]).Publish(ctx, seed, []byte("one"), 1, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.client(s.nodes[0]).Lookup(ctx, public, []byte("two")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other salt: %v, want not found", err)
	}
}

func TestSilentDirectoryIsReportedWithinPatience(t *testing.T) {
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	c := &Client{Patience: 400 * time.Millisecond, Bootstrap: []string{silent.LocalAddr().String()}}
	_, public := newSeed(t)
	started := time.Now()
	_, _, err = c.Lookup(context.Background(), public, nil)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("got %v, want unreachable", err)
	}
	if time.Since(started) > 3*time.Second {
		t.Fatalf("took %v", time.Since(started))
	}
}

func TestLaterLookupsNeedNoBootstrap(t *testing.T) {
	s := newSwarm(t, 30)
	seed, public := newSeed(t)
	ctx := context.Background()
	c := s.client(s.nodes[0])
	if _, err := c.Publish(ctx, seed, nil, 1, []byte("x")); err != nil {
		t.Fatal(err)
	}
	c.Bootstrap = []string{}
	if _, _, err := c.Lookup(ctx, public, nil); err != nil {
		t.Fatal(err)
	}
}

func TestOversizedValueIsRefusedLocally(t *testing.T) {
	seed, _ := newSeed(t)
	c := &Client{Bootstrap: []string{}}
	if _, err := c.Publish(context.Background(), seed, nil, 1, make([]byte, MaxValue+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestIPv4NodesAreReachedThroughATranslatorOnIPv6OnlyNetworks(t *testing.T) {
	raw := netip.MustParseAddr("64:ff9b::").As16()
	via := translation{prefix: [12]byte(raw[:12]), active: true}
	node := netip.MustParseAddrPort("203.0.113.7:6881")
	sent := via.outward(node)
	if sent.String() != "[64:ff9b::cb00:7107]:6881" {
		t.Fatalf("sends to %v", sent)
	}
	if back := via.inward(sent); back != node {
		t.Fatalf("an answer from %v is attributed to %v", sent, back)
	}
	elsewhere := netip.MustParseAddrPort("[2001:db8::1]:6881")
	if via.inward(elsewhere) != elsewhere {
		t.Fatal("an address outside the translator's range was rewritten")
	}
	if (translation{}).outward(node) != node {
		t.Fatal("addresses were rewritten on a network with IPv4")
	}
}

func TestSignableMatchesThePublishedExample(t *testing.T) {
	got := string(signable([]byte("foobar"), 1, []byte("Hello World!")))
	if want := "4:salt6:foobar3:seqi1e1:v12:Hello World!"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDecodeRejectsDamagedMessages(t *testing.T) {
	good := encode(nil, map[string]any{"t": "aa", "y": "r", "r": map[string]any{"id": make([]byte, 20), "n": int64(-3), "l": []any{"x"}}})
	if _, err := decode(good); err != nil {
		t.Fatal(err)
	}
	for cut := 0; cut < len(good); cut++ {
		if _, err := decode(good[:cut]); err == nil {
			t.Fatalf("accepted a message cut at %d", cut)
		}
	}
	for _, bad := range []string{"", "i1e", "le", "d1:a", "d1:a99999999999:xe", "di1e1:ae", "de trailing", "llllllllllllleeeeeeeeeeeee"} {
		if _, err := decode([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
