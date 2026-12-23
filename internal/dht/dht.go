package dht

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	MaxValue     = 990
	idLen        = 20
	closest      = 8
	frontier     = 16
	parallel     = 8
	maxContacts  = 600
	rememberGood = 48
	queryTimeout = time.Second
	readSlice    = 100 * time.Millisecond
)

var (
	ErrNotFound    = errors.New("nothing is published under that key")
	ErrUnreachable = errors.New("no directory node answered")
	ErrTooLarge    = errors.New("value is too large for the directory")
)

var PublicBootstrap = []string{
	"router.bittorrent.com:6881",
	"dht.transmissionbt.com:6881",
	"router.utorrent.com:6881",
	"dht.libtorrent.org:25401",
}

type ID [idLen]byte

type Client struct {
	Bootstrap []string
	Patience  time.Duration
	Listen    func() (net.PacketConn, error)

	mu   sync.Mutex
	good []netip.AddrPort
}

func Target(public [32]byte, salt []byte) ID {
	h := sha1.New()
	h.Write(public[:])
	h.Write(salt)
	var id ID
	h.Sum(id[:0])
	return id
}

func signable(salt []byte, seq uint64, value []byte) []byte {
	var b []byte
	if len(salt) > 0 {
		b = append(b, "4:salt"...)
		b = encode(b, salt)
	}
	b = append(b, "3:seqi"...)
	b = strconv.AppendUint(b, seq, 10)
	b = append(b, "e1:v"...)
	return encode(b, value)
}

type contact struct {
	id       ID
	addr     netip.AddrPort
	known    bool
	probed   bool
	asked    bool
	answered bool
	token    []byte
}

type found struct {
	seq   uint64
	value []byte
	ok    bool
}

type walk struct {
	conn     net.PacketConn
	self     ID
	target   ID
	public   [32]byte
	salt     []byte
	contacts map[netip.AddrPort]*contact
	pending  map[string]*pendingQuery
	counter  uint16
	best     found
	via      translation
}

type translation struct {
	prefix [12]byte
	active bool
}

func (t translation) outward(addr netip.AddrPort) netip.AddrPort {
	if !t.active || !addr.Addr().Is4() {
		return addr
	}
	var raw [16]byte
	copy(raw[:12], t.prefix[:])
	v4 := addr.Addr().As4()
	copy(raw[12:], v4[:])
	return netip.AddrPortFrom(netip.AddrFrom16(raw), addr.Port())
}

func (t translation) inward(addr netip.AddrPort) netip.AddrPort {
	if !t.active || !addr.Addr().Is6() {
		return addr
	}
	raw := addr.Addr().As16()
	if [12]byte(raw[:12]) != t.prefix {
		return addr
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[12:])), addr.Port())
}

func translationFor(ctx context.Context) translation {
	if probe, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		probe.Close()
		return translation{}
	}
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var resolver net.Resolver
	addrs, _ := resolver.LookupNetIP(lookup, "ip6", "ipv4only.arpa")
	for _, addr := range addrs {
		if addr.Is6() && !addr.Is4In6() {
			raw := addr.As16()
			return translation{prefix: [12]byte(raw[:12]), active: true}
		}
	}
	return translation{}
}

type pendingQuery struct {
	c        *contact
	method   string
	deadline time.Time
}

func (c *Client) listen() (net.PacketConn, error) {
	if c.Listen != nil {
		return c.Listen()
	}
	return net.ListenUDP("udp", nil)
}

func (c *Client) patience() time.Duration {
	if c.Patience > 0 {
		return c.Patience
	}
	return 12 * time.Second
}

func (c *Client) seeds(ctx context.Context) []netip.AddrPort {
	c.mu.Lock()
	out := append([]netip.AddrPort{}, c.good...)
	c.mu.Unlock()
	names := c.Bootstrap
	if names == nil {
		names = PublicBootstrap
	}
	var resolver net.Resolver
	for _, name := range names {
		if ap, err := netip.ParseAddrPort(name); err == nil {
			out = append(out, ap)
			continue
		}
		host, port, err := net.SplitHostPort(name)
		if err != nil {
			continue
		}
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			continue
		}
		lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, _ := resolver.LookupNetIP(lookup, "ip4", host)
		cancel()
		for _, addr := range addrs {
			out = append(out, netip.AddrPortFrom(addr.Unmap(), uint16(number)))
		}
	}
	return out
}

func (c *Client) remember(w *walk) {
	var good []netip.AddrPort
	for _, k := range w.nearest(rememberGood, func(k *contact) bool { return k.answered }) {
		good = append(good, k.addr)
	}
	if len(good) == 0 {
		return
	}
	c.mu.Lock()
	c.good = good
	c.mu.Unlock()
}

func (c *Client) explore(ctx context.Context, public [32]byte, salt []byte) (*walk, error) {
	conn, err := c.listen()
	if err != nil {
		return nil, err
	}
	w := &walk{
		conn:     conn,
		target:   Target(public, salt),
		public:   public,
		salt:     salt,
		contacts: map[netip.AddrPort]*contact{},
		pending:  map[string]*pendingQuery{},
	}
	if c.Listen == nil {
		w.via = translationFor(ctx)
	}
	rand.Read(w.self[:])
	for _, addr := range c.seeds(ctx) {
		if w.contacts[addr] == nil {
			w.contacts[addr] = &contact{addr: addr}
		}
	}
	if len(w.contacts) == 0 {
		conn.Close()
		return nil, ErrUnreachable
	}
	deadline := time.Now().Add(c.patience())
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		w.dispatch()
		if len(w.pending) == 0 || w.settled() {
			break
		}
		conn.SetReadDeadline(time.Now().Add(readSlice))
		n, from, err := conn.ReadFrom(buf)
		if err == nil {
			w.handle(buf[:n], from)
		}
		w.expire()
	}
	if ctx.Err() != nil {
		conn.Close()
		return nil, ctx.Err()
	}
	if len(w.nearest(1, func(k *contact) bool { return k.answered })) == 0 {
		conn.Close()
		return nil, ErrUnreachable
	}
	c.remember(w)
	return w, nil
}

func closer(target, a, b ID) bool {
	for i := range target {
		da, db := a[i]^target[i], b[i]^target[i]
		if da != db {
			return da < db
		}
	}
	return false
}

func (w *walk) nearest(limit int, keep func(*contact) bool) []*contact {
	var out []*contact
	for _, k := range w.contacts {
		if k.known && keep(k) {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return closer(w.target, out[i].id, out[j].id) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (w *walk) dispatch() {
	for _, k := range w.contacts {
		if !k.known && !k.probed {
			w.ask(k, "find_node")
		}
	}
	candidates := w.nearest(frontier, func(k *contact) bool { return k.answered || !k.asked || w.waitingOn(k) })
	for _, k := range candidates {
		if len(w.pending) >= parallel {
			return
		}
		if !k.asked {
			w.ask(k, "get")
		}
	}
}

func (w *walk) settled() bool {
	live := w.nearest(closest, func(k *contact) bool { return k.answered || !k.asked || w.waitingOn(k) })
	if len(live) < closest {
		return false
	}
	for _, k := range live {
		if !k.answered || !k.asked || w.waitingOn(k) {
			return false
		}
	}
	return true
}

func (w *walk) waitingOn(k *contact) bool {
	for _, q := range w.pending {
		if q.c == k {
			return true
		}
	}
	return false
}

func (w *walk) ask(k *contact, method string) {
	if method == "get" {
		k.asked = true
	} else {
		k.probed = true
	}
	w.query(k, method, map[string]any{"id": w.self[:], "target": w.target[:]})
}

func (w *walk) query(k *contact, method string, args map[string]any) {
	w.counter++
	tid := binary.BigEndian.AppendUint16(nil, w.counter)
	w.pending[string(tid)] = &pendingQuery{c: k, method: method, deadline: time.Now().Add(queryTimeout)}
	message := encode(nil, map[string]any{"t": tid, "y": "q", "q": method, "a": args, "ro": int64(1)})
	w.conn.WriteTo(message, net.UDPAddrFromAddrPort(w.via.outward(k.addr)))
}

func (w *walk) expire() {
	now := time.Now()
	for tid, q := range w.pending {
		if now.After(q.deadline) {
			delete(w.pending, tid)
		}
	}
}

func addrPortOf(addr net.Addr) (netip.AddrPort, bool) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := udp.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func (w *walk) handle(packet []byte, from net.Addr) *pendingQuery {
	source, ok := addrPortOf(from)
	if !ok {
		return nil
	}
	source = w.via.inward(source)
	message, err := decode(packet)
	if err != nil {
		return nil
	}
	tid := string(bytesAt(message, "t"))
	q := w.pending[tid]
	if q == nil || q.c.addr != source {
		return nil
	}
	delete(w.pending, tid)
	switch string(bytesAt(message, "y")) {
	case "e":
		if q.method == "get" && !q.c.probed {
			w.ask(q.c, "find_node")
		}
		return nil
	case "r":
	default:
		return nil
	}
	reply := dictAt(message, "r")
	if id := bytesAt(reply, "id"); len(id) == idLen {
		copy(q.c.id[:], id)
		q.c.known = true
	}
	q.c.answered = true
	if q.method == "put" {
		return q
	}
	if token := bytesAt(reply, "token"); len(token) > 0 && len(token) <= 64 {
		q.c.token = append([]byte{}, token...)
	}
	nodes := bytesAt(reply, "nodes")
	for ; len(nodes) >= 26 && len(w.contacts) < maxContacts; nodes = nodes[26:] {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte(nodes[20:24])), binary.BigEndian.Uint16(nodes[24:26]))
		if addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() || w.contacts[addr] != nil {
			continue
		}
		k := &contact{addr: addr, known: true}
		copy(k.id[:], nodes[:20])
		w.contacts[addr] = k
	}
	w.consider(reply)
	return q
}

func (w *walk) consider(reply map[string]any) {
	value, sig := bytesAt(reply, "v"), bytesAt(reply, "sig")
	seq, hasSeq := reply["seq"].(int64)
	if value == nil || len(sig) != ed25519.SignatureSize || !hasSeq || seq < 0 || len(value) > MaxValue {
		return
	}
	if k := bytesAt(reply, "k"); k != nil && !bytes.Equal(k, w.public[:]) {
		return
	}
	if w.best.ok && uint64(seq) <= w.best.seq {
		return
	}
	if !ed25519.Verify(w.public[:], signable(w.salt, uint64(seq), value), sig) {
		return
	}
	w.best = found{seq: uint64(seq), value: append([]byte{}, value...), ok: true}
}

func (c *Client) Lookup(ctx context.Context, public [32]byte, salt []byte) ([]byte, uint64, error) {
	w, err := c.explore(ctx, public, salt)
	if err != nil {
		return nil, 0, err
	}
	w.conn.Close()
	if !w.best.ok {
		return nil, 0, ErrNotFound
	}
	return w.best.value, w.best.seq, nil
}

func (c *Client) Publish(ctx context.Context, seed [32]byte, salt []byte, seq uint64, value []byte) (int, error) {
	if len(value) > MaxValue {
		return 0, ErrTooLarge
	}
	private := ed25519.NewKeyFromSeed(seed[:])
	var public [32]byte
	copy(public[:], private.Public().(ed25519.PublicKey))
	w, err := c.explore(ctx, public, salt)
	if err != nil {
		return 0, err
	}
	defer w.conn.Close()
	if w.best.ok && w.best.seq > seq {
		return 0, fmt.Errorf("the directory already holds a newer entry (%d)", w.best.seq)
	}
	sig := ed25519.Sign(private, signable(salt, seq, value))
	holders := w.nearest(closest, func(k *contact) bool { return k.answered && len(k.token) > 0 })
	for _, k := range holders {
		args := map[string]any{"id": w.self[:], "k": public[:], "seq": int64(seq), "sig": sig, "token": k.token, "v": value}
		if len(salt) > 0 {
			args["salt"] = salt
		}
		w.query(k, "put", args)
	}
	stored := 0
	buf := make([]byte, 2048)
	deadline := time.Now().Add(2 * queryTimeout)
	for len(w.pending) > 0 && time.Now().Before(deadline) && ctx.Err() == nil {
		w.conn.SetReadDeadline(time.Now().Add(readSlice))
		n, from, err := w.conn.ReadFrom(buf)
		if err == nil {
			if q := w.handle(buf[:n], from); q != nil && q.method == "put" {
				stored++
			}
		}
		w.expire()
	}
	if stored == 0 {
		return 0, ErrUnreachable
	}
	return stored, nil
}
