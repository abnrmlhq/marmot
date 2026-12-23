package netsim

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"marmot/internal/stun"
)

type Kind int

const (
	FullCone Kind = iota
	PortRestricted
	Symmetric
)

type packet struct {
	from netip.AddrPort
	data []byte
}

type Net struct {
	mu      sync.Mutex
	hosts   map[netip.Addr]*Host
	nats    map[netip.Addr]*NAT
	blocked map[[2]netip.Addr]bool
}

func New() *Net {
	return &Net{hosts: map[netip.Addr]*Host{}, nats: map[netip.Addr]*NAT{}, blocked: map[[2]netip.Addr]bool{}}
}

type Host struct {
	net   *Net
	addr  netip.Addr
	nat   *NAT
	conns map[uint16]*Conn
}

func (n *Net) Host(ip string) *Host {
	h := &Host{net: n, addr: netip.MustParseAddr(ip), conns: map[uint16]*Conn{}}
	n.mu.Lock()
	n.hosts[h.addr] = h
	n.mu.Unlock()
	return h
}

type mappingKey struct {
	inside netip.AddrPort
	remote netip.AddrPort
}

type mapping struct {
	inside    netip.AddrPort
	forwarded bool
	allowed   map[netip.AddrPort]bool
}

type NAT struct {
	net      *Net
	public   netip.Addr
	kind     Kind
	lan      map[netip.Addr]*Host
	outbound map[mappingKey]uint16
	inbound  map[uint16]*mapping
	nextPort uint16
}

func (n *Net) NAT(public string, kind Kind) *NAT {
	nat := &NAT{
		net:      n,
		public:   netip.MustParseAddr(public),
		kind:     kind,
		lan:      map[netip.Addr]*Host{},
		outbound: map[mappingKey]uint16{},
		inbound:  map[uint16]*mapping{},
		nextPort: 20000,
	}
	n.mu.Lock()
	n.nats[nat.public] = nat
	n.mu.Unlock()
	return nat
}

func (nat *NAT) Host(private string) *Host {
	h := &Host{net: nat.net, addr: netip.MustParseAddr(private), nat: nat, conns: map[uint16]*Conn{}}
	nat.net.mu.Lock()
	nat.lan[h.addr] = h
	nat.net.mu.Unlock()
	return h
}

func (nat *NAT) Forward(publicPort uint16, inside string) {
	nat.net.mu.Lock()
	defer nat.net.mu.Unlock()
	target := netip.MustParseAddrPort(inside)
	nat.outbound[mappingKey{inside: target}] = publicPort
	nat.inbound[publicPort] = &mapping{inside: target, forwarded: true, allowed: map[netip.AddrPort]bool{}}
}

func (nat *NAT) translate(src, dst netip.AddrPort) netip.AddrPort {
	key := mappingKey{inside: src}
	if nat.kind == Symmetric {
		key.remote = dst
	}
	port, ok := nat.outbound[key]
	if !ok {
		nat.nextPort++
		port = nat.nextPort
		nat.outbound[key] = port
		nat.inbound[port] = &mapping{inside: src, allowed: map[netip.AddrPort]bool{}}
	}
	nat.inbound[port].allowed[dst] = true
	return netip.AddrPortFrom(nat.public, port)
}

func (nat *NAT) receive(src netip.AddrPort, port uint16, data []byte) {
	m := nat.inbound[port]
	if m == nil {
		return
	}
	if nat.kind != FullCone && !m.forwarded && !m.allowed[src] {
		return
	}
	if h := nat.lan[m.inside.Addr()]; h != nil {
		h.deliver(m.inside.Port(), src, data)
	}
}

func (n *Net) Block(a, b string) { n.setBlocked(a, b, true) }

func (n *Net) Unblock(a, b string) { n.setBlocked(a, b, false) }

func (n *Net) setBlocked(a, b string, blocked bool) {
	x, y := netip.MustParseAddr(a), netip.MustParseAddr(b)
	n.mu.Lock()
	n.blocked[[2]netip.Addr{x, y}] = blocked
	n.blocked[[2]netip.Addr{y, x}] = blocked
	n.mu.Unlock()
}

func (n *Net) route(h *Host, src, dst netip.AddrPort, data []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if h.nat != nil {
		if neighbour := h.nat.lan[dst.Addr()]; neighbour != nil {
			neighbour.deliver(dst.Port(), src, data)
			return
		}
		if dst.Addr() == h.nat.public {
			return
		}
		src = h.nat.translate(src, dst)
	}
	if n.blocked[[2]netip.Addr{src.Addr(), dst.Addr()}] {
		return
	}
	if host := n.hosts[dst.Addr()]; host != nil {
		host.deliver(dst.Port(), src, data)
		return
	}
	if nat := n.nats[dst.Addr()]; nat != nil {
		nat.receive(src, dst.Port(), data)
	}
}

func (h *Host) deliver(port uint16, from netip.AddrPort, data []byte) {
	c := h.conns[port]
	if c == nil {
		return
	}
	select {
	case c.in <- packet{from: from, data: data}:
	default:
	}
}

type Conn struct {
	host   *Host
	port   uint16
	in     chan packet
	closed chan struct{}
	once   sync.Once

	mu       sync.Mutex
	deadline time.Time
	changed  chan struct{}
}

func (h *Host) Listen(port uint16) *Conn {
	c := &Conn{host: h, port: port, in: make(chan packet, 4096), closed: make(chan struct{}), changed: make(chan struct{})}
	h.net.mu.Lock()
	h.conns[port] = c
	h.net.mu.Unlock()
	return c
}

func (c *Conn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	for {
		c.mu.Lock()
		deadline, changed := c.deadline, c.changed
		c.mu.Unlock()
		var expired <-chan time.Time
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			expired = time.After(remaining)
		}
		select {
		case p := <-c.in:
			return copy(b, p.data), p.from, nil
		case <-c.closed:
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-expired:
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		case <-changed:
		}
	}
}

func (c *Conn) WriteTo(b []byte, to netip.AddrPort) error {
	select {
	case <-c.closed:
		return net.ErrClosed
	default:
	}
	c.host.net.route(c.host, netip.AddrPortFrom(c.host.addr, c.port), to, append([]byte{}, b...))
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
	return nil
}

func (c *Conn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.host.net.mu.Lock()
		delete(c.host.conns, c.port)
		c.host.net.mu.Unlock()
	})
	return nil
}

func (n *Net) STUN(addr string) *Conn {
	ap := netip.MustParseAddrPort(addr)
	c := n.Host(ap.Addr().String()).Listen(ap.Port())
	go func() {
		buf := make([]byte, 1500)
		for {
			size, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if id, ok := stun.ParseRequest(buf[:size]); ok {
				c.WriteTo(stun.Response(id, from), from)
			}
		}
	}()
	return c
}
