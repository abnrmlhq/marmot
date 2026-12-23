package mesh

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"marmot/internal/wire"
)

type endpoint struct {
	key   wire.Key
	addr6 netip.Addr
	route atomic.Pointer[route]
}

func (ep *endpoint) ClearSrc()           {}
func (ep *endpoint) SrcToString() string { return "" }
func (ep *endpoint) DstToString() string { return ep.key.String() }
func (ep *endpoint) DstToBytes() []byte  { return ep.key[:] }
func (ep *endpoint) DstIP() netip.Addr   { return ep.addr6 }
func (ep *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (e *Engine) endpointFor(key wire.Key) *endpoint {
	e.epMu.Lock()
	defer e.epMu.Unlock()
	ep := e.endpoints[key]
	if ep == nil {
		ep = &endpoint{key: key, addr6: e.cfg.Network.Addr6(key)}
		e.endpoints[key] = ep
	}
	return ep
}

type bind struct{ e *Engine }

func (b *bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.e.bindClosed.Store(false)
	if !b.e.closed.Load() {
		b.e.conn.SetReadDeadline(time.Time{})
	}
	scratch := make([]byte, 0, 2048)
	limiters := &limiters{joins: newSourceLimiter(joinsPerSource), strangers: newSourceLimiter(strangersPerSource)}
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		return b.e.receive(scratch, limiters, packets, sizes, eps)
	}
	return []conn.ReceiveFunc{receive}, b.e.cfg.Port, nil
}

func (b *bind) Close() error {
	b.e.bindClosed.Store(true)
	b.e.conn.SetReadDeadline(time.Unix(1, 0))
	return nil
}

func (b *bind) SetMark(uint32) error { return nil }

func (b *bind) BatchSize() int { return conn.IdealBatchSize }

func (b *bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	key, err := wire.ParseKey(s)
	if err != nil {
		return nil, err
	}
	return b.e.endpointFor(key), nil
}

func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	target, ok := ep.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	r := target.route.Load()
	if r == nil {
		return nil
	}
	if !r.relayed {
		for _, buf := range bufs {
			b.e.conn.WriteTo(buf, r.addr)
		}
		return nil
	}
	for _, buf := range bufs {
		b.e.send(wire.TypeRelay, r.via, r.addr, target.key[:], buf)
	}
	return nil
}

func isWireGuard(packet []byte) bool {
	return len(packet) >= 4 && packet[0] >= 1 && packet[0] <= 4 && packet[1] == 0 && packet[2] == 0 && packet[3] == 0
}

func (e *Engine) receive(scratch []byte, limits *limiters, packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	for {
		n, from, err := e.conn.ReadFrom(packets[0])
		if err != nil {
			if e.closed.Load() || e.bindClosed.Load() || errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				e.cfg.Logf("udp receive: %v", err)
			}
			time.Sleep(time.Millisecond)
			continue
		}
		packet := packets[0][:n]
		switch {
		case wire.IsControl(packet):
			sender := wire.Sender(packet)
			if sender == e.self {
				continue
			}
			e.mu.Lock()
			known := e.peers[sender] != nil
			banned := e.revocations.Has(sender)
			e.mu.Unlock()
			if banned || (!known && !limits.strangers.allow(from.Addr(), time.Now())) {
				continue
			}
			typ, payload, ok := e.sealer.Open(scratch, packet, known)
			if !ok || (!known && typ != wire.TypeRecord) {
				continue
			}
			if typ != wire.TypeRelay && typ != wire.TypeRelayed {
				e.handleControl(typ, sender, payload, from, time.Now())
				continue
			}
			inner, ep := e.handleRelay(typ, sender, payload)
			if ep == nil {
				continue
			}
			sizes[0] = copy(packets[0], inner)
			eps[0] = ep
			return 1, nil
		case isWireGuard(packet):
			e.mu.Lock()
			p := e.byAddr[from]
			e.mu.Unlock()
			if p == nil {
				continue
			}
			sizes[0] = n
			eps[0] = p.ep
			return 1, nil
		case wire.IsJoinRequest(packet):
			if limits.joins.allow(from.Addr(), time.Now()) {
				e.handleJoin(packet, from)
			}
		default:
			e.handleSTUN(packet, time.Now())
		}
	}
}

func (e *Engine) handleRelay(typ byte, sender wire.Key, payload []byte) ([]byte, *endpoint) {
	if len(payload) < 32 || !isWireGuard(payload[32:]) {
		return nil, nil
	}
	var named wire.Key
	copy(named[:], payload[:32])
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.peers[named]
	if p == nil {
		return nil, nil
	}
	if typ == wire.TypeRelayed {
		p.lastHeard = time.Now()
		e.hint(p)
		return payload[32:], p.ep
	}
	if p.best.IsValid() && !e.cfg.Frugal {
		e.send(wire.TypeRelayed, named, p.best, sender[:], payload[32:])
		e.relayed.Add(1)
	}
	return nil, nil
}
