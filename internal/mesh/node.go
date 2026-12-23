package mesh

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"marmot/internal/wire"
)

type Node struct {
	engine *Engine
	dev    *device.Device
}

func Start(cfg Config, tunDevice tun.Device) (*Node, error) {
	e := newEngine(cfg)
	logger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(format string, args ...any) { e.cfg.Logf("wireguard: "+format, args...) },
	}
	dev := device.NewDevice(tunDevice, &bind{e}, logger)
	if err := dev.IpcSet("private_key=" + cfg.PrivateKey.Hex() + "\n"); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard private key: %w", err)
	}
	e.mu.Lock()
	e.apply = dev.IpcSet
	e.mu.Unlock()
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard up: %w", err)
	}
	e.start()
	return &Node{engine: e, dev: dev}, nil
}

func (n *Node) Close() {
	n.engine.shutdown()
	n.dev.Close()
	n.engine.conn.Close()
}

func (n *Node) NetworkChanged() { n.engine.networkChanged() }

func (n *Node) Wait() <-chan struct{} { return n.dev.Wait() }

func (n *Node) Key() wire.Key { return n.engine.self }

func (n *Node) ApplyRevocations(next wire.Revocations) {
	n.engine.mu.Lock()
	n.engine.applyRevocations(next, netip.AddrPort{})
	n.engine.mu.Unlock()
}

func (n *Node) Records() []wire.Record {
	e := n.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]wire.Record, 0, len(e.peers))
	for _, p := range e.peers {
		out = append(out, p.rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key.Less(out[j].Key) })
	return out
}

type transfer struct {
	rx, tx    uint64
	handshake int64
}

func (n *Node) transfers() map[wire.Key]transfer {
	out := map[wire.Key]transfer{}
	text, err := n.dev.IpcGet()
	if err != nil {
		return out
	}
	var current wire.Key
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		name, value, _ := strings.Cut(scanner.Text(), "=")
		entry := out[current]
		switch name {
		case "public_key":
			raw, err := hex.DecodeString(value)
			if err == nil && len(raw) == 32 {
				copy(current[:], raw)
			}
			continue
		case "rx_bytes":
			entry.rx, _ = strconv.ParseUint(value, 10, 64)
		case "tx_bytes":
			entry.tx, _ = strconv.ParseUint(value, 10, 64)
		case "last_handshake_time_sec":
			entry.handshake, _ = strconv.ParseInt(value, 10, 64)
		default:
			continue
		}
		out[current] = entry
	}
	return out
}

func (n *Node) Status() Status { return n.status(n.transfers()) }

func (n *Node) Roster() Status { return n.status(nil) }

func (n *Node) status(transfers map[wire.Key]transfer) Status {
	e := n.engine
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	s := Status{
		Key:       e.self,
		Name:      e.cfg.Cert.Name,
		Addr6:     e.cfg.Network.Addr6(e.self),
		Addr4:     e.cfg.Network.Addr4(e.self),
		Owns4:     e.selfOwns4,
		Port:      e.cfg.Port,
		NAT:       e.natKind(now),
		Endpoints: append([]netip.AddrPort{}, e.record.Endpoints...),
		Bootstrap: []string{},
		Admin:     e.cfg.RootKey != nil,
		Revoked:   append([]wire.Key{}, e.revocations.Keys...),
		Relayed:   e.relayed.Load(),
		Directory: e.cfg.Directory != nil,
		Peers:     []PeerStatus{},
	}
	if !e.offeredAt.IsZero() {
		s.Offered = e.offeredAt.Unix()
	}
	for _, b := range e.cfg.Bootstrap {
		s.Bootstrap = append(s.Bootstrap, b.Addr)
	}
	for _, p := range e.peers {
		ps := PeerStatus{
			Key:           p.key,
			Name:          p.rec.Name,
			Addr6:         e.cfg.Network.Addr6(p.key),
			Addr4:         e.cfg.Network.Addr4(p.key),
			Owns4:         p.owns4,
			Frugal:        p.rec.Frugal(),
			Path:          PathNone,
			Endpoints:     append([]netip.AddrPort{}, p.rec.Endpoints...),
			RxBytes:       transfers[p.key].rx,
			TxBytes:       transfers[p.key].tx,
			LastHandshake: transfers[p.key].handshake,
		}
		if !p.lastHeard.IsZero() {
			ps.LastSeen = p.lastHeard.Unix()
		}
		if r := p.ep.route.Load(); r != nil {
			ps.Addr = r.addr
			ps.Path = PathDirect
			if c := p.cands[r.addr]; c != nil {
				ps.RTTMicros = c.rtt.Microseconds()
			}
			if r.relayed {
				ps.Path = PathRelay
				ps.Via = e.nameOf(r.via)
				ps.RTTMicros = 0
			}
		}
		s.Peers = append(s.Peers, ps)
	}
	sort.Slice(s.Peers, func(i, j int) bool {
		if s.Peers[i].Name != s.Peers[j].Name {
			return s.Peers[i].Name < s.Peers[j].Name
		}
		return s.Peers[i].Key.Less(s.Peers[j].Key)
	})
	return s
}

type udpConn struct{ *net.UDPConn }

func ListenUDP(port uint16) (PacketConn, uint16, error) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	c.SetReadBuffer(4 << 20)
	c.SetWriteBuffer(4 << 20)
	return udpConn{c}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (c udpConn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	n, from, err := c.ReadFromUDPAddrPort(b)
	return n, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), err
}

func (c udpConn) WriteTo(b []byte, to netip.AddrPort) error {
	_, err := c.WriteToUDPAddrPort(b, to)
	return err
}
