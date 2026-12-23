package mesh

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"marmot/internal/netsim"
	"marmot/internal/wire"
)

const (
	meshPort   = 41820
	stunServer = "198.51.100.1:3478"
	stunOther  = "198.51.100.2:3478"
	settle     = 20 * time.Second
)

type world struct {
	t        *testing.T
	net      *netsim.Net
	network  wire.Network
	rootSeed wire.Key
}

func newWorld(t *testing.T) *world {
	t.Helper()
	network, rootSeed, err := wire.NewNetwork(netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, net: netsim.New(), network: network, rootSeed: rootSeed}
	for _, addr := range []string{stunServer, stunOther} {
		server := w.net.STUN(addr)
		t.Cleanup(func() { server.Close() })
	}
	return w
}

type identity struct {
	private wire.Key
	signing wire.Key
	cert    wire.Cert
}

func (w *world) identity(name string) identity {
	w.t.Helper()
	private, _ := wire.NewPrivateKey()
	signing, _ := wire.NewSigningSeed()
	cert, err := wire.IssueCert(w.rootSeed, private.Public(), signing.SigningPublic(), name, time.Now())
	if err != nil {
		w.t.Fatal(err)
	}
	return identity{private, signing, cert}
}

func (id identity) record(seq uint64, endpoints ...string) wire.Record {
	rec := wire.NewRecord(id.cert)
	rec.Seq = seq
	for _, ep := range endpoints {
		rec.Endpoints = append(rec.Endpoints, netip.MustParseAddrPort(ep))
	}
	rec.Sign(id.signing)
	return rec
}

type member struct {
	*Node
	identity
	name     string
	addr4    netip.Addr
	tun      *tuntest.ChannelTUN
	arrivals chan []byte
	host     atomic.Pointer[netsim.Host]
	local    atomic.Pointer[netip.Addr]
	socket   *SwappableConn
}

func (m *member) attach(host *netsim.Host) {
	local := netip.MustParseAddr(hostAddrs[host])
	m.local.Store(&local)
	m.host.Store(host)
}

func (m *member) moveTo(host *netsim.Host) {
	m.attach(host)
	m.socket.Swap()
	m.NetworkChanged()
}

type setup struct {
	known     []wire.Record
	invites   Invites
	admin     bool
	frugal    bool
	roams     bool
	directory Directory
}

func at(m *member, addr string) Bootstrap { return Bootstrap{Key: m.Key(), Addr: addr} }

func (w *world) join(name string, host *netsim.Host, bootstrap ...Bootstrap) *member {
	w.t.Helper()
	return w.start(w.identity(name), host, setup{}, bootstrap...)
}

func (w *world) start(id identity, host *netsim.Host, s setup, bootstrap ...Bootstrap) *member {
	w.t.Helper()
	name := id.cert.Name
	m := &member{identity: id, name: name, tun: tuntest.NewChannelTUN(), arrivals: make(chan []byte, 64)}
	m.attach(host)
	var socket PacketConn = host.Listen(meshPort)
	if s.roams {
		m.socket = NewSwappableConn(socket, func() (PacketConn, error) { return m.host.Load().Listen(meshPort), nil })
		socket = m.socket
	}
	cfg := Config{
		Network:    w.network,
		PrivateKey: id.private,
		SignKey:    id.signing,
		Cert:       id.cert,
		Conn:       socket,
		Port:       meshPort,
		STUN:       []string{stunServer, stunOther},
		Bootstrap:  bootstrap,
		Known:      s.known,
		Invites:    s.invites,
		Frugal:     s.frugal,
		Directory:  s.directory,
		LocalAddrs: func() []netip.Addr { return []netip.Addr{*m.local.Load()} },
		Timing:     DefaultTiming().Faster(20),
		Logf:       func(format string, args ...any) { w.t.Logf(name+": "+format, args...) },
	}
	if s.admin {
		cfg.RootKey = &w.rootSeed
	}
	node, err := Start(cfg, m.tun.TUN())
	if err != nil {
		w.t.Fatal(err)
	}
	m.Node = node
	m.addr4 = w.network.Addr4(node.Key())
	go func() {
		for packet := range m.tun.Inbound {
			select {
			case m.arrivals <- packet:
			default:
			}
		}
	}()
	w.t.Cleanup(node.Close)
	return m
}

var hostAddrs = map[*netsim.Host]string{}

func (w *world) public(ip string) *netsim.Host {
	h := w.net.Host(ip)
	hostAddrs[h] = ip
	return h
}

func (w *world) behind(nat *netsim.NAT, ip string) *netsim.Host {
	h := nat.Host(ip)
	hostAddrs[h] = ip
	return h
}

func (m *member) peer(other *member) PeerStatus {
	for _, p := range m.Status().Peers {
		if p.Key == other.Key() {
			return p
		}
	}
	return PeerStatus{Path: "unknown"}
}

func (w *world) awaitPath(from, to *member, want string) PeerStatus {
	w.t.Helper()
	deadline := time.Now().Add(settle)
	for {
		p := from.peer(to)
		if p.Path == want {
			return p
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("%s -> %s: path is %q (%v via %q), want %q", from.name, to.name, p.Path, p.Addr, p.Via, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (w *world) awaitBoth(a, b *member, want string) {
	w.t.Helper()
	w.awaitPath(a, b, want)
	w.awaitPath(b, a, want)
}

func (w *world) delivers(from, to *member, patience time.Duration) bool {
	deadline := time.Now().Add(patience)
	for {
		sent := tuntest.Ping(to.addr4, from.addr4)
		from.tun.Outbound <- sent
		timeout := time.After(500 * time.Millisecond)
		for waiting := true; waiting; {
			select {
			case got := <-to.arrivals:
				if bytes.Equal(got, sent) {
					return true
				}
			case <-timeout:
				waiting = false
			}
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

func (w *world) ping(from, to *member) {
	w.t.Helper()
	if !w.delivers(from, to, settle) {
		w.t.Fatalf("no packet from %s reached %s through the tunnel", from.name, to.name)
	}
}

func (w *world) pingBoth(a, b *member) {
	w.t.Helper()
	w.ping(a, b)
	w.ping(b, a)
}

const hub = "203.0.113.1:41820"

func TestPublicHostsConnectDirectly(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	b := w.join("b", w.public("203.0.113.2"), at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	w.pingBoth(a, b)
	if nat := a.Status().NAT; nat != "open" {
		t.Fatalf("public host classified its NAT as %q", nat)
	}
}

func TestPeersBehindConeNATsPunchThrough(t *testing.T) {
	w := newWorld(t)
	c := w.join("c", w.public("203.0.113.1"))
	a := w.join("a", w.behind(w.net.NAT("203.0.113.10", netsim.PortRestricted), "192.168.1.2"), at(c, hub))
	b := w.join("b", w.behind(w.net.NAT("203.0.113.20", netsim.PortRestricted), "192.168.1.2"), at(c, hub))
	w.awaitBoth(a, b, PathDirect)
	if got := a.peer(b).Addr.Addr().String(); got != "203.0.113.20" {
		t.Fatalf("a reaches b at %s, want b's NAT address", got)
	}
	w.pingBoth(a, b)
	if nat := a.Status().NAT; nat != "cone" {
		t.Fatalf("cone NAT classified as %q", nat)
	}
}

func TestSymmetricNATsFallBackToRelay(t *testing.T) {
	w := newWorld(t)
	c := w.join("c", w.public("203.0.113.1"))
	a := w.join("a", w.behind(w.net.NAT("203.0.113.10", netsim.Symmetric), "192.168.1.2"), at(c, hub))
	b := w.join("b", w.behind(w.net.NAT("203.0.113.20", netsim.Symmetric), "192.168.1.2"), at(c, hub))
	w.awaitBoth(a, b, PathRelay)
	if via := a.peer(b).Via; via != "c" {
		t.Fatalf("a relays to b via %q, want c", via)
	}
	w.pingBoth(a, b)
	if c.Status().Relayed == 0 {
		t.Fatal("c carried no relayed packets")
	}
	if nat := a.Status().NAT; nat != "symmetric" {
		t.Fatalf("symmetric NAT classified as %q", nat)
	}
	if path := a.peer(b).Path; path != PathRelay {
		t.Fatalf("path drifted to %q", path)
	}
}

func TestFrugalDeviceIsNeverARelay(t *testing.T) {
	w := newWorld(t)
	phone := w.start(w.identity("phone"), w.public("203.0.113.1"), setup{frugal: true})
	a := w.join("a", w.behind(w.net.NAT("203.0.113.10", netsim.Symmetric), "192.168.1.2"), at(phone, hub))
	b := w.join("b", w.behind(w.net.NAT("203.0.113.20", netsim.Symmetric), "192.168.1.2"), at(phone, hub))
	w.awaitBoth(a, phone, PathDirect)
	w.awaitBoth(b, phone, PathDirect)
	w.awaitPath(a, b, PathNone)
	time.Sleep(DefaultTiming().Faster(20).Trust * 2)
	if path := a.peer(b).Path; path != PathNone {
		t.Fatalf("a reaches b by %q with only a frugal device between them", path)
	}
	c := w.join("c", w.public("203.0.113.2"), at(phone, hub))
	w.awaitBoth(a, b, PathRelay)
	if via := a.peer(b).Via; via != "c" {
		t.Fatalf("a relays to b via %q, want c", via)
	}
	w.pingBoth(a, b)
	if carried := phone.Status().Relayed; carried != 0 {
		t.Fatalf("the frugal device carried %d packets for others", carried)
	}
	if c.Status().Relayed == 0 {
		t.Fatal("c carried no relayed packets")
	}
}

func TestFrugalDeviceHoldsItsPathsAndRecoversFromANetworkChange(t *testing.T) {
	w := newWorld(t)
	c := w.join("c", w.public("203.0.113.1"))
	phone := w.start(w.identity("phone"), w.behind(w.net.NAT("203.0.113.10", netsim.FullCone), "192.168.1.2"), setup{frugal: true}, at(c, hub))
	w.awaitBoth(phone, c, PathDirect)
	time.Sleep(DefaultTiming().Faster(20).Trust * frugalTrustFactor * 2)
	if path := c.peer(phone).Path; path != PathDirect {
		t.Fatalf("the path to the frugal device decayed to %q between slow keepalives", path)
	}
	w.pingBoth(phone, c)
	phone.NetworkChanged()
	w.awaitBoth(phone, c, PathDirect)
	w.pingBoth(phone, c)
}

func TestPeersFollowAFrugalDeviceToANewNetworkWithinSeconds(t *testing.T) {
	w := newWorld(t)
	c := w.join("c", w.public("203.0.113.1"))
	wifi := w.behind(w.net.NAT("203.0.113.10", netsim.FullCone), "192.168.1.2")
	cellular := w.behind(w.net.NAT("203.0.113.20", netsim.FullCone), "10.20.0.2")
	phone := w.start(w.identity("phone"), wifi, setup{frugal: true, roams: true}, at(c, hub))
	w.awaitBoth(phone, c, PathDirect)
	w.pingBoth(phone, c)

	phone.moveTo(cellular)
	timing := DefaultTiming().Faster(20)
	unaided := timing.Trust * frugalTrustFactor
	deadline := time.Now().Add(unaided / 2)
	for c.peer(phone).Addr.Addr() != netip.MustParseAddr("203.0.113.20") {
		if time.Now().After(deadline) {
			t.Fatalf("c still sends to the phone at %v, its address before it moved", c.peer(phone).Addr)
		}
		time.Sleep(timing.Tick)
	}
	w.pingBoth(phone, c)
}

func TestADeviceThatWentAwayIsNotShownAsRelayed(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	b := w.join("b", w.public("203.0.113.2"), at(a, hub))
	gone := w.join("gone", w.public("203.0.113.3"), at(a, hub))
	w.awaitBoth(a, gone, PathDirect)
	w.awaitBoth(b, gone, PathDirect)
	gone.Close()
	w.awaitPath(a, gone, PathNone)
	w.awaitPath(b, gone, PathNone)
	time.Sleep(DefaultTiming().Faster(20).Trust * 2)
	if path := a.peer(gone).Path; path != PathNone {
		t.Fatalf("a shows the absent device as %q", path)
	}
}

func TestPortForwardedHomeDeviceRelays(t *testing.T) {
	w := newWorld(t)
	home := w.net.NAT("203.0.113.30", netsim.PortRestricted)
	home.Forward(41820, "192.168.7.5:41820")
	relay := w.join("relay", w.behind(home, "192.168.7.5"))
	front := at(relay, "203.0.113.30:41820")
	a := w.join("a", w.behind(w.net.NAT("203.0.113.10", netsim.Symmetric), "192.168.1.2"), front)
	b := w.join("b", w.behind(w.net.NAT("203.0.113.20", netsim.Symmetric), "192.168.1.2"), front)
	w.awaitBoth(a, relay, PathDirect)
	w.awaitBoth(b, relay, PathDirect)
	w.awaitBoth(a, b, PathRelay)
	w.pingBoth(a, b)
	w.pingBoth(a, relay)
}

func TestRelayTakesOverWhenDirectPathDiesAndHandsBack(t *testing.T) {
	w := newWorld(t)
	c := w.join("c", w.public("203.0.113.1"))
	a := w.join("a", w.behind(w.net.NAT("203.0.113.10", netsim.PortRestricted), "192.168.1.2"), at(c, hub))
	b := w.join("b", w.behind(w.net.NAT("203.0.113.20", netsim.PortRestricted), "192.168.1.2"), at(c, hub))
	w.awaitBoth(a, b, PathDirect)
	w.pingBoth(a, b)

	w.net.Block("203.0.113.10", "203.0.113.20")
	w.awaitBoth(a, b, PathRelay)
	w.pingBoth(a, b)

	w.net.Unblock("203.0.113.10", "203.0.113.20")
	w.awaitBoth(a, b, PathDirect)
	w.pingBoth(a, b)
}

func TestSameLANUsesPrivateAddresses(t *testing.T) {
	w := newWorld(t)
	c := w.join("c", w.public("203.0.113.1"))
	lan := w.net.NAT("203.0.113.10", netsim.PortRestricted)
	a := w.join("a", w.behind(lan, "192.168.1.2"), at(c, hub))
	b := w.join("b", w.behind(lan, "192.168.1.3"), at(c, hub))
	w.awaitBoth(a, b, PathDirect)
	if got := a.peer(b).Addr.String(); got != "192.168.1.3:41820" {
		t.Fatalf("a reaches b at %s, want the LAN address", got)
	}
	w.pingBoth(a, b)
}

func TestRememberedPeersReconnectWithoutBootstrap(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	id := w.identity("b")
	host := w.public("203.0.113.2")
	b := w.start(id, host, setup{}, at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	remembered := b.Records()
	b.Close()
	w.awaitPath(a, b, PathNone)

	b = w.start(id, host, setup{known: remembered})
	w.awaitBoth(a, b, PathDirect)
	w.pingBoth(a, b)
}

func TestPeerWithNoAdvertisedAddressIsReachedWhereItCalledFrom(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	w.net.Block("203.0.113.2", "198.51.100.1")
	w.net.Block("203.0.113.2", "198.51.100.2")
	hidden := w.net.Host("203.0.113.2")
	hostAddrs[hidden] = "192.168.50.2"
	b := w.join("b", hidden, at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	w.pingBoth(a, b)
}

func TestLongAbsentDevicesFindEachOtherFromStaleRecords(t *testing.T) {
	w := newWorld(t)
	idA, idB := w.identity("a"), w.identity("b")
	longAgo := uint64(time.Now().Add(-90 * 24 * time.Hour).UnixMilli())
	a := w.start(idA, w.public("203.0.113.1"), setup{known: []wire.Record{idB.record(longAgo, "203.0.113.2:41820")}})
	if peers := len(a.Status().Peers); peers != 0 {
		t.Fatalf("a treats %d expired records as live peers", peers)
	}
	b := w.start(idB, w.public("203.0.113.2"), setup{known: []wire.Record{idA.record(longAgo, hub)}})
	w.awaitBoth(a, b, PathDirect)
	w.pingBoth(a, b)
}

func TestDeviceWhoseClockWentBackwardsStillPublishesNewerRecords(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	b := w.join("b", w.public("203.0.113.2"), at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	ahead := uint64(time.Now().Add(48 * time.Hour).UnixMilli())
	a.engine.mu.Lock()
	a.engine.acceptRecord(b.record(ahead, "198.51.100.99:1"), b.Key(), netip.AddrPort{}, time.Now())
	a.engine.mu.Unlock()
	deadline := time.Now().Add(settle)
	for {
		a.engine.mu.Lock()
		seq := a.engine.peers[b.Key()].rec.Seq
		a.engine.mu.Unlock()
		if seq > ahead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("b never published past the record from its own future")
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.awaitBoth(a, b, PathDirect)
}

func TestIPv4CollisionGoesToTheLowestKeyAndIPv6StaysUnique(t *testing.T) {
	w := newWorld(t)
	w.network.Subnet = netip.MustParsePrefix("10.200.7.0/24")
	now := uint64(time.Now().UnixMilli())
	var known []wire.Record
	for i := 0; i < 400; i++ {
		known = append(known, w.identity("n").record(now))
	}
	a := w.start(w.identity("a"), w.public("203.0.113.1"), setup{known: known})
	status := a.Status()
	owners := map[netip.Addr]wire.Key{}
	lowest := map[netip.Addr]wire.Key{status.Addr4: status.Key}
	addr6 := map[netip.Addr]bool{status.Addr6: true}
	if status.Owns4 {
		owners[status.Addr4] = status.Key
	}
	if len(status.Peers) != 400 {
		t.Fatalf("loaded %d remembered peers, want 400", len(status.Peers))
	}
	for _, p := range status.Peers {
		if current, seen := lowest[p.Addr4]; !seen || p.Key.Less(current) {
			lowest[p.Addr4] = p.Key
		}
		if p.Owns4 {
			if _, taken := owners[p.Addr4]; taken {
				t.Fatalf("%v has two owners", p.Addr4)
			}
			owners[p.Addr4] = p.Key
		}
		if addr6[p.Addr6] {
			t.Fatalf("%v assigned twice", p.Addr6)
		}
		addr6[p.Addr6] = true
	}
	if len(owners) == len(status.Peers)+1 {
		t.Fatal("expected collisions in a /24 holding 401 devices")
	}
	for addr, key := range lowest {
		if owners[addr] != key {
			t.Fatalf("%v is owned by %v, want the lowest key %v", addr, owners[addr].Short(), key.Short())
		}
	}
}

func (m *member) inject(sender *member, typ byte, payload []byte) {
	m.engine.handleControl(typ, sender.Key(), payload, netip.MustParseAddrPort("203.0.113.250:41820"), time.Now())
}

func TestMemberCannotPublishAnotherMembersRecord(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	b := w.join("b", w.public("203.0.113.2"), at(a, hub))
	mallory := w.join("mallory", w.public("203.0.113.3"), at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	w.awaitBoth(a, mallory, PathDirect)

	forged := wire.NewRecord(b.cert)
	forged.Seq = 1 << 61
	forged.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("203.0.113.3:41820")}
	forged.Sign(mallory.signing)
	a.inject(mallory, wire.TypeRecord, forged.Append(nil))

	renamed := wire.NewRecord(mallory.cert)
	renamed.Cert.Name = "b"
	renamed.Seq = uint64(time.Now().Add(time.Hour).UnixMilli())
	renamed.Sign(mallory.signing)
	a.inject(mallory, wire.TypeRecord, renamed.Append(nil))

	seen := a.peer(b)
	if seen.Path != PathDirect || seen.Addr.Addr().String() != "203.0.113.2" {
		t.Fatalf("a now reaches b at %v (%s)", seen.Addr, seen.Path)
	}
	if name := a.peer(mallory).Name; name != "mallory" {
		t.Fatalf("mallory renamed itself to %q", name)
	}
	w.pingBoth(a, b)
}

func TestRevokedDeviceIsCutOffEverywhere(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	b := w.join("b", w.public("203.0.113.2"), at(a, hub))
	lost := w.join("lost", w.public("203.0.113.3"), at(a, hub))
	w.awaitBoth(a, lost, PathDirect)
	w.awaitBoth(b, lost, PathDirect)
	w.pingBoth(b, lost)

	list, err := wire.Revocations{}.With(w.rootSeed, lost.Key())
	if err != nil {
		t.Fatal(err)
	}
	a.ApplyRevocations(list)
	w.awaitPath(a, lost, "unknown")
	w.awaitPath(b, lost, "unknown")

	if w.delivers(lost, b, time.Second) || w.delivers(b, lost, time.Second) {
		t.Fatal("traffic still flows between b and the revoked device")
	}
	time.Sleep(time.Second)
	if a.peer(lost).Path != "unknown" || b.peer(lost).Path != "unknown" {
		t.Fatal("the revoked device talked its way back in")
	}
	if revoked := b.Status().Revoked; len(revoked) != 1 || revoked[0] != lost.Key() {
		t.Fatalf("b's revocation list is %v", revoked)
	}

	late := w.join("late", w.public("203.0.113.4"), at(a, hub))
	w.awaitBoth(late, b, PathDirect)
	if late.peer(lost).Path != "unknown" {
		t.Fatal("a device that joined later learned about the revoked one")
	}
	w.pingBoth(a, b)
}

func TestRevocationNotSignedByTheRootIsIgnored(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	b := w.join("b", w.public("203.0.113.2"), at(a, hub))
	mallory := w.join("mallory", w.public("203.0.113.3"), at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	w.awaitBoth(a, mallory, PathDirect)
	forged, _ := wire.Revocations{}.With(mallory.signing, b.Key())
	a.inject(mallory, wire.TypeRevocations, forged.Append(nil))
	if a.peer(b).Path != PathDirect || len(a.Status().Revoked) != 0 {
		t.Fatal("a member expelled another member")
	}
}

func TestDeviceCertifiedByAnotherNetworkIsIgnored(t *testing.T) {
	w := newWorld(t)
	a := w.join("a", w.public("203.0.113.1"))
	elsewhere := newWorld(t)
	elsewhere.net = w.net
	intruder := elsewhere.join("intruder", w.public("203.0.113.66"), at(a, hub))
	b := w.join("b", w.public("203.0.113.2"), at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	time.Sleep(500 * time.Millisecond)
	if peers := len(a.Status().Peers); peers != 1 {
		t.Fatalf("a knows %d peers, want only b", peers)
	}
	if peers := len(intruder.Status().Peers); peers != 0 {
		t.Fatalf("intruder learned %d peers", peers)
	}
}

type memoryInvites struct {
	mu      sync.Mutex
	pending map[wire.InviteID]PendingInvite
	claimed map[wire.InviteID]wire.Key
}

func (m *memoryInvites) Pending(id wire.InviteID) (PendingInvite, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pending, ok := m.pending[id]
	return pending, ok
}

func (m *memoryInvites) Claim(id wire.InviteID, joiner wire.Key) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, taken := m.claimed[id]; !taken {
		m.claimed[id] = joiner
	}
	return m.claimed[id] == joiner
}

func TestInviteAdmitsExactlyOneDeviceUnderTheNameTheAdminChose(t *testing.T) {
	w := newWorld(t)
	store := &memoryInvites{pending: map[wire.InviteID]PendingInvite{}, claimed: map[wire.InviteID]wire.Key{}}
	a := w.start(w.identity("a"), w.public("203.0.113.1"), setup{invites: store, admin: true})
	invite, _ := wire.NewInvite(a.Key(), []string{hub})
	store.pending[invite.ID()] = PendingInvite{Token: invite.Token, Name: "phone"}

	fresh := func() (wire.Key, wire.Key) {
		private, _ := wire.NewPrivateKey()
		signing, _ := wire.NewSigningSeed()
		return private, signing
	}
	firstKey, firstSeed := fresh()
	secondKey, secondSeed := fresh()
	firstHost, secondHost := w.public("203.0.113.2"), w.public("203.0.113.3")
	patience := 2 * time.Second

	grant, err := Enrol(firstHost.Listen(5000), invite, firstKey, firstSeed, nil, patience)
	if err != nil || grant.Network != w.network || grant.Cert.Name != "phone" || grant.RootKey != nil {
		t.Fatalf("first device was not admitted as phone: %+v %v", grant, err)
	}
	if _, err := Enrol(secondHost.Listen(5000), invite, secondKey, secondSeed, nil, patience); err == nil {
		t.Fatal("a second device joined with a used invite")
	}
	if _, err := Enrol(firstHost.Listen(5001), invite, firstKey, firstSeed, nil, patience); err != nil {
		t.Fatalf("the admitted device could not retry after a lost answer: %v", err)
	}
	unissued, _ := wire.NewInvite(a.Key(), []string{hub})
	if _, err := Enrol(secondHost.Listen(5001), unissued, secondKey, secondSeed, nil, patience); err == nil {
		t.Fatal("a device joined with an invite the inviter never issued")
	}

	phone := w.start(identity{firstKey, firstSeed, grant.Cert}, firstHost, setup{}, at(a, hub))
	w.awaitBoth(a, phone, PathDirect)
	w.pingBoth(a, phone)
	if name := a.peer(phone).Name; name != "phone" {
		t.Fatalf("a knows the new device as %q", name)
	}
}

func TestOnlyAnAdminCanAdmitDevices(t *testing.T) {
	w := newWorld(t)
	store := &memoryInvites{pending: map[wire.InviteID]PendingInvite{}, claimed: map[wire.InviteID]wire.Key{}}
	a := w.start(w.identity("a"), w.public("203.0.113.1"), setup{invites: store})
	invite, _ := wire.NewInvite(a.Key(), []string{hub})
	store.pending[invite.ID()] = PendingInvite{Token: invite.Token, Name: "phone"}
	private, _ := wire.NewPrivateKey()
	signing, _ := wire.NewSigningSeed()
	if _, err := Enrol(w.public("203.0.113.2").Listen(5000), invite, private, signing, nil, time.Second); err == nil {
		t.Fatal("a device without the root key admitted another")
	}
}

func TestLiveSTUNThroughTheMeshSocket(t *testing.T) {
	servers := strings.Fields(os.Getenv("MARMOT_LIVE_STUN"))
	if len(servers) == 0 {
		t.Skip("set MARMOT_LIVE_STUN to a space-separated list of host:port to query real servers")
	}
	w := newWorld(t)
	id := w.identity("live")
	udp, port, err := ListenUDP(0)
	if err != nil {
		t.Fatal(err)
	}
	node, err := Start(Config{Network: w.network, PrivateKey: id.private, SignKey: id.signing, Cert: id.cert, Conn: udp, Port: port, STUN: servers}, tuntest.NewChannelTUN().TUN())
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	deadline := time.Now().Add(settle)
	for {
		status := node.Status()
		if len(status.Endpoints) > 0 && status.NAT != "unknown" {
			t.Logf("%d mapped endpoints learned through the mesh socket; nat %s", len(status.Endpoints), status.NAT)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no STUN answer reached the mesh socket: endpoints %d, nat %s", len(status.Endpoints), status.NAT)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
