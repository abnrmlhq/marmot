package mesh

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"marmot/internal/stun"
	"marmot/internal/wire"
)

const (
	maxLearnedCandidates  = 16
	maxHints              = 32
	frugalKeepaliveFactor = 4
	frugalTrustFactor     = 3
)

type route struct {
	addr    netip.AddrPort
	relayed bool
	via     wire.Key
}

type candidate struct {
	learned   bool
	pending   bool
	txid      [wire.TxIDLen]byte
	sentAt    time.Time
	lastPong  time.Time
	lastAlive time.Time
	rtt       time.Duration
}

type peer struct {
	key       wire.Key
	ep        *endpoint
	rec       wire.Record
	cands     map[netip.AddrPort]*candidate
	best      netip.AddrPort
	nextProbe time.Time
	lastProbe time.Time
	backoff   time.Duration
	lastHeard time.Time
	lastHello time.Time
	applied   string
	owns4     bool
	lostAt    time.Time
	nextSeek  time.Time
	seekGap   time.Duration
}

type stunQuery struct {
	server netip.AddrPort
	sentAt time.Time
}

type stunResult struct {
	mapped netip.AddrPort
	at     time.Time
}

type sighting struct {
	first time.Time
	last  time.Time
}

type Engine struct {
	cfg    Config
	t      Timing
	self   wire.Key
	sealer *wire.Sealer
	conn   PacketConn

	closed     atomic.Bool
	bindClosed atomic.Bool
	relayed    atomic.Uint64
	kick       chan struct{}
	stop       chan struct{}
	loops      sync.WaitGroup
	buffers    sync.Pool

	epMu      sync.Mutex
	endpoints map[wire.Key]*endpoint

	mu          sync.Mutex
	peers       map[wire.Key]*peer
	byAddr      map[netip.AddrPort]*peer
	record      wire.Record
	recordAt    time.Time
	selfOwns4   bool
	local       []netip.Addr
	localAt     time.Time
	stunPending map[stun.TxID]stunQuery
	stunSeen    map[netip.AddrPort]stunResult
	observed    map[netip.AddrPort]*sighting
	resolved    map[string][]netip.AddrPort
	lastGossip  time.Time
	lastSTUN    time.Time
	seqFloor    uint64
	hints       map[wire.Key][]netip.AddrPort
	revocations wire.Revocations
	revoked     bool
	pendingConf []string
	dirty       bool
	apply       func(string) error

	offered      []netip.AddrPort
	offeredAt    time.Time
	offerTried   time.Time
	offerFailing bool
}

func newEngine(cfg Config) *Engine {
	if cfg.Timing.Tick == 0 {
		cfg.Timing = DefaultTiming()
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Resolve == nil {
		cfg.Resolve = resolveHostPort
	}
	self := cfg.PrivateKey.Public()
	e := &Engine{
		cfg:         cfg,
		t:           cfg.Timing,
		self:        self,
		sealer:      wire.NewSealer(cfg.PrivateKey),
		conn:        cfg.Conn,
		kick:        make(chan struct{}, 1),
		stop:        make(chan struct{}),
		endpoints:   map[wire.Key]*endpoint{},
		peers:       map[wire.Key]*peer{},
		byAddr:      map[netip.AddrPort]*peer{},
		stunPending: map[stun.TxID]stunQuery{},
		stunSeen:    map[netip.AddrPort]stunResult{},
		observed:    map[netip.AddrPort]*sighting{},
		resolved:    map[string][]netip.AddrPort{},
		hints:       map[wire.Key][]netip.AddrPort{},
		selfOwns4:   true,
	}
	e.buffers.New = func() any {
		b := make([]byte, 0, 2048)
		return &b
	}
	e.record = wire.NewRecord(cfg.Cert)
	if cfg.Revocations.Valid(cfg.Network.Root) {
		e.revocations = cfg.Revocations
	}
	for _, name := range e.lookupNames() {
		if ap, err := netip.ParseAddrPort(name); err == nil {
			e.resolved[name] = []netip.AddrPort{ap}
		}
	}
	now := time.Now()
	for _, rec := range cfg.Known {
		e.acceptRecord(rec, rec.Key, netip.AddrPort{}, now)
		stale := e.peers[rec.Key] == nil && rec.Key != self && rec.Valid(cfg.Network.Root) && !e.revocations.Has(rec.Key)
		if stale && len(e.hints) < maxHints {
			e.hints[rec.Key] = rec.Endpoints
		}
	}
	e.dirty = false
	return e
}

func (e *Engine) lookupNames() []string {
	names := append(append([]string{}, e.cfg.STUN...), e.cfg.Advertise...)
	for _, b := range e.cfg.Bootstrap {
		names = append(names, b.Addr)
	}
	return names
}

func resolveHostPort(hostport string) []netip.AddrPort {
	if ap, err := netip.ParseAddrPort(hostport); err == nil {
		return []netip.AddrPort{ap}
	}
	host, portText, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil
	}
	out := make([]netip.AddrPort, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, netip.AddrPortFrom(addr.Unmap(), uint16(port)))
	}
	return out
}

func (e *Engine) start() {
	e.loops.Add(2)
	go e.runTicks()
	go e.runResolver()
	if e.cfg.Directory != nil {
		e.loops.Add(1)
		go e.runDirectory()
	}
}

func (e *Engine) shutdown() {
	if e.closed.Swap(true) {
		return
	}
	close(e.stop)
	e.conn.SetReadDeadline(time.Unix(1, 0))
	e.loops.Wait()
}

func (e *Engine) runTicks() {
	defer e.loops.Done()
	ticker := time.NewTicker(e.t.Tick)
	defer ticker.Stop()
	for {
		e.tick(time.Now())
		select {
		case <-e.stop:
			return
		case <-ticker.C:
		case <-e.kick:
		}
	}
}

func (e *Engine) runResolver() {
	defer e.loops.Done()
	for {
		for _, name := range e.lookupNames() {
			if _, err := netip.ParseAddrPort(name); err == nil {
				continue
			}
			addrs := e.cfg.Resolve(name)
			if len(addrs) == 0 {
				continue
			}
			e.mu.Lock()
			e.resolved[name] = addrs
			e.mu.Unlock()
		}
		select {
		case <-e.stop:
			return
		case <-time.After(e.t.Resolve):
		}
	}
}

func (e *Engine) wake() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

func (e *Engine) send(typ byte, to wire.Key, addr netip.AddrPort, parts ...[]byte) {
	buf := e.buffers.Get().(*[]byte)
	if sealed, ok := e.sealer.Seal(*buf, to, typ, parts...); ok {
		*buf = sealed
		e.conn.WriteTo(sealed, addr)
	}
	e.buffers.Put(buf)
}

func (e *Engine) hello(to wire.Key, addr netip.AddrPort) {
	if e.record.Seq != 0 {
		e.send(wire.TypeRecord, to, addr, e.record.Append(nil))
	}
}

func (e *Engine) tick(now time.Time) {
	e.mu.Lock()
	if e.localAt.IsZero() || now.Sub(e.localAt) >= e.t.Gossip {
		e.localAt = now
		if e.cfg.LocalAddrs != nil {
			e.local = e.cfg.LocalAddrs()
		}
	}
	e.sendSTUN(now)
	for _, p := range e.peers {
		e.probe(p, now)
	}
	e.expire(now)
	e.updateRoutes()
	e.refreshRecord(now)
	e.gossip(now)
	conf := e.pendingConf
	e.pendingConf = nil
	dirty := e.dirty
	e.dirty = false
	apply := e.apply
	revoked, revocations := e.revoked, e.revocations
	e.revoked = false
	e.mu.Unlock()
	if revoked && e.cfg.OnRevocations != nil {
		e.cfg.OnRevocations(revocations)
	}
	if apply != nil {
		for _, c := range conf {
			if err := apply(c); err != nil {
				e.cfg.Logf("wireguard config rejected: %v", err)
			}
		}
	}
	if dirty && e.cfg.OnChange != nil {
		e.cfg.OnChange()
	}
}

func (e *Engine) sendSTUN(now time.Time) {
	interval := e.t.STUN
	if !e.hasFreshSTUN(now) {
		interval = e.t.Probe * 2
	}
	if !e.lastSTUN.IsZero() && now.Sub(e.lastSTUN) < interval {
		return
	}
	e.lastSTUN = now
	for id, q := range e.stunPending {
		if now.Sub(q.sentAt) > 10*time.Second {
			delete(e.stunPending, id)
		}
	}
	for _, name := range e.cfg.STUN {
		var sent4, sent6 bool
		for _, server := range e.resolved[name] {
			is4 := server.Addr().Is4()
			if (is4 && sent4) || (!is4 && sent6) {
				continue
			}
			sent4 = sent4 || is4
			sent6 = sent6 || !is4
			id := stun.NewTxID()
			e.stunPending[id] = stunQuery{server: server, sentAt: now}
			e.conn.WriteTo(stun.Request(id), server)
		}
	}
}

func (e *Engine) hasFreshSTUN(now time.Time) bool {
	for _, r := range e.stunSeen {
		if now.Sub(r.at) < 3*e.t.STUN {
			return true
		}
	}
	return false
}

func (e *Engine) handleSTUN(packet []byte, now time.Time) bool {
	id, mapped, ok := stun.ParseResponse(packet)
	if !ok {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	q, pending := e.stunPending[id]
	if !pending {
		return false
	}
	delete(e.stunPending, id)
	e.stunSeen[q.server] = stunResult{mapped: netip.AddrPortFrom(mapped.Addr().Unmap(), mapped.Port()), at: now}
	return true
}

func (e *Engine) mappedAddrs(now time.Time) []netip.AddrPort {
	seen := map[netip.AddrPort]bool{}
	var out []netip.AddrPort
	for server, r := range e.stunSeen {
		if now.Sub(r.at) >= 3*e.t.STUN {
			delete(e.stunSeen, server)
			continue
		}
		if !seen[r.mapped] {
			seen[r.mapped] = true
			out = append(out, r.mapped)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

func (e *Engine) natKind(now time.Time) string {
	servers := 0
	mapped := map[netip.AddrPort]bool{}
	for server, r := range e.stunSeen {
		if now.Sub(r.at) >= 3*e.t.STUN || !server.Addr().Is4() {
			continue
		}
		servers++
		mapped[r.mapped] = true
	}
	switch {
	case servers == 0:
		return "unknown"
	case len(mapped) > 1:
		return "symmetric"
	}
	for addr := range mapped {
		for _, local := range e.local {
			if netip.AddrPortFrom(local, e.cfg.Port) == addr {
				return "open"
			}
		}
	}
	if servers == 1 {
		return "unknown"
	}
	return "cone"
}

func (e *Engine) selfEndpoints(now time.Time) []netip.AddrPort {
	var out []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	add := func(ap netip.AddrPort) {
		if ap.IsValid() && !seen[ap] && len(out) < wire.MaxEndpoints {
			seen[ap] = true
			out = append(out, ap)
		}
	}
	for _, name := range e.cfg.Advertise {
		for _, ap := range e.resolved[name] {
			add(ap)
		}
	}
	for _, ap := range e.mappedAddrs(now) {
		add(ap)
	}
	type seenAddr struct {
		addr  netip.AddrPort
		first time.Time
	}
	var sightings []seenAddr
	for addr, s := range e.observed {
		if now.Sub(s.last) >= e.t.Trust {
			delete(e.observed, addr)
			continue
		}
		sightings = append(sightings, seenAddr{addr, s.first})
	}
	sort.Slice(sightings, func(i, j int) bool {
		if !sightings[i].first.Equal(sightings[j].first) {
			return sightings[i].first.Before(sightings[j].first)
		}
		return sightings[i].addr.Compare(sightings[j].addr) < 0
	})
	for i, s := range sightings {
		if i < 2 {
			add(s.addr)
		}
	}
	for _, addr := range e.local {
		add(netip.AddrPortFrom(addr, e.cfg.Port))
	}
	return out
}

func (e *Engine) refreshRecord(now time.Time) {
	next := wire.NewRecord(e.cfg.Cert)
	next.Endpoints = e.selfEndpoints(now)
	for _, p := range e.peers {
		if p.best.IsValid() {
			next.Via = append(next.Via, p.key)
		}
	}
	sort.Slice(next.Via, func(i, j int) bool { return next.Via[i].Less(next.Via[j]) })
	if len(next.Via) > wire.MaxVia {
		next.Via = next.Via[:wire.MaxVia]
	}
	if e.cfg.Frugal {
		next.Via = wire.MarkFrugal(next.Via, e.self)
	}
	if e.record.Seq != 0 && next.Equivalent(e.record) && now.Sub(e.recordAt) < e.t.Refresh {
		return
	}
	next.Seq = max(uint64(now.UnixMilli()), e.record.Seq+1, e.seqFloor+1)
	next.Sign(e.cfg.SignKey)
	e.record = next
	e.recordAt = now
	e.flood(next, netip.AddrPort{})
}

func (e *Engine) flood(rec wire.Record, except netip.AddrPort) {
	body := rec.Append(nil)
	for _, p := range e.peers {
		if p.best.IsValid() && p.best != except && p.key != rec.Key {
			e.send(wire.TypeRecord, p.key, p.best, body)
		}
	}
}

func (e *Engine) gossip(now time.Time) {
	direct := map[wire.Key]bool{}
	for _, p := range e.peers {
		if p.best.IsValid() {
			direct[p.key] = true
		}
	}
	interval := e.t.Gossip
	if len(direct) == 0 {
		interval = e.t.Probe
	}
	if !e.lastGossip.IsZero() && now.Sub(e.lastGossip) < interval {
		return
	}
	e.lastGossip = now
	for _, p := range e.peers {
		if p.best.IsValid() {
			e.sendDigest(p.key, p.best)
		}
	}
	for _, b := range e.cfg.Bootstrap {
		if direct[b.Key] || b.Key == e.self || e.revocations.Has(b.Key) {
			continue
		}
		for _, addr := range e.resolved[b.Addr] {
			e.hello(b.Key, addr)
		}
	}
	for key, addrs := range e.hints {
		for _, addr := range addrs {
			e.hello(key, addr)
		}
	}
}

func (e *Engine) sendDigest(to wire.Key, addr netip.AddrPort) {
	entries := make([]wire.DigestEntry, 0, len(e.peers)+2)
	if e.record.Seq != 0 {
		entries = append(entries, wire.DigestEntry{ID: wire.DigestID(e.self), Seq: e.record.Seq})
	}
	if e.revocations.Version != 0 {
		entries = append(entries, wire.DigestEntry{ID: wire.RevocationsDigestID, Seq: e.revocations.Version})
	}
	for _, p := range e.peers {
		entries = append(entries, wire.DigestEntry{ID: wire.DigestID(p.key), Seq: p.rec.Seq})
	}
	for first := true; first || len(entries) > 0; first = false {
		n := min(len(entries), wire.DigestBatch)
		e.send(wire.TypeDigest, to, addr, wire.AppendDigest(nil, entries[:n]))
		entries = entries[n:]
	}
}

func (e *Engine) handleDigest(p *peer, payload []byte, from netip.AddrPort, now time.Time) {
	if !e.fresh(p, p.cands[from], now) {
		return
	}
	entries, err := wire.ParseDigest(payload)
	if err != nil {
		return
	}
	theirs := make(map[[wire.DigestIDLen]byte]uint64, len(entries))
	for _, entry := range entries {
		theirs[entry.ID] = entry.Seq
	}
	offer := func(rec wire.Record) {
		if rec.Seq != 0 && theirs[wire.DigestID(rec.Key)] < rec.Seq {
			e.send(wire.TypeRecord, p.key, from, rec.Append(nil))
		}
	}
	offer(e.record)
	for _, known := range e.peers {
		offer(known.rec)
	}
	if e.revocations.Version > theirs[wire.RevocationsDigestID] {
		e.send(wire.TypeRevocations, p.key, from, e.revocations.Append(nil))
	}
}

func (e *Engine) applyRevocations(next wire.Revocations, from netip.AddrPort) {
	if next.Version <= e.revocations.Version || !next.Valid(e.cfg.Network.Root) {
		return
	}
	e.revocations = next
	e.revoked = true
	if next.Has(e.self) {
		e.cfg.Logf("this device has been removed from the network")
	}
	body := next.Append(nil)
	for key, p := range e.peers {
		if next.Has(key) {
			e.cfg.Logf("peer %s (%s) was removed from the network", p.rec.Name, key.Short())
			if p.best.IsValid() {
				e.send(wire.TypeRevocations, key, p.best, body)
			}
			e.remove(p)
		}
	}
	for key := range e.hints {
		if next.Has(key) {
			delete(e.hints, key)
		}
	}
	e.reconcile()
	e.updateRoutes()
	e.dirty = true
	for _, p := range e.peers {
		if p.best.IsValid() && p.best != from {
			e.send(wire.TypeRevocations, p.key, p.best, body)
		}
	}
	e.wake()
}

func (e *Engine) remove(p *peer) {
	for addr, owner := range e.byAddr {
		if owner == p {
			delete(e.byAddr, addr)
		}
	}
	p.ep.route.Store(nil)
	p.best = netip.AddrPort{}
	delete(e.peers, p.key)
	e.sealer.Forget(p.key)
	e.pendingConf = append(e.pendingConf, "public_key="+p.key.Hex()+"\nremove=true\n")
}

func (e *Engine) acceptRecord(rec wire.Record, sender wire.Key, from netip.AddrPort, now time.Time) {
	if e.revocations.Has(rec.Key) || e.revocations.Has(e.self) {
		return
	}
	if e.peers[sender] == nil && rec.Key != sender {
		return
	}
	if known := e.peers[rec.Key]; known != nil && rec.Seq <= known.rec.Seq {
		return
	}
	if !rec.Valid(e.cfg.Network.Root) {
		return
	}
	if rec.Key == e.self {
		e.outrun(rec.Seq)
		return
	}
	if now.Sub(time.UnixMilli(int64(rec.Seq))) > e.t.Expiry {
		return
	}
	p := e.peers[rec.Key]
	if p != nil && rec.Seq <= p.rec.Seq {
		return
	}
	if p == nil {
		p = &peer{key: rec.Key, ep: e.endpointFor(rec.Key), cands: map[netip.AddrPort]*candidate{}}
		e.peers[rec.Key] = p
		e.cfg.Logf("peer %s (%s) discovered", rec.Name, rec.Key.Short())
	}
	p.rec = rec
	delete(e.hints, rec.Key)
	e.syncCandidates(p, now)
	p.backoff = 0
	p.nextProbe = now
	e.reconcile()
	e.dirty = true
	e.flood(rec, from)
	e.wake()
}

func (e *Engine) outrun(seq uint64) {
	if seq <= e.record.Seq || seq <= e.seqFloor {
		return
	}
	e.seqFloor = seq
	e.recordAt = time.Time{}
	e.wake()
}

func (e *Engine) syncCandidates(p *peer, now time.Time) {
	listed := map[netip.AddrPort]bool{}
	for _, addr := range p.rec.Endpoints {
		listed[addr] = true
		if c := p.cands[addr]; c != nil {
			c.learned = false
		} else {
			p.cands[addr] = &candidate{}
		}
	}
	for addr, c := range p.cands {
		if !listed[addr] && !c.learned {
			c.learned = true
			if c.lastAlive.IsZero() {
				c.lastAlive = now
			}
		}
	}
}

func (e *Engine) reconcile() {
	owner := map[netip.Addr]wire.Key{e.cfg.Network.Addr4(e.self): e.self}
	for _, p := range e.peers {
		addr := e.cfg.Network.Addr4(p.key)
		if current, taken := owner[addr]; !taken || p.key.Less(current) {
			owner[addr] = p.key
		}
	}
	e.selfOwns4 = owner[e.cfg.Network.Addr4(e.self)] == e.self
	for _, p := range e.peers {
		addr4 := e.cfg.Network.Addr4(p.key)
		p.owns4 = owner[addr4] == p.key
		var conf strings.Builder
		conf.WriteString("public_key=" + p.key.Hex() + "\n")
		conf.WriteString("endpoint=" + p.key.String() + "\n")
		conf.WriteString("replace_allowed_ips=true\n")
		conf.WriteString("allowed_ip=" + e.cfg.Network.Addr6(p.key).String() + "/128\n")
		if p.owns4 {
			conf.WriteString("allowed_ip=" + addr4.String() + "/32\n")
		}
		if conf.String() != p.applied {
			p.applied = conf.String()
			e.pendingConf = append(e.pendingConf, p.applied)
		}
	}
}

func (e *Engine) expire(now time.Time) {
	removed := false
	for _, p := range e.peers {
		if now.Sub(time.UnixMilli(int64(p.rec.Seq))) <= e.t.Expiry {
			continue
		}
		e.remove(p)
		removed = true
	}
	if removed {
		e.reconcile()
		e.dirty = true
	}
}

func (e *Engine) probe(p *peer, now time.Time) {
	for addr, c := range p.cands {
		if c.learned && now.Sub(c.lastAlive) > e.t.LearnedTTL {
			delete(p.cands, addr)
			if e.byAddr[addr] == p {
				delete(e.byAddr, addr)
			}
		}
	}
	e.selectBest(p, now)
	if p.best.IsValid() {
		for addr, c := range p.cands {
			interval := e.t.ProbeMax
			if addr == p.best {
				interval = e.keepalive(p)
			}
			if now.Sub(c.sentAt) >= interval {
				e.ping(p, addr, c, now)
			}
		}
		return
	}
	if now.Before(p.nextProbe) {
		return
	}
	for addr, c := range p.cands {
		e.ping(p, addr, c, now)
		e.hello(p.key, addr)
	}
	p.lastProbe = now
	p.backoff = min(max(p.backoff*2, e.t.Probe), e.t.ProbeMax)
	p.nextProbe = now.Add(p.backoff)
}

func (e *Engine) ping(p *peer, addr netip.AddrPort, c *candidate, now time.Time) {
	id := stun.NewTxID()
	c.txid = id
	c.pending = true
	c.sentAt = now
	e.send(wire.TypePing, p.key, addr, id[:])
}

func (e *Engine) frugalWith(p *peer) bool { return e.cfg.Frugal || p.rec.Frugal() }

func (e *Engine) keepalive(p *peer) time.Duration {
	if e.frugalWith(p) {
		return e.t.Keepalive * frugalKeepaliveFactor
	}
	return e.t.Keepalive
}

func (e *Engine) trust(p *peer) time.Duration {
	if e.frugalWith(p) {
		return e.t.Trust * frugalTrustFactor
	}
	return e.t.Trust
}

func (e *Engine) fresh(p *peer, c *candidate, now time.Time) bool {
	return c != nil && !c.lastPong.IsZero() && now.Sub(c.lastPong) < e.trust(p)
}

func (e *Engine) doubt(p *peer, c *candidate, now time.Time) {
	if horizon := now.Add(e.t.Probe - e.trust(p)); c.lastPong.After(horizon) {
		c.lastPong = horizon
	}
}

func (e *Engine) networkChanged() {
	now := time.Now()
	e.mu.Lock()
	e.localAt = time.Time{}
	e.lastSTUN = time.Time{}
	e.stunSeen = map[netip.AddrPort]stunResult{}
	e.observed = map[netip.AddrPort]*sighting{}
	e.seekAfresh()
	for _, p := range e.peers {
		p.nextProbe = time.Time{}
		p.backoff = 0
		for addr, c := range p.cands {
			e.doubt(p, c, now)
			e.ping(p, addr, c, now)
		}
	}
	e.mu.Unlock()
	e.wake()
}

func (e *Engine) selectBest(p *peer, now time.Time) {
	var fastest *candidate
	var fastestAddr netip.AddrPort
	for addr, c := range p.cands {
		if !e.fresh(p, c, now) {
			continue
		}
		if fastest == nil || c.rtt < fastest.rtt || (c.rtt == fastest.rtt && addr.Compare(fastestAddr) < 0) {
			fastest, fastestAddr = c, addr
		}
	}
	current := p.cands[p.best]
	switch {
	case fastest == nil:
		p.best = netip.AddrPort{}
	case !p.best.IsValid() || !e.fresh(p, current, now):
		p.best = fastestAddr
	case fastest.rtt*2 < current.rtt && current.rtt-fastest.rtt > time.Millisecond:
		p.best = fastestAddr
	}
}

func (e *Engine) updateRoutes() {
	for _, p := range e.peers {
		var next *route
		if p.best.IsValid() {
			next = &route{addr: p.best}
		} else if relay := e.pickRelay(p); relay != nil {
			next = &route{addr: relay.best, relayed: true, via: relay.key}
		}
		previous := p.ep.route.Load()
		if (previous == nil) == (next == nil) && (next == nil || *previous == *next) {
			continue
		}
		p.ep.route.Store(next)
		e.dirty = true
		name := p.rec.Name
		switch {
		case next == nil:
			e.cfg.Logf("peer %s: unreachable", name)
		case next.relayed:
			e.cfg.Logf("peer %s: relayed via %s", name, e.nameOf(next.via))
		default:
			e.cfg.Logf("peer %s: direct %v", name, next.addr)
		}
	}
}

func (e *Engine) nameOf(key wire.Key) string {
	if p := e.peers[key]; p != nil {
		return p.rec.Name
	}
	return key.Short()
}

func (e *Engine) pickRelay(target *peer) *peer {
	var chosen *peer
	var chosenRTT time.Duration
	for _, relay := range e.peers {
		if relay == target || !relay.best.IsValid() || relay.rec.Frugal() {
			continue
		}
		if !relay.rec.Reaches(target.key) {
			continue
		}
		rtt := relay.cands[relay.best].rtt
		if chosen == nil || rtt < chosenRTT || (rtt == chosenRTT && relay.key.Less(chosen.key)) {
			chosen, chosenRTT = relay, rtt
		}
	}
	return chosen
}

func (e *Engine) hint(p *peer) {
	if p.best.IsValid() {
		return
	}
	p.backoff = 0
	if soon := p.lastProbe.Add(e.t.Probe); soon.Before(p.nextProbe) {
		p.nextProbe = soon
	}
}

func (e *Engine) handleControl(typ byte, sender wire.Key, payload []byte, from netip.AddrPort, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if typ == wire.TypeRecord {
		rec, err := wire.ParseRecord(payload)
		if err != nil {
			return
		}
		e.acceptRecord(rec, sender, from, now)
		p := e.peers[sender]
		if p == nil {
			return
		}
		if rec.Key == sender && !e.fresh(p, p.cands[from], now) && now.Sub(p.lastHello) >= e.t.Probe/2 {
			p.lastHello = now
			e.hello(sender, from)
		}
		e.heardFrom(p, from, now)
		return
	}
	p := e.peers[sender]
	if p == nil {
		return
	}
	switch typ {
	case wire.TypePing:
		if len(payload) == wire.TxIDLen {
			e.send(wire.TypePong, sender, from, payload, wire.AppendAddrPort(nil, from))
		}
	case wire.TypePong:
		e.handlePong(p, payload, from, now)
		return
	case wire.TypeDigest:
		e.handleDigest(p, payload, from, now)
	case wire.TypeRevocations:
		if next, err := wire.ParseRevocations(payload); err == nil {
			e.applyRevocations(next, from)
		}
		if e.peers[sender] == nil {
			return
		}
	}
	e.heardFrom(p, from, now)
}

func (e *Engine) heardFrom(p *peer, from netip.AddrPort, now time.Time) {
	p.lastHeard = now
	c := p.cands[from]
	if c == nil {
		learned := 0
		for _, existing := range p.cands {
			if existing.learned {
				learned++
			}
		}
		if learned >= maxLearnedCandidates {
			return
		}
		c = &candidate{learned: true}
		p.cands[from] = c
	}
	c.lastAlive = now
	e.byAddr[from] = p
	if !e.fresh(p, c, now) {
		if now.Sub(c.sentAt) >= e.t.Probe/4 {
			e.ping(p, from, c, now)
		}
		if best := p.cands[p.best]; best != nil && p.best != from {
			e.doubt(p, best, now)
			if now.Sub(best.sentAt) >= e.t.Probe/4 {
				e.ping(p, p.best, best, now)
			}
		}
	}
	e.hint(p)
}

func (e *Engine) handlePong(p *peer, payload []byte, from netip.AddrPort, now time.Time) {
	if len(payload) < wire.TxIDLen {
		return
	}
	c := p.cands[from]
	if c == nil || !c.pending || string(payload[:wire.TxIDLen]) != string(c.txid[:]) {
		return
	}
	c.pending = false
	rtt := now.Sub(c.sentAt)
	if c.lastPong.IsZero() {
		c.rtt = rtt
	} else {
		c.rtt = (c.rtt*3 + rtt) / 4
	}
	c.lastPong = now
	c.lastAlive = now
	p.lastHeard = now
	e.byAddr[from] = p
	if seen, _, err := wire.ParseAddrPort(payload[wire.TxIDLen:]); err == nil {
		if s := e.observed[seen]; s != nil {
			s.last = now
		} else if len(e.observed) < 64 {
			e.observed[seen] = &sighting{first: now, last: now}
		}
	}
	before := p.best
	e.selectBest(p, now)
	if p.best != before {
		e.updateRoutes()
		e.wake()
	}
}
