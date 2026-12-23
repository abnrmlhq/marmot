package mesh

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"

	"marmot/internal/wire"
)

type Directory interface {
	Publish(ctx context.Context, signSeed wire.Key, salt []byte, seq uint64, value []byte) error
	Lookup(ctx context.Context, signer wire.Key, salt []byte) ([]byte, error)
}

const questsPerRound = 8

type offer struct {
	seq       uint64
	sealed    []byte
	endpoints []netip.AddrPort
}

type quest struct {
	key    wire.Key
	signer wire.Key
}

func (e *Engine) runDirectory() {
	defer e.loops.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-e.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	for {
		select {
		case <-e.stop:
			return
		case <-time.After(e.t.Seek / 8):
		}
		e.directoryRound(ctx)
	}
}

func (e *Engine) directoryRound(ctx context.Context) {
	now := time.Now()
	e.mu.Lock()
	due := e.dueOffer(now)
	quests := e.dueQuests(now)
	e.mu.Unlock()
	var work sync.WaitGroup
	if due != nil {
		work.Add(1)
		go func() {
			defer work.Done()
			e.publish(ctx, *due)
		}()
	}
	for _, q := range quests {
		work.Add(1)
		go func() {
			defer work.Done()
			e.seek(ctx, q)
		}()
	}
	work.Wait()
}

func sortedEndpoints(endpoints []netip.AddrPort) []netip.AddrPort {
	out := append([]netip.AddrPort{}, endpoints...)
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

func sameEndpoints(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (e *Engine) dueOffer(now time.Time) *offer {
	if e.record.Seq == 0 || now.Sub(e.offerTried) < e.t.Publish {
		return nil
	}
	awaitingSTUN := len(e.cfg.STUN) > 0 && !e.hasFreshSTUN(now) && now.Sub(e.recordAt) < e.t.Publish
	if awaitingSTUN {
		return nil
	}
	endpoints := sortedEndpoints(e.record.Endpoints)
	moved := !sameEndpoints(endpoints, e.offered)
	stale := now.Sub(e.offeredAt) >= e.t.Republish
	if !moved && !stale {
		return nil
	}
	sealed, err := e.cfg.Network.SealRendezvous(e.record)
	if err != nil {
		return nil
	}
	e.offerTried = now
	return &offer{seq: e.record.Seq, sealed: sealed, endpoints: endpoints}
}

func (e *Engine) publish(ctx context.Context, o offer) {
	err := e.cfg.Directory.Publish(ctx, e.cfg.SignKey, e.cfg.Network.RendezvousSalt(e.self), o.seq, o.sealed)
	if ctx.Err() != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		if !e.offerFailing {
			e.cfg.Logf("directory: could not publish where this device is: %v", err)
		}
		e.offerFailing = true
		return
	}
	if e.offeredAt.IsZero() || e.offerFailing {
		e.cfg.Logf("directory: published where this device is")
	}
	e.offerFailing = false
	e.offered = o.endpoints
	e.offeredAt = time.Now()
}

func (e *Engine) dueQuests(now time.Time) []quest {
	var out []quest
	for _, p := range e.peers {
		if p.ep.route.Load() != nil {
			p.lostAt = time.Time{}
			p.seekGap = 0
			continue
		}
		if p.lostAt.IsZero() {
			p.lostAt = now
			p.nextSeek = now.Add(2 * e.t.Probe)
		}
		if now.Before(p.nextSeek) || len(out) >= questsPerRound {
			continue
		}
		p.seekGap = min(max(2*p.seekGap, e.t.Seek), e.t.SeekMax)
		p.nextSeek = now.Add(p.seekGap)
		out = append(out, quest{key: p.key, signer: p.rec.Cert.SignKey})
	}
	return out
}

func (e *Engine) seek(ctx context.Context, q quest) {
	sealed, err := e.cfg.Directory.Lookup(ctx, q.signer, e.cfg.Network.RendezvousSalt(q.key))
	if err != nil {
		return
	}
	rec, ok := e.cfg.Network.OpenRendezvous(q.key, sealed)
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.peers[q.key]
	if p == nil || rec.Seq <= p.rec.Seq {
		return
	}
	e.cfg.Logf("peer %s: the directory has newer addresses for it", rec.Name)
	e.acceptRecord(rec, rec.Key, netip.AddrPort{}, time.Now())
}

func (e *Engine) seekAfresh() {
	e.offerTried = time.Time{}
	for _, p := range e.peers {
		p.seekGap = 0
		if !p.lostAt.IsZero() {
			p.nextSeek = time.Time{}
		}
	}
}
