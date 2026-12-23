package mesh

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"marmot/internal/wire"
)

type PendingInvite struct {
	Token wire.Key
	Name  string
	Admin bool
}

type Invites interface {
	Pending(id wire.InviteID) (PendingInvite, bool)
	Claim(id wire.InviteID, joiner wire.Key) bool
}

const (
	joinsPerSource     = 5
	strangersPerSource = 10
	trackedSources     = 1024
)

type sourceLimiter struct {
	perSecond int
	window    time.Time
	counts    map[netip.Addr]int
}

type limiters struct {
	joins     *sourceLimiter
	strangers *sourceLimiter
}

func newSourceLimiter(perSecond int) *sourceLimiter {
	return &sourceLimiter{perSecond: perSecond, counts: map[netip.Addr]int{}}
}

func (l *sourceLimiter) allow(source netip.Addr, now time.Time) bool {
	if now.Sub(l.window) >= time.Second {
		l.window = now
		clear(l.counts)
	}
	if l.counts[source] == 0 && len(l.counts) >= trackedSources {
		return false
	}
	l.counts[source]++
	return l.counts[source] <= l.perSecond
}

func (e *Engine) handleJoin(packet []byte, from netip.AddrPort) {
	if e.cfg.Invites == nil || e.cfg.RootKey == nil {
		return
	}
	id, ok := wire.JoinRequestID(packet)
	if !ok {
		return
	}
	pending, ok := e.cfg.Invites.Pending(id)
	if !ok {
		return
	}
	petition, ok := wire.OpenJoinRequest(packet, pending.Token, e.cfg.PrivateKey)
	if !ok {
		return
	}
	cert, err := wire.IssueCert(*e.cfg.RootKey, petition.Joiner, petition.SignKey, pending.Name, time.Now())
	if err != nil || !e.cfg.Invites.Claim(id, petition.Joiner) {
		return
	}
	grant := wire.Grant{Network: e.cfg.Network, Cert: cert}
	if pending.Admin {
		grant.RootKey = e.cfg.RootKey
	}
	e.cfg.Logf("invite for %s redeemed by %s from %v", pending.Name, petition.Joiner.Short(), from)
	e.conn.WriteTo(petition.Answer(grant), from)
}

func Enrol(conn PacketConn, invite wire.Invite, private wire.Key, signSeed wire.Key, resolve func(string) []netip.AddrPort, patience time.Duration) (wire.Grant, error) {
	if resolve == nil {
		resolve = resolveHostPort
	}
	signKey := signSeed.SigningPublic()
	request, ok := wire.JoinRequest(invite, private, signKey)
	if !ok {
		return wire.Grant{}, errors.New("the invite names an unusable device key")
	}
	var targets []netip.AddrPort
	for _, name := range invite.Bootstrap {
		targets = append(targets, resolve(name)...)
	}
	if len(targets) == 0 {
		return wire.Grant{}, errors.New("none of the invite's addresses could be resolved: " + strings.Join(invite.Bootstrap, ", "))
	}
	defer conn.SetReadDeadline(time.Time{})
	interval := max(patience/40, 20*time.Millisecond)
	deadline := time.Now().Add(patience)
	buf := make([]byte, 1500)
	for time.Now().Before(deadline) {
		for _, target := range targets {
			conn.WriteTo(request, target)
		}
		conn.SetReadDeadline(time.Now().Add(interval))
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				break
			}
			if grant, ok := wire.OpenJoinAnswer(buf[:n], invite, private, signKey); ok {
				return grant, nil
			}
		}
	}
	return wire.Grant{}, errors.New("the inviting device did not admit this one. Either it is unreachable at " + strings.Join(invite.Bootstrap, ", ") + ", or the invite has expired or was already used")
}
