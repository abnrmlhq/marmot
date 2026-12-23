package mesh

import (
	"net/netip"
	"time"

	"marmot/internal/wire"
)

type PacketConn interface {
	ReadFrom(b []byte) (int, netip.AddrPort, error)
	WriteTo(b []byte, to netip.AddrPort) error
	SetReadDeadline(t time.Time) error
	Close() error
}

type Timing struct {
	Tick       time.Duration
	Probe      time.Duration
	ProbeMax   time.Duration
	Keepalive  time.Duration
	Trust      time.Duration
	Gossip     time.Duration
	STUN       time.Duration
	Refresh    time.Duration
	LearnedTTL time.Duration
	Resolve    time.Duration
	Expiry     time.Duration
	Publish    time.Duration
	Republish  time.Duration
	Seek       time.Duration
	SeekMax    time.Duration
}

func DefaultTiming() Timing {
	return Timing{
		Tick:       500 * time.Millisecond,
		Probe:      2 * time.Second,
		ProbeMax:   20 * time.Second,
		Keepalive:  5 * time.Second,
		Trust:      16 * time.Second,
		Gossip:     10 * time.Second,
		STUN:       25 * time.Second,
		Refresh:    5 * time.Minute,
		LearnedTTL: time.Minute,
		Resolve:    5 * time.Minute,
		Expiry:     30 * 24 * time.Hour,
		Publish:    20 * time.Second,
		Republish:  45 * time.Minute,
		Seek:       20 * time.Second,
		SeekMax:    5 * time.Minute,
	}
}

func (t Timing) Frugal() Timing {
	t.Tick = time.Second
	t.ProbeMax = time.Minute
	t.Gossip = 30 * time.Second
	t.STUN = time.Minute
	return t
}

func (t Timing) Faster(factor int) Timing {
	f := time.Duration(factor)
	t.Tick /= f
	t.Probe /= f
	t.ProbeMax /= f
	t.Keepalive /= f
	t.Trust /= f
	t.Gossip /= f
	t.STUN /= f
	t.Refresh /= f
	t.LearnedTTL /= f
	t.Publish /= f
	t.Republish /= f
	t.Seek /= f
	t.SeekMax /= f
	return t
}

type Bootstrap struct {
	Key  wire.Key `json:"key"`
	Addr string   `json:"addr"`
}

type Config struct {
	Network       wire.Network
	PrivateKey    wire.Key
	SignKey       wire.Key
	Cert          wire.Cert
	RootKey       *wire.Key
	Conn          PacketConn
	Port          uint16
	STUN          []string
	Bootstrap     []Bootstrap
	Advertise     []string
	LocalAddrs    func() []netip.Addr
	Resolve       func(hostport string) []netip.AddrPort
	Known         []wire.Record
	Revocations   wire.Revocations
	Invites       Invites
	Directory     Directory
	Frugal        bool
	Timing        Timing
	Logf          func(format string, args ...any)
	OnChange      func()
	OnRevocations func(wire.Revocations)
}

type PeerStatus struct {
	Key           wire.Key         `json:"key"`
	Name          string           `json:"name"`
	Addr6         netip.Addr       `json:"addr6"`
	Addr4         netip.Addr       `json:"addr4"`
	Owns4         bool             `json:"owns4"`
	Frugal        bool             `json:"frugal"`
	Path          string           `json:"path"`
	Addr          netip.AddrPort   `json:"addr"`
	Via           string           `json:"via,omitempty"`
	RTTMicros     int64            `json:"rtt_micros"`
	Endpoints     []netip.AddrPort `json:"endpoints"`
	RxBytes       uint64           `json:"rx_bytes"`
	TxBytes       uint64           `json:"tx_bytes"`
	LastHandshake int64            `json:"last_handshake"`
	LastSeen      int64            `json:"last_seen"`
}

type Status struct {
	Key       wire.Key         `json:"key"`
	Name      string           `json:"name"`
	Addr6     netip.Addr       `json:"addr6"`
	Addr4     netip.Addr       `json:"addr4"`
	Owns4     bool             `json:"owns4"`
	Port      uint16           `json:"port"`
	NAT       string           `json:"nat"`
	Endpoints []netip.AddrPort `json:"endpoints"`
	Bootstrap []string         `json:"bootstrap"`
	Admin     bool             `json:"admin"`
	Revoked   []wire.Key       `json:"revoked"`
	Relayed   uint64           `json:"relayed_packets"`
	Directory bool             `json:"directory"`
	Offered   int64            `json:"directory_published"`
	Peers     []PeerStatus     `json:"peers"`
}

const (
	PathDirect = "direct"
	PathRelay  = "relay"
	PathNone   = "none"
)
