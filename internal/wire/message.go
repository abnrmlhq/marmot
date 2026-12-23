package wire

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	TypePing byte = iota + 1
	TypePong
	TypeRecord
	TypeDigest
	TypeRelay
	TypeRelayed
	TypeRevocations
)

const (
	MaxName      = 63
	MaxEndpoints = 8
	MaxVia       = 12
	MaxRevoked   = 30
	TxIDLen      = 12
	DigestIDLen  = 8
	DigestBatch  = 64
	nonceLen     = chacha20poly1305.NonceSizeX
	sealHeader   = 4 + 32
	maxSeq       = 1 << 62
)

var magic = []byte{0xb7, 'M', 'M', 'W'}

const SealOverhead = sealHeader + nonceLen + 1 + chacha20poly1305.Overhead

func IsControl(packet []byte) bool {
	return len(packet) >= SealOverhead && bytes.Equal(packet[:4], magic)
}

func Sender(packet []byte) Key {
	var sender Key
	copy(sender[:], packet[4:sealHeader])
	return sender
}

type Sealer struct {
	private Key
	self    Key
	prefix  [nonceLen - 8]byte
	counter atomic.Uint64

	mu    sync.RWMutex
	pairs map[Key]cipher.AEAD
}

func NewSealer(private Key) *Sealer {
	s := &Sealer{private: private, self: private.Public(), pairs: map[Key]cipher.AEAD{}}
	if _, err := rand.Read(s.prefix[:]); err != nil {
		panic(err)
	}
	return s
}

func (s *Sealer) pair(remote Key, remember bool) (cipher.AEAD, bool) {
	s.mu.RLock()
	aead := s.pairs[remote]
	s.mu.RUnlock()
	if aead != nil {
		return aead, true
	}
	shared, err := curve25519.X25519(s.private[:], remote[:])
	if err != nil {
		return nil, false
	}
	low, high := s.self, remote
	if high.Less(low) {
		low, high = high, low
	}
	var secret Key
	copy(secret[:], shared)
	key := keyed(secret, "marmot pair", low[:], high[:])
	aead, err = chacha20poly1305.NewX(key[:])
	if err != nil {
		panic(err)
	}
	if remember {
		s.mu.Lock()
		s.pairs[remote] = aead
		s.mu.Unlock()
	}
	return aead, true
}

func (s *Sealer) Forget(remote Key) {
	s.mu.Lock()
	delete(s.pairs, remote)
	s.mu.Unlock()
}

func (s *Sealer) Seal(dst []byte, to Key, typ byte, parts ...[]byte) ([]byte, bool) {
	aead, ok := s.pair(to, true)
	if !ok {
		return nil, false
	}
	dst = append(dst[:0], magic...)
	dst = append(dst, s.self[:]...)
	dst = append(dst, s.prefix[:]...)
	dst = binary.BigEndian.AppendUint64(dst, s.counter.Add(1))
	dst = append(dst, typ)
	for _, part := range parts {
		dst = append(dst, part...)
	}
	body := sealHeader + nonceLen
	return aead.Seal(dst[:body], dst[sealHeader:body], dst[body:], dst[:sealHeader]), true
}

func (s *Sealer) Open(dst []byte, packet []byte, remember bool) (typ byte, payload []byte, ok bool) {
	if !IsControl(packet) {
		return 0, nil, false
	}
	aead, ok := s.pair(Sender(packet), remember)
	if !ok {
		return 0, nil, false
	}
	body := sealHeader + nonceLen
	plain, err := aead.Open(dst[:0], packet[sealHeader:body], packet[body:], packet[:sealHeader])
	if err != nil || len(plain) < 1 {
		return 0, nil, false
	}
	return plain[0], plain[1:], true
}

var errShort = errors.New("truncated message")

type Cert struct {
	Key     Key
	SignKey Key
	Issued  uint64
	Name    string
	Sig     Signature
}

const certContext = "marmot cert"

func (c Cert) body() []byte {
	b := append([]byte{}, c.Key[:]...)
	b = append(b, c.SignKey[:]...)
	b = binary.BigEndian.AppendUint64(b, c.Issued)
	b = append(b, byte(len(c.Name)))
	return append(b, c.Name...)
}

func IssueCert(rootSeed Key, key Key, signKey Key, name string, now time.Time) (Cert, error) {
	c := Cert{Key: key, SignKey: signKey, Issued: uint64(now.Unix()), Name: name}
	if !UsableName(name) {
		return c, errors.New("device names use a-z, 0-9 and '-', and must not be reserved")
	}
	c.Sig = sign(rootSeed, certContext, c.body())
	return c, nil
}

func (c Cert) Valid(root Key) bool {
	return UsableName(c.Name) && verify(root, certContext, c.body(), c.Sig)
}

func (c Cert) Append(b []byte) []byte {
	b = append(b, c.body()...)
	return append(b, c.Sig[:]...)
}

func ParseCert(b []byte) (Cert, []byte, error) {
	var c Cert
	if len(b) < 32+32+8+1 {
		return c, nil, errShort
	}
	copy(c.Key[:], b[:32])
	copy(c.SignKey[:], b[32:64])
	c.Issued = binary.BigEndian.Uint64(b[64:72])
	nameLen := int(b[72])
	b = b[73:]
	if nameLen > MaxName || len(b) < nameLen+len(c.Sig) {
		return c, nil, errShort
	}
	c.Name = string(b[:nameLen])
	copy(c.Sig[:], b[nameLen:])
	return c, b[nameLen+len(c.Sig):], nil
}

type Record struct {
	Cert      Cert
	Key       Key
	Name      string
	Seq       uint64
	Endpoints []netip.AddrPort
	Via       []Key
	Sig       Signature
}

const recordContext = "marmot record"

func NewRecord(cert Cert) Record { return Record{Cert: cert, Key: cert.Key, Name: cert.Name} }

func (r Record) body() []byte {
	b := append([]byte{}, r.Cert.Key[:]...)
	b = binary.BigEndian.AppendUint64(b, r.Seq)
	b = append(b, byte(len(r.Endpoints)))
	for _, ep := range r.Endpoints {
		b = AppendAddrPort(b, ep)
	}
	b = append(b, byte(len(r.Via)))
	for _, v := range r.Via {
		b = append(b, v[:]...)
	}
	return b
}

func (r *Record) Sign(signSeed Key) { r.Sig = sign(signSeed, recordContext, r.body()) }

func (r Record) Valid(root Key) bool {
	return r.Seq > 0 && r.Seq < maxSeq && r.Cert.Valid(root) && verify(r.Cert.SignKey, recordContext, r.body(), r.Sig)
}

func (r Record) Frugal() bool { return r.Reaches(r.Key) }

func MarkFrugal(via []Key, self Key) []Key {
	if len(via) >= MaxVia {
		via = via[:MaxVia-1]
	}
	return append(via, self)
}

func (r Record) Equivalent(other Record) bool {
	if r.Key != other.Key || len(r.Endpoints) != len(other.Endpoints) || len(r.Via) != len(other.Via) {
		return false
	}
	for i := range r.Endpoints {
		if r.Endpoints[i] != other.Endpoints[i] {
			return false
		}
	}
	for i := range r.Via {
		if r.Via[i] != other.Via[i] {
			return false
		}
	}
	return true
}

func (r Record) Reaches(k Key) bool {
	for _, v := range r.Via {
		if v == k {
			return true
		}
	}
	return false
}

func (r Record) Append(b []byte) []byte {
	b = r.Cert.Append(b)
	b = append(b, r.body()[32:]...)
	return append(b, r.Sig[:]...)
}

func ParseRecord(b []byte) (Record, error) {
	var r Record
	cert, b, err := ParseCert(b)
	if err != nil {
		return r, err
	}
	r = NewRecord(cert)
	if len(b) < 8+1 {
		return r, errShort
	}
	r.Seq = binary.BigEndian.Uint64(b[:8])
	count := int(b[8])
	b = b[9:]
	if count > MaxEndpoints {
		return r, errors.New("too many endpoints")
	}
	for i := 0; i < count; i++ {
		ep, rest, err := ParseAddrPort(b)
		if err != nil {
			return r, err
		}
		r.Endpoints = append(r.Endpoints, ep)
		b = rest
	}
	if len(b) < 1 {
		return r, errShort
	}
	count = int(b[0])
	b = b[1:]
	if count > MaxVia || len(b) != count*32+len(r.Sig) {
		return r, errShort
	}
	for i := 0; i < count; i++ {
		var k Key
		copy(k[:], b[i*32:])
		r.Via = append(r.Via, k)
	}
	copy(r.Sig[:], b[count*32:])
	return r, nil
}

type Revocations struct {
	Version uint64
	Keys    []Key
	Sig     Signature
}

const revocationsContext = "marmot revocations"

func (r Revocations) body() []byte {
	b := binary.BigEndian.AppendUint64(nil, r.Version)
	b = append(b, byte(len(r.Keys)))
	for _, k := range r.Keys {
		b = append(b, k[:]...)
	}
	return b
}

func (r Revocations) Has(k Key) bool {
	for _, revoked := range r.Keys {
		if revoked == k {
			return true
		}
	}
	return false
}

func (r Revocations) With(rootSeed Key, k Key) (Revocations, error) {
	if r.Has(k) {
		return r, nil
	}
	if len(r.Keys) >= MaxRevoked {
		return r, errors.New("the revocation list is full; start a new network")
	}
	next := Revocations{Version: r.Version + 1, Keys: append(append([]Key{}, r.Keys...), k)}
	next.Sig = sign(rootSeed, revocationsContext, next.body())
	return next, nil
}

func (r Revocations) Valid(root Key) bool {
	return r.Version > 0 && r.Version < maxSeq && len(r.Keys) <= MaxRevoked && verify(root, revocationsContext, r.body(), r.Sig)
}

func (r Revocations) Append(b []byte) []byte {
	b = append(b, r.body()...)
	return append(b, r.Sig[:]...)
}

func ParseRevocations(b []byte) (Revocations, error) {
	var r Revocations
	if len(b) < 9 {
		return r, errShort
	}
	r.Version = binary.BigEndian.Uint64(b[:8])
	count := int(b[8])
	b = b[9:]
	if count > MaxRevoked || len(b) != count*32+len(r.Sig) {
		return r, errShort
	}
	for i := 0; i < count; i++ {
		var k Key
		copy(k[:], b[i*32:])
		r.Keys = append(r.Keys, k)
	}
	copy(r.Sig[:], b[count*32:])
	return r, nil
}

func AppendAddrPort(b []byte, ap netip.AddrPort) []byte {
	addr := ap.Addr().Unmap()
	if addr.Is4() {
		raw := addr.As4()
		b = append(b, 4)
		b = append(b, raw[:]...)
	} else {
		raw := addr.As16()
		b = append(b, 6)
		b = append(b, raw[:]...)
	}
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

func ParseAddrPort(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < 1 {
		return netip.AddrPort{}, nil, errShort
	}
	size := 16
	if b[0] == 4 {
		size = 4
	} else if b[0] != 6 {
		return netip.AddrPort{}, nil, errors.New("unknown address family")
	}
	if len(b) < 1+size+2 {
		return netip.AddrPort{}, nil, errShort
	}
	addr, _ := netip.AddrFromSlice(b[1 : 1+size])
	port := binary.BigEndian.Uint16(b[1+size:])
	return netip.AddrPortFrom(addr, port), b[1+size+2:], nil
}

type DigestEntry struct {
	ID  [DigestIDLen]byte
	Seq uint64
}

var RevocationsDigestID = [DigestIDLen]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func DigestID(k Key) [DigestIDLen]byte {
	var id [DigestIDLen]byte
	copy(id[:], k[:])
	return id
}

func AppendDigest(b []byte, entries []DigestEntry) []byte {
	for _, e := range entries {
		b = append(b, e.ID[:]...)
		b = binary.BigEndian.AppendUint64(b, e.Seq)
	}
	return b
}

func ParseDigest(b []byte) ([]DigestEntry, error) {
	const size = DigestIDLen + 8
	if len(b)%size != 0 {
		return nil, errShort
	}
	entries := make([]DigestEntry, 0, len(b)/size)
	for ; len(b) > 0; b = b[size:] {
		var e DigestEntry
		copy(e.ID[:], b[:DigestIDLen])
		e.Seq = binary.BigEndian.Uint64(b[DigestIDLen:size])
		entries = append(entries, e)
	}
	return entries, nil
}
