package wire

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

type InviteID [16]byte

func (id InviteID) String() string { return hex.EncodeToString(id[:]) }

type Invite struct {
	Token     Key
	Inviter   Key
	Bootstrap []string
}

type Grant struct {
	Network Network
	Cert    Cert
	RootKey *Key
}

const invitePrefix = "marmot1"

var (
	joinMagic   = []byte{0xb7, 'M', 'M', 'J'}
	answerMagic = []byte{0xb7, 'M', 'M', 'A'}
)

const (
	joinHeaderLen  = 4 + len(InviteID{})
	joinRequestLen = joinHeaderLen + 32 + nonceLen + 32 + chacha20poly1305.Overhead
)

func NewInvite(inviter Key, bootstrap []string) (Invite, error) {
	inv := Invite{Inviter: inviter, Bootstrap: bootstrap}
	_, err := rand.Read(inv.Token[:])
	return inv, err
}

func inviteID(token Key) InviteID {
	var id InviteID
	sum := keyed(token, "marmot invite id")
	copy(id[:], sum[:])
	return id
}

func (i Invite) ID() InviteID { return inviteID(i.Token) }

func (i Invite) String() string {
	raw := append([]byte{}, i.Token[:]...)
	raw = append(raw, i.Inviter[:]...)
	raw = append(raw, byte(len(i.Bootstrap)))
	for _, b := range i.Bootstrap {
		raw = append(raw, byte(len(b)))
		raw = append(raw, b...)
	}
	return invitePrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func ParseInvite(s string) (Invite, error) {
	var inv Invite
	bad := errors.New("not a marmot invite")
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, invitePrefix) {
		return inv, bad
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, invitePrefix))
	if err != nil || len(raw) < 65 {
		return inv, bad
	}
	copy(inv.Token[:], raw[:32])
	copy(inv.Inviter[:], raw[32:64])
	count := int(raw[64])
	rest := raw[65:]
	for n := 0; n < count; n++ {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return inv, bad
		}
		inv.Bootstrap = append(inv.Bootstrap, string(rest[1:1+int(rest[0])]))
		rest = rest[1+int(rest[0]):]
	}
	if len(rest) != 0 || count == 0 {
		return inv, bad
	}
	return inv, nil
}

func joinKey(token Key, private Key, remote Key, joiner Key) (Key, bool) {
	shared, err := curve25519.X25519(private[:], remote[:])
	if err != nil {
		return Key{}, false
	}
	return keyed(token, "marmot join key", shared, joiner[:]), true
}

func sealJoin(magic []byte, id InviteID, extra []byte, key Key, plain []byte) []byte {
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		panic(err)
	}
	out := append(append(append([]byte{}, magic...), id[:]...), extra...)
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	header := len(out)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plain, out[:header])
}

func openJoin(packet []byte, header int, key Key) ([]byte, bool) {
	if len(packet) < header+nonceLen+chacha20poly1305.Overhead {
		return nil, false
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		panic(err)
	}
	plain, err := aead.Open(nil, packet[header:header+nonceLen], packet[header+nonceLen:], packet[:header])
	return plain, err == nil
}

func IsJoinRequest(packet []byte) bool {
	return len(packet) == joinRequestLen && bytes.Equal(packet[:4], joinMagic)
}

func JoinRequest(inv Invite, joinerPrivate Key, joinerSignKey Key) ([]byte, bool) {
	joiner := joinerPrivate.Public()
	key, ok := joinKey(inv.Token, joinerPrivate, inv.Inviter, joiner)
	if !ok {
		return nil, false
	}
	return sealJoin(joinMagic, inv.ID(), joiner[:], key, joinerSignKey[:]), true
}

func JoinRequestID(packet []byte) (id InviteID, ok bool) {
	if !IsJoinRequest(packet) {
		return id, false
	}
	copy(id[:], packet[4:joinHeaderLen])
	return id, true
}

type JoinPetition struct {
	id      InviteID
	key     Key
	Joiner  Key
	SignKey Key
}

func OpenJoinRequest(request []byte, token Key, inviterPrivate Key) (JoinPetition, bool) {
	var p JoinPetition
	id, ok := JoinRequestID(request)
	if !ok || id != inviteID(token) {
		return p, false
	}
	p.id = id
	copy(p.Joiner[:], request[joinHeaderLen:joinHeaderLen+32])
	if p.key, ok = joinKey(token, inviterPrivate, p.Joiner, p.Joiner); !ok {
		return p, false
	}
	signKey, ok := openJoin(request, joinHeaderLen+32, p.key)
	if !ok || len(signKey) != 32 {
		return p, false
	}
	copy(p.SignKey[:], signKey)
	return p, true
}

func (p JoinPetition) Answer(grant Grant) []byte {
	plain := grant.Network.append(nil)
	if grant.RootKey != nil {
		plain = append(append(plain, 1), grant.RootKey[:]...)
	} else {
		plain = append(plain, 0)
	}
	plain = grant.Cert.Append(plain)
	return sealJoin(answerMagic, p.id, nil, p.key, plain)
}

func OpenJoinAnswer(packet []byte, inv Invite, joinerPrivate Key, joinerSignKey Key) (Grant, bool) {
	var grant Grant
	id := inv.ID()
	if len(packet) < joinHeaderLen || !bytes.Equal(packet[:4], answerMagic) || !bytes.Equal(packet[4:joinHeaderLen], id[:]) {
		return grant, false
	}
	joiner := joinerPrivate.Public()
	key, ok := joinKey(inv.Token, joinerPrivate, inv.Inviter, joiner)
	if !ok {
		return grant, false
	}
	plain, ok := openJoin(packet, joinHeaderLen, key)
	if !ok || len(plain) < networkLen+1 {
		return grant, false
	}
	if grant.Network, ok = parseNetwork(plain); !ok {
		return grant, false
	}
	rest := plain[networkLen+1:]
	if plain[networkLen] == 1 {
		if len(rest) < 32 {
			return grant, false
		}
		var rootKey Key
		copy(rootKey[:], rest[:32])
		if rootKey.SigningPublic() != grant.Network.Root {
			return grant, false
		}
		grant.RootKey = &rootKey
		rest = rest[32:]
	}
	cert, tail, err := ParseCert(rest)
	if err != nil || len(tail) != 0 || cert.Key != joiner || cert.SignKey != joinerSignKey || !cert.Valid(grant.Network.Root) {
		return grant, false
	}
	grant.Cert = cert
	return grant, true
}
