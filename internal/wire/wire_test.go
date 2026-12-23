package wire

import (
	"bytes"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

type identity struct {
	private Key
	signing Key
	cert    Cert
}

type testNet struct {
	Network
	rootSeed Key
}

func newTestNet(t *testing.T) testNet {
	t.Helper()
	n, seed, err := NewNetwork(netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	return testNet{n, seed}
}

func (n testNet) member(t *testing.T, name string) identity {
	t.Helper()
	private, _ := NewPrivateKey()
	signing, _ := NewSigningSeed()
	cert, err := IssueCert(n.rootSeed, private.Public(), signing.SigningPublic(), name, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return identity{private, signing, cert}
}

func testKey(t *testing.T) Key {
	t.Helper()
	k, err := NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.Public()
}

func TestKeyTextRoundTrip(t *testing.T) {
	k := testKey(t)
	parsed, err := ParseKey(k.String())
	if err != nil || parsed != k {
		t.Fatalf("key %v did not survive its text form: %v", k, err)
	}
	if len(k.String()) > 63 {
		t.Fatalf("key text is %d characters, too long for a DNS label", len(k.String()))
	}
}

func TestAddressesAreAFunctionOfNetworkAndKey(t *testing.T) {
	n, other := newTestNet(t), newTestNet(t)
	a, b := testKey(t), testKey(t)
	if n.Addr6(a) != n.Addr6(a) || n.Addr6(a) == n.Addr6(b) || n.Addr6(a) == other.Addr6(a) {
		t.Fatal("IPv6 address is not a stable function of network and key")
	}
	if !n.Prefix6().Contains(n.Addr6(a)) || !n.Subnet.Contains(n.Addr4(a)) {
		t.Fatal("derived address falls outside the network")
	}
	tight := Network{Root: n.Root, Subnet: netip.MustParsePrefix("10.9.8.0/24")}
	for i := 0; i < 2000; i++ {
		last := tight.Addr4(testKey(t)).As4()[3]
		if last == 0 || last == 255 {
			t.Fatalf("derived a network or broadcast address ending in %d", last)
		}
	}
}

func TestNamesThatCouldShadowTheSystemAreRefused(t *testing.T) {
	n := newTestNet(t)
	for _, name := range []string{"localhost", "", "Has Caps", "dot.ted", "-lead", "ip6-localhost"} {
		if _, err := IssueCert(n.rootSeed, testKey(t), testKey(t), name, time.Now()); err == nil {
			t.Fatalf("issued a certificate for the name %q", name)
		}
	}
	if CleanName("My Laptop.local") != "my-laptop-local" {
		t.Fatalf("got %q", CleanName("My Laptop.local"))
	}
}

func signedRecord(t *testing.T, id identity) Record {
	t.Helper()
	rec := NewRecord(id.cert)
	rec.Seq = 42
	rec.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:41820"), netip.MustParseAddrPort("[2001:db8::1]:41820")}
	rec.Via = []Key{testKey(t), testKey(t)}
	rec.Sign(id.signing)
	return rec
}

func TestRecordRoundTrip(t *testing.T) {
	n := newTestNet(t)
	rec := signedRecord(t, n.member(t, "laptop"))
	parsed, err := ParseRecord(rec.Append(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed, rec) || !parsed.Valid(n.Root) || parsed.Name != "laptop" {
		t.Fatalf("got %+v, want %+v", parsed, rec)
	}
	encoded := rec.Append(nil)
	for cut := 0; cut < len(encoded); cut++ {
		if _, err := ParseRecord(encoded[:cut]); err == nil {
			t.Fatalf("record truncated to %d bytes parsed", cut)
		}
	}
}

func TestOnlyTheCertifiedDeviceCanPublishItsRecord(t *testing.T) {
	n := newTestNet(t)
	victim, attacker := n.member(t, "victim"), n.member(t, "attacker")

	forged := signedRecord(t, victim)
	forged.Seq = 1 << 61
	forged.Sign(attacker.signing)
	if forged.Valid(n.Root) {
		t.Fatal("a member published a record for another member's key")
	}

	altered := signedRecord(t, victim)
	altered.Endpoints[0] = netip.MustParseAddrPort("198.51.100.66:1")
	if altered.Valid(n.Root) {
		t.Fatal("a record altered in transit is still valid")
	}

	renamed := signedRecord(t, attacker)
	renamed.Cert.Name = "victim"
	renamed.Sign(attacker.signing)
	if renamed.Valid(n.Root) {
		t.Fatal("a member changed the name the network gave it")
	}

	stranger := newTestNet(t).member(t, "victim")
	if signedRecord(t, stranger).Valid(n.Root) {
		t.Fatal("a certificate from another network was accepted")
	}

	overflow := signedRecord(t, victim)
	overflow.Seq = 1 << 63
	overflow.Sign(victim.signing)
	if overflow.Valid(n.Root) {
		t.Fatal("a sequence number beyond the sane range was accepted")
	}
}

func TestFullRecordFitsOneDatagram(t *testing.T) {
	n := newTestNet(t)
	rec := NewRecord(n.member(t, string(bytes.Repeat([]byte("n"), MaxName))).cert)
	for i := 0; i < MaxEndpoints; i++ {
		rec.Endpoints = append(rec.Endpoints, netip.MustParseAddrPort("[2001:db8::1]:41820"))
	}
	for i := 0; i < MaxVia; i++ {
		rec.Via = append(rec.Via, testKey(t))
	}
	if size := len(rec.Append(nil)) + SealOverhead; size > 1200 {
		t.Fatalf("sealed record is %d bytes", size)
	}
}

func TestSealedMessagesOpenOnlyForTheAddressedDevice(t *testing.T) {
	alice, _ := NewPrivateKey()
	bob, _ := NewPrivateKey()
	carol, _ := NewPrivateKey()
	sealed, ok := NewSealer(alice).Seal(nil, bob.Public(), TypePing, []byte("hello "), []byte("there"))
	if !ok {
		t.Fatal("seal failed")
	}
	typ, payload, ok := NewSealer(bob).Open(nil, sealed, true)
	if !ok || typ != TypePing || Sender(sealed) != alice.Public() || string(payload) != "hello there" {
		t.Fatalf("opened %v %q %v", typ, payload, ok)
	}
	if _, _, ok := NewSealer(carol).Open(nil, sealed, true); ok {
		t.Fatal("a third device opened the message")
	}
	impersonated := append([]byte{}, sealed...)
	carolPublic := carol.Public()
	copy(impersonated[4:], carolPublic[:])
	if _, _, ok := NewSealer(bob).Open(nil, impersonated, true); ok {
		t.Fatal("a message relabelled with another sender opened")
	}
	sealed[len(sealed)-1] ^= 1
	if _, _, ok := NewSealer(bob).Open(nil, sealed, true); ok {
		t.Fatal("a tampered message opened")
	}
}

func TestRevocationsAreSignedByTheRootAndOnlyGrow(t *testing.T) {
	n := newTestNet(t)
	gone := testKey(t)
	list, err := Revocations{}.With(n.rootSeed, gone)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRevocations(list.Append(nil))
	if err != nil || !parsed.Valid(n.Root) || !parsed.Has(gone) || parsed.Version != 1 {
		t.Fatalf("got %+v %v", parsed, err)
	}
	notRoot, _ := NewSigningSeed()
	forged, _ := Revocations{}.With(notRoot, gone)
	if forged.Valid(n.Root) {
		t.Fatal("a revocation not signed by the root was accepted")
	}
	parsed.Keys = nil
	if parsed.Valid(n.Root) {
		t.Fatal("a revocation list with entries stripped is still valid")
	}
}

func TestDigestRoundTrip(t *testing.T) {
	entries := []DigestEntry{{ID: DigestID(testKey(t)), Seq: 7}, {ID: DigestID(testKey(t)), Seq: 9}}
	parsed, err := ParseDigest(AppendDigest(nil, entries))
	if err != nil || !reflect.DeepEqual(parsed, entries) {
		t.Fatalf("got %+v, %v", parsed, err)
	}
}

func testInvite(t *testing.T) (Invite, Key) {
	t.Helper()
	inviter, _ := NewPrivateKey()
	inv, err := NewInvite(inviter.Public(), []string{"203.0.113.1:41820", "home.example.org:41820"})
	if err != nil {
		t.Fatal(err)
	}
	return inv, inviter
}

func TestInviteRoundTrip(t *testing.T) {
	inv, _ := testInvite(t)
	parsed, err := ParseInvite(inv.String())
	if err != nil || !reflect.DeepEqual(parsed, inv) {
		t.Fatalf("got %+v %v, want %+v", parsed, err, inv)
	}
	if _, err := ParseInvite(inv.String()[:40]); err == nil {
		t.Fatal("truncated invite parsed")
	}
}

func TestJoinGrantsACertificateOnlyToTheHolderOfTheInvite(t *testing.T) {
	n := newTestNet(t)
	inv, inviter := testInvite(t)
	joiner, _ := NewPrivateKey()
	joinerSeed, _ := NewSigningSeed()
	request, ok := JoinRequest(inv, joiner, joinerSeed.SigningPublic())
	if !ok {
		t.Fatal("no request")
	}
	petition, ok := OpenJoinRequest(request, inv.Token, inviter)
	if !ok || petition.Joiner != joiner.Public() || petition.SignKey != joinerSeed.SigningPublic() {
		t.Fatal("inviter rejected a valid request")
	}
	cert, _ := IssueCert(n.rootSeed, petition.Joiner, petition.SignKey, "phone", time.Now())
	answer := petition.Answer(Grant{Network: n.Network, Cert: cert})
	grant, ok := OpenJoinAnswer(answer, inv, joiner, joinerSeed.SigningPublic())
	if !ok || grant.Network != n.Network || grant.Cert.Name != "phone" || grant.RootKey != nil {
		t.Fatalf("joiner got %+v %v", grant, ok)
	}
	for _, public := range [][]byte{[]byte(inv.String()), request, answer} {
		if bytes.Contains(public, n.rootSeed[:]) {
			t.Fatal("the root key is visible in the invite or on the wire")
		}
	}

	eavesdropper, _ := NewPrivateKey()
	if _, ok := OpenJoinAnswer(answer, inv, eavesdropper, joinerSeed.SigningPublic()); ok {
		t.Fatal("someone holding the invite and a recording of the exchange opened the answer")
	}
	other, _ := testInvite(t)
	other.Inviter = inv.Inviter
	forged, _ := JoinRequest(other, joiner, joinerSeed.SigningPublic())
	if _, ok := OpenJoinRequest(forged, inv.Token, inviter); ok {
		t.Fatal("a request made from a different invite was accepted")
	}

	adminAnswer := petition.Answer(Grant{Network: n.Network, Cert: cert, RootKey: &n.rootSeed})
	adminGrant, ok := OpenJoinAnswer(adminAnswer, inv, joiner, joinerSeed.SigningPublic())
	if !ok || adminGrant.RootKey == nil || *adminGrant.RootKey != n.rootSeed {
		t.Fatal("an admin invite did not hand over the root key")
	}
}
