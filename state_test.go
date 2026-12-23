package main

import (
	"net/netip"
	"testing"
	"time"

	"marmot/internal/wire"
)

func memberState(t *testing.T, name string) (State, wire.Key) {
	t.Helper()
	network, root, err := wire.NewNetwork(netip.MustParsePrefix("10.77.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	st := State{Root: network.Root, Subnet: network.Subnet, Port: defaultPort}
	st.PrivateKey, _ = wire.NewPrivateKey()
	st.SignKey, _ = wire.NewSigningSeed()
	cert, err := wire.IssueCert(root, st.PrivateKey.Public(), st.SignKey.SigningPublic(), name, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st.Cert = cert.Append(nil)
	return st, root
}

func TestSealedIdentityOpensToTheSameDevice(t *testing.T) {
	st, _ := memberState(t, "phone")
	sealed, err := sealState(st)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openState(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if opened.PrivateKey != st.PrivateKey || opened.SignKey != st.SignKey || opened.Root != st.Root || opened.RootKey != nil {
		t.Fatal("the opened identity differs from the sealed one")
	}
}

func TestDamagedOrMismatchedIdentityIsRefused(t *testing.T) {
	if _, err := openState("not json"); err == nil {
		t.Fatal("garbage opened as an identity")
	}
	st, _ := memberState(t, "phone")
	other, _ := memberState(t, "laptop")
	st.Cert = other.Cert
	sealed, _ := sealState(st)
	if _, err := openState(sealed); err == nil {
		t.Fatal("an identity whose certificate belongs to another device was opened")
	}
}

func TestOnlyAnAdminIdentityCanInviteOrRevoke(t *testing.T) {
	st, root := memberState(t, "phone")
	p := paths{dir: t.TempDir()}
	target, _ := wire.NewPrivateKey()
	if err := recordRevocation(p, st, target.Public()); err != errNotAdmin {
		t.Fatalf("a member revoked a device: %v", err)
	}
	st.RootKey = &root
	if err := recordRevocation(p, st, st.PrivateKey.Public()); err == nil {
		t.Fatal("an admin revoked itself")
	}
	if err := recordRevocation(p, st, target.Public()); err != nil {
		t.Fatal(err)
	}
	if list := p.loadRevocations(); !list.Valid(st.Root) || !list.Has(target.Public()) {
		t.Fatal("the revocation was not recorded under the network root")
	}
}
