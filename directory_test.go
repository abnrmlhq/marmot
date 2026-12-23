package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"marmot/internal/dht"
	"marmot/internal/wire"
)

func TestLargestPossibleRecordFitsInADirectoryEntry(t *testing.T) {
	network, rootSeed, err := wire.NewNetwork(netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	private, _ := wire.NewPrivateKey()
	signing, _ := wire.NewSigningSeed()
	cert, err := wire.IssueCert(rootSeed, private.Public(), signing.SigningPublic(), strings.Repeat("n", wire.MaxName), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := wire.NewRecord(cert)
	rec.Seq = uint64(time.Now().UnixMilli())
	for i := 0; i < wire.MaxEndpoints; i++ {
		rec.Endpoints = append(rec.Endpoints, netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), uint16(40000+i)))
	}
	for i := 0; i < wire.MaxVia; i++ {
		rec.Via = append(rec.Via, wire.Key{byte(i + 1)})
	}
	rec.Sign(signing)
	sealed, err := network.SealRendezvous(rec)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) > dht.MaxValue {
		t.Fatalf("sealed record is %d bytes, the directory takes %d", len(sealed), dht.MaxValue)
	}
	opened, ok := network.OpenRendezvous(rec.Key, sealed)
	if !ok || !opened.Equivalent(rec) || opened.Seq != rec.Seq {
		t.Fatal("sealed record did not open to the same record")
	}
	sealed[len(sealed)-1] ^= 1
	if _, ok := network.OpenRendezvous(rec.Key, sealed); ok {
		t.Fatal("a damaged entry opened")
	}
}
