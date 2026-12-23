package dht

import (
	"context"
	"crypto/rand"
	"os"
	"testing"
	"time"
)

func TestLivePublishAndLookup(t *testing.T) {
	if os.Getenv("MARMOT_LIVE_DHT") == "" {
		t.Skip("set MARMOT_LIVE_DHT=1 to publish a throwaway entry to the public directory and read it back")
	}
	seed, public := newSeed(t)
	salt := make([]byte, 16)
	rand.Read(salt)
	value := make([]byte, 850)
	rand.Read(value)
	ctx := context.Background()
	started := time.Now()
	stored, err := new(Client).Publish(ctx, seed, salt, uint64(time.Now().UnixMilli()), value)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("stored on %d nodes in %v", stored, time.Since(started).Round(time.Millisecond))
	started = time.Now()
	got, _, err := new(Client).Lookup(ctx, public, salt)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(value) {
		t.Fatal("read back a different value")
	}
	t.Logf("read back in %v", time.Since(started).Round(time.Millisecond))
}
