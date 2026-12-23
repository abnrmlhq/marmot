package mesh

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"marmot/internal/netsim"
	"marmot/internal/wire"
)

type entry struct {
	seq   uint64
	value []byte
}

type memoryDirectory struct {
	mu      sync.Mutex
	entries map[string]entry
	lookups int
}

func newMemoryDirectory() *memoryDirectory { return &memoryDirectory{entries: map[string]entry{}} }

func slot(signer wire.Key, salt []byte) string { return string(signer[:]) + string(salt) }

func (d *memoryDirectory) Publish(_ context.Context, signSeed wire.Key, salt []byte, seq uint64, value []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := slot(signSeed.SigningPublic(), salt)
	if d.entries[key].seq > seq {
		return errors.New("older than the stored entry")
	}
	d.entries[key] = entry{seq, append([]byte{}, value...)}
	return nil
}

func (d *memoryDirectory) Lookup(_ context.Context, signer wire.Key, salt []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lookups++
	e, ok := d.entries[slot(signer, salt)]
	if !ok {
		return nil, errors.New("not found")
	}
	return e.value, nil
}

func (d *memoryDirectory) lookupCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lookups
}

func (d *memoryDirectory) values() [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out [][]byte
	for _, e := range d.entries {
		out = append(out, e.value)
	}
	return out
}

func (w *world) homeAndRoamingPhone(directory Directory) (home, phone *member, cellular *netsim.Host) {
	w.t.Helper()
	lan := w.net.NAT("203.0.113.10", netsim.PortRestricted)
	home = w.start(w.identity("home"), w.behind(lan, "192.168.1.2"), setup{directory: directory})
	phone = w.start(w.identity("phone"), w.behind(lan, "192.168.1.3"), setup{frugal: true, roams: true, directory: directory}, at(home, "192.168.1.2:41820"))
	w.awaitBoth(home, phone, PathDirect)
	w.pingBoth(home, phone)
	cellular = w.behind(w.net.NAT("203.0.113.20", netsim.PortRestricted), "10.20.0.2")
	return home, phone, cellular
}

func TestDevicesBehindRoutersMeetAgainThroughTheDirectoryAfterOneMoves(t *testing.T) {
	w := newWorld(t)
	directory := newMemoryDirectory()
	home, phone, cellular := w.homeAndRoamingPhone(directory)
	phone.moveTo(cellular)
	deadline := time.Now().Add(settle)
	for home.peer(phone).Addr.Addr().String() != "203.0.113.20" {
		if time.Now().After(deadline) {
			t.Fatalf("home has the phone at %v (%s), want its new public address", home.peer(phone).Addr, home.peer(phone).Path)
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.awaitBoth(home, phone, PathDirect)
	w.pingBoth(home, phone)
}

func TestWithoutADirectoryDevicesBehindRoutersStayApartAfterOneMoves(t *testing.T) {
	w := newWorld(t)
	home, phone, cellular := w.homeAndRoamingPhone(nil)
	phone.moveTo(cellular)
	w.awaitPath(home, phone, PathNone)
	time.Sleep(DefaultTiming().Faster(20).Trust * frugalTrustFactor * 2)
	if path := home.peer(phone).Path; path != PathNone {
		t.Fatalf("home reaches the moved phone (%s) with nothing to tell it where the phone went", path)
	}
}

func TestDirectoryEntriesAreUnreadableOutsideTheNetwork(t *testing.T) {
	w := newWorld(t)
	directory := newMemoryDirectory()
	a := w.start(w.identity("a"), w.public("203.0.113.1"), setup{directory: directory})
	deadline := time.Now().Add(settle)
	for len(directory.values()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("a never published itself")
		}
		time.Sleep(20 * time.Millisecond)
	}
	sealed := directory.values()[0]
	if rec, ok := w.network.OpenRendezvous(a.Key(), sealed); !ok || rec.Key != a.Key() {
		t.Fatal("a member cannot read a's entry")
	}
	stranger, _, err := wire.NewNetwork(w.network.Subnet)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stranger.OpenRendezvous(a.Key(), sealed); ok {
		t.Fatal("another network read a's entry")
	}
}

func TestReachableDevicesAreNotLookedUp(t *testing.T) {
	w := newWorld(t)
	directory := newMemoryDirectory()
	a := w.start(w.identity("a"), w.public("203.0.113.1"), setup{directory: directory})
	b := w.start(w.identity("b"), w.public("203.0.113.2"), setup{directory: directory}, at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	time.Sleep(DefaultTiming().Faster(20).Seek * 4)
	if n := directory.lookupCount(); n != 0 {
		t.Fatalf("%d lookups for devices that were reachable throughout", n)
	}
}

func TestLookupsForAnAbsentDeviceThinOut(t *testing.T) {
	w := newWorld(t)
	directory := newMemoryDirectory()
	a := w.start(w.identity("a"), w.public("203.0.113.1"), setup{directory: directory})
	b := w.start(w.identity("b"), w.public("203.0.113.2"), setup{directory: directory}, at(a, hub))
	w.awaitBoth(a, b, PathDirect)
	b.Close()
	w.awaitPath(a, b, PathNone)
	timing := DefaultTiming().Faster(20)
	time.Sleep(timing.Seek * 16)
	if n := directory.lookupCount(); n == 0 || n > 6 {
		t.Fatalf("%d lookups in sixteen seek intervals, want a few that back off", n)
	}
}

func TestForgedDirectoryEntryIsIgnored(t *testing.T) {
	w := newWorld(t)
	directory := newMemoryDirectory()
	home, phone, _ := w.homeAndRoamingPhone(directory)
	impostor := w.identity("phone")
	forged := impostor.record(uint64(time.Now().Add(time.Hour).UnixMilli()), "203.0.113.99:41820")
	forged.Key = phone.Key()
	sealed, err := w.network.SealRendezvous(forged)
	if err != nil {
		t.Fatal(err)
	}
	directory.mu.Lock()
	directory.entries[slot(phone.cert.SignKey, w.network.RendezvousSalt(phone.Key()))] = entry{1 << 60, sealed}
	directory.mu.Unlock()
	phone.socket.Close()
	w.awaitPath(home, phone, PathNone)
	time.Sleep(DefaultTiming().Faster(20).Seek * 3)
	for _, ep := range home.peer(phone).Endpoints {
		if ep.Addr().String() == "203.0.113.99" {
			t.Fatal("home took an address from an entry the phone did not sign")
		}
	}
}
