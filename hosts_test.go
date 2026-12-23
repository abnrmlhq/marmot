package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"marmot/internal/mesh"
	"marmot/internal/wire"
)

func sampleStatus(t *testing.T) mesh.Status {
	t.Helper()
	network, _, err := wire.NewNetwork(netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	key := func() wire.Key {
		k, _ := wire.NewPrivateKey()
		return k.Public()
	}
	self, twin, clash := key(), key(), key()
	return mesh.Status{
		Key: self, Name: "desk", Addr6: network.Addr6(self), Addr4: network.Addr4(self), Owns4: true,
		Peers: []mesh.PeerStatus{
			{Key: twin, Name: "desk", Addr6: network.Addr6(twin), Addr4: network.Addr4(twin), Owns4: true},
			{Key: clash, Name: "phone", Addr6: network.Addr6(clash), Addr4: network.Addr4(clash)},
		},
	}
}

func TestDevicesWithTheSameNameStayDistinguishable(t *testing.T) {
	names := map[string]bool{}
	for _, d := range devices(sampleStatus(t)) {
		if names[d.Name] {
			t.Fatalf("name %q used twice", d.Name)
		}
		names[d.Name] = true
	}
	if !names["desk"] || !names["phone"] {
		t.Fatalf("got names %v", names)
	}
}

func TestDeviceIsFoundByNameKeyOrHostname(t *testing.T) {
	s := sampleStatus(t)
	phone := s.Peers[1]
	for _, query := range []string{"phone", "Phone.marmot", phone.Key.String(), phone.Key.String() + ".marmot"} {
		d, ok := findDevice(s, query)
		if !ok || d.Key != phone.Key {
			t.Fatalf("%q did not find the phone", query)
		}
	}
	if _, ok := findDevice(s, "nobody"); ok {
		t.Fatal("found a device that does not exist")
	}
}

func TestHostsFileKeepsForeignLinesAndReplacesOnlyOurBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	original := "127.0.0.1 localhost\n::1 localhost\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	s := sampleStatus(t)
	for round := 0; round < 2; round++ {
		if err := syncHosts(path, hostsBlock(devices(s))); err != nil {
			t.Fatal(err)
		}
	}
	written, _ := os.ReadFile(path)
	text := string(written)
	if !strings.HasPrefix(text, original) || strings.Count(text, hostsBegin) != 1 {
		t.Fatalf("unexpected hosts file:\n%s", text)
	}
	phone := s.Peers[1]
	if !strings.Contains(text, phone.Addr6.String()+" phone.marmot "+phone.Key.String()+".marmot") {
		t.Fatalf("phone is not reachable by name and key:\n%s", text)
	}
	for _, line := range strings.Split(text, "\n") {
		for i, field := range strings.Fields(line) {
			if strings.HasPrefix(line, "#") || i == 0 || strings.HasSuffix(field, ".marmot") || !strings.Contains(text[len(original):], line) {
				continue
			}
			t.Fatalf("published a bare name that could shadow another host: %q", line)
		}
	}
	if strings.Contains(text, phone.Addr4.String()+" ") {
		t.Fatalf("a device without its IPv4 address was given one:\n%s", text)
	}
	if err := syncHosts(path, ""); err != nil {
		t.Fatal(err)
	}
	if restored, _ := os.ReadFile(path); string(restored) != original {
		t.Fatalf("hosts file not restored:\n%s", restored)
	}
}
