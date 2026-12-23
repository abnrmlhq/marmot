//go:build !ios

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"marmot/internal/update"
)

type published struct {
	source   update.Source
	restarts int
	binary   string
}

func publishRelease(t *testing.T, version uint64, script string) *published {
	t.Helper()
	public, private, err := update.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	dist := t.TempDir()
	name := update.AssetName("linux", "amd64")
	if err := os.WriteFile(filepath.Join(dist, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest, err := update.Describe(version, dist)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := update.Sign(manifest, private)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dist, update.ManifestName), manifest, 0o644)
	os.WriteFile(filepath.Join(dist, update.SignatureName), []byte(signature), 0o644)
	server := httptest.NewServer(http.FileServer(http.Dir(dist)))
	t.Cleanup(server.Close)
	key, _ := update.ParsePublicKey(public)
	installed := filepath.Join(t.TempDir(), "marmot")
	os.WriteFile(installed, []byte("#!/bin/sh\necho 5\n"), 0o755)
	return &published{source: update.Source{Base: server.URL, Key: key, Client: server.Client()}, binary: installed}
}

func (p *published) apply(running uint64, checkOnly bool, privileged bool) error {
	return applyRelease(p.source, running, p.binary, checkOnly, privileged, func() error {
		p.restarts++
		return nil
	})
}

func (p *published) installed(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(p.binary)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

const versionNine = "#!/bin/sh\necho 9\n"

func TestNewerReleaseReplacesTheBinaryKeepsTheOldOneAndRestarts(t *testing.T) {
	p := publishRelease(t, 9, versionNine)
	if err := p.apply(5, false, true); err != nil {
		t.Fatal(err)
	}
	if p.installed(t) != versionNine || p.restarts != 1 {
		t.Fatalf("installed %q after %d restarts", p.installed(t), p.restarts)
	}
	if previous, _ := os.ReadFile(p.binary + ".previous"); string(previous) != "#!/bin/sh\necho 5\n" {
		t.Fatalf("the previous binary was not kept: %q", previous)
	}
}

func TestSameOrOlderReleaseIsLeftAlone(t *testing.T) {
	p := publishRelease(t, 9, versionNine)
	for _, running := range []uint64{9, 12} {
		if err := p.apply(running, false, true); err != nil {
			t.Fatal(err)
		}
	}
	if p.installed(t) == versionNine || p.restarts != 0 {
		t.Fatal("a release that is not newer was installed")
	}
}

func TestCheckingAndUnprivilegedRunsChangeNothing(t *testing.T) {
	p := publishRelease(t, 9, versionNine)
	if err := p.apply(5, true, true); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(5, false, false); err == nil {
		t.Fatal("an unprivileged update was allowed")
	}
	if p.installed(t) == versionNine || p.restarts != 0 {
		t.Fatal("the binary changed without an update being applied")
	}
}

func TestReleaseThatDoesNotRunAsItsVersionIsNotInstalled(t *testing.T) {
	p := publishRelease(t, 9, "#!/bin/sh\necho 8\n")
	if err := p.apply(5, false, true); err == nil {
		t.Fatal("a build that reports another version was installed")
	}
	if p.installed(t) != "#!/bin/sh\necho 5\n" || p.restarts != 0 {
		t.Fatal("the running binary was replaced by a build that failed its check")
	}
	if _, err := os.Stat(p.binary + ".next"); err == nil {
		t.Fatal("the rejected download was left behind")
	}
}
