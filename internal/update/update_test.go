package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

type release struct {
	source  Source
	files   map[string][]byte
	private string
}

func publish(t *testing.T, version uint64, binary string) *release {
	t.Helper()
	public, private, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	built := t.TempDir()
	os.WriteFile(filepath.Join(built, "marmot-linux-amd64"), []byte(binary), 0o755)
	manifest, err := Describe(version, built)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := Sign(manifest, private)
	if err != nil {
		t.Fatal(err)
	}
	r := &release{private: private, files: map[string][]byte{
		ManifestName:         manifest,
		SignatureName:        []byte(signature),
		"marmot-linux-amd64": []byte(binary),
	}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		body, found := r.files[q.URL.Path[1:]]
		if !found {
			http.NotFound(w, q)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(server.Close)
	key, _ := ParsePublicKey(public)
	r.source = Source{Base: server.URL, Key: key, Client: server.Client()}
	return r
}

func TestSignedReleaseIsFetchedAndInstalledByteForByte(t *testing.T) {
	r := publish(t, 7, "new binary")
	manifest, err := r.source.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != 7 {
		t.Fatalf("version %d", manifest.Version)
	}
	dest := filepath.Join(t.TempDir(), "marmot")
	name := AssetName("linux", "amd64")
	if err := r.source.Download(context.Background(), name, manifest.Assets[name], dest); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	info, _ := os.Stat(dest)
	if string(got) != "new binary" || info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("installed %q with mode %v", got, info.Mode())
	}
}

func TestManifestSignedByAnotherKeyIsRefused(t *testing.T) {
	r := publish(t, 7, "new binary")
	_, stranger, _ := NewKey()
	forged, _ := Sign(r.files[ManifestName], stranger)
	r.files[SignatureName] = []byte(forged)
	if _, err := r.source.Latest(context.Background()); err == nil {
		t.Fatal("a manifest signed by a stranger was accepted")
	}
}

func TestAlteredManifestIsRefused(t *testing.T) {
	r := publish(t, 7, "new binary")
	r.files[ManifestName] = append(r.files[ManifestName], ' ')
	if _, err := r.source.Latest(context.Background()); err == nil {
		t.Fatal("an altered manifest was accepted")
	}
}

func TestSwappedBinaryIsRefusedAndTheOldOneKept(t *testing.T) {
	r := publish(t, 7, "new binary")
	manifest, _ := r.source.Latest(context.Background())
	r.files["marmot-linux-amd64"] = []byte("evil  twin")
	dest := filepath.Join(t.TempDir(), "marmot")
	os.WriteFile(dest, []byte("old binary"), 0o755)
	if err := r.source.Download(context.Background(), "marmot-linux-amd64", manifest.Assets["marmot-linux-amd64"], dest); err == nil {
		t.Fatal("a binary that does not match the manifest was installed")
	}
	if kept, _ := os.ReadFile(dest); string(kept) != "old binary" {
		t.Fatalf("the installed binary became %q", kept)
	}
	leftovers, _ := os.ReadDir(filepath.Dir(dest))
	if len(leftovers) != 1 {
		t.Fatalf("%d files left beside the binary", len(leftovers))
	}
}

func TestOversizedBinaryIsCutOffAtTheSignedSize(t *testing.T) {
	r := publish(t, 7, "new binary")
	manifest, _ := r.source.Latest(context.Background())
	r.files["marmot-linux-amd64"] = make([]byte, 1<<20)
	dest := filepath.Join(t.TempDir(), "marmot")
	if err := r.source.Download(context.Background(), "marmot-linux-amd64", manifest.Assets["marmot-linux-amd64"], dest); err == nil {
		t.Fatal("an oversized binary was installed")
	}
}
