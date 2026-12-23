package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.json.sig"
	maxManifest   = 64 << 10
	maxBinary     = 128 << 20
)

type Asset struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	Version uint64           `json:"version"`
	Assets  map[string]Asset `json:"assets"`
}

func AssetName(goos, goarch string) string { return "marmot-" + goos + "-" + goarch }

func NewKey() (public string, private string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv.Seed()), nil
}

func ParsePublicKey(text string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a release public key")
	}
	return ed25519.PublicKey(raw), nil
}

func Sign(manifest []byte, private string) (string, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(private))
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", errors.New("not a release private key")
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), manifest)), nil
}

func Describe(version uint64, dir string) ([]byte, error) {
	manifest := Manifest{Version: version, Assets: map[string]Asset{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "marmot-") || entry.IsDir() {
			continue
		}
		f, err := os.Open(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		digest := sha256.New()
		size, err := io.Copy(digest, f)
		f.Close()
		if err != nil {
			return nil, err
		}
		manifest.Assets[entry.Name()] = Asset{SHA256: hex.EncodeToString(digest.Sum(nil)), Size: size}
	}
	if len(manifest.Assets) == 0 {
		return nil, fmt.Errorf("no marmot-<os>-<arch> binaries in %s", dir)
	}
	return json.MarshalIndent(manifest, "", "  ")
}

func Open(manifest []byte, signature []byte, key ed25519.PublicKey) (Manifest, error) {
	var out Manifest
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signature)))
	if err != nil || !ed25519.Verify(key, manifest, sig) {
		return out, errors.New("the release manifest is not signed by this build's release key")
	}
	if err := json.Unmarshal(manifest, &out); err != nil {
		return out, errors.New("the release manifest is unreadable")
	}
	return out, nil
}

type Source struct {
	Base   string
	Key    ed25519.PublicKey
	Client *http.Client
}

func (s Source) get(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(s.Base, "/")+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "marmot-updater")
	response, err := s.Client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("fetch %s: %s", name, response.Status)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(response.Body, limit+1), response.Body}, nil
}

func (s Source) small(ctx context.Context, name string) ([]byte, error) {
	body, err := s.get(ctx, name, maxManifest)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	raw, err := io.ReadAll(body)
	if err == nil && len(raw) > maxManifest {
		err = fmt.Errorf("%s is implausibly large", name)
	}
	return raw, err
}

func (s Source) Latest(ctx context.Context) (Manifest, error) {
	manifest, err := s.small(ctx, ManifestName)
	if err != nil {
		return Manifest{}, err
	}
	signature, err := s.small(ctx, SignatureName)
	if err != nil {
		return Manifest{}, err
	}
	return Open(manifest, signature, s.Key)
}

func (s Source) Download(ctx context.Context, name string, want Asset, dest string) error {
	if want.Size <= 0 || want.Size > maxBinary {
		return fmt.Errorf("%s has an implausible size in the manifest", name)
	}
	body, err := s.get(ctx, name, want.Size)
	if err != nil {
		return err
	}
	defer body.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".marmot-download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	digest := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, digest), body)
	if err == nil {
		err = tmp.Chmod(0o755)
	}
	if closing := tmp.Close(); err == nil {
		err = closing
	}
	if err != nil {
		return err
	}
	if size != want.Size || hex.EncodeToString(digest.Sum(nil)) != want.SHA256 {
		return fmt.Errorf("%s does not match the signed manifest", name)
	}
	return os.Rename(tmp.Name(), dest)
}
