package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"marmot/internal/update"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, "release:", err)
	os.Exit(1)
}

func main() {
	switch {
	case len(os.Args) == 3 && os.Args[1] == "keygen":
		if _, err := os.Stat(os.Args[2]); err == nil {
			fail(fmt.Errorf("%s already exists", os.Args[2]))
		}
		public, private, err := update.NewKey()
		if err != nil {
			fail(err)
		}
		if err := os.MkdirAll(filepath.Dir(os.Args[2]), 0o700); err != nil {
			fail(err)
		}
		if err := os.WriteFile(os.Args[2], []byte(private+"\n"), 0o600); err != nil {
			fail(err)
		}
		fmt.Println(public)
	case len(os.Args) == 5 && os.Args[1] == "sign":
		version, err := strconv.ParseUint(os.Args[2], 10, 64)
		if err != nil {
			fail(err)
		}
		private, err := os.ReadFile(os.Args[4])
		if err != nil {
			fail(err)
		}
		manifest, err := update.Describe(version, os.Args[3])
		if err != nil {
			fail(err)
		}
		signature, err := update.Sign(manifest, string(private))
		if err != nil {
			fail(err)
		}
		if err := os.WriteFile(filepath.Join(os.Args[3], update.ManifestName), manifest, 0o644); err != nil {
			fail(err)
		}
		if err := os.WriteFile(filepath.Join(os.Args[3], update.SignatureName), []byte(signature+"\n"), 0o644); err != nil {
			fail(err)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: release keygen PRIVATE_KEY_FILE | release sign VERSION DIST_DIR PRIVATE_KEY_FILE")
		os.Exit(2)
	}
}
