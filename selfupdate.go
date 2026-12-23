//go:build !ios

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"marmot/internal/update"
)

var (
	buildVersion = "0"
	releaseRepo  = ""
	releaseKey   = ""
)

func runningVersion() uint64 {
	version, _ := strconv.ParseUint(buildVersion, 10, 64)
	return version
}

func releaseSource() (update.Source, error) {
	if releaseRepo == "" || releaseKey == "" {
		return update.Source{}, errors.New("this build was not made by a release and has nowhere to update from")
	}
	key, err := update.ParsePublicKey(releaseKey)
	if err != nil {
		return update.Source{}, err
	}
	return update.Source{
		Base:   "https://github.com/" + releaseRepo + "/releases/latest/download",
		Key:    key,
		Client: &http.Client{Timeout: 5 * time.Minute},
	}, nil
}

func selfUpdate(checkOnly bool) error {
	source, err := releaseSource()
	if err != nil {
		return err
	}
	restart := func() error { return nil }
	if serviceInstalled() {
		restart = restartService
	}
	return applyRelease(source, runningVersion(), installedBinary, checkOnly, os.Geteuid() == 0, restart)
}

func applyRelease(source update.Source, running uint64, binary string, checkOnly bool, privileged bool, restart func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	latest, err := source.Latest(ctx)
	if err != nil {
		return err
	}
	if latest.Version <= running {
		fmt.Printf("up to date (version %d)\n", running)
		return nil
	}
	if checkOnly {
		fmt.Printf("version %d is available (running %d): run 'sudo marmot update'\n", latest.Version, running)
		return nil
	}
	if !privileged {
		return errors.New("update needs root: run it with sudo")
	}
	name := update.AssetName(runtime.GOOS, runtime.GOARCH)
	asset, published := latest.Assets[name]
	if !published {
		return fmt.Errorf("version %d has no build for %s/%s", latest.Version, runtime.GOOS, runtime.GOARCH)
	}
	next := binary + ".next"
	defer os.Remove(next)
	if err := source.Download(ctx, name, asset, next); err != nil {
		return err
	}
	reported, err := exec.CommandContext(ctx, next, "version").Output()
	if err != nil || strings.TrimSpace(string(reported)) != strconv.FormatUint(latest.Version, 10) {
		return fmt.Errorf("the downloaded build does not run as version %d on this device; keeping the current one", latest.Version)
	}
	if err := copyFile(binary, binary+".previous"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(next, binary); err != nil {
		return err
	}
	fmt.Printf("updated from version %d to %d\n", running, latest.Version)
	return restart()
}
