package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	defaultInterface = "marmot0"
	systemSocket     = "/run/marmot.sock"
)

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func resolverInUse() bool {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return false
	}
	target, err := filepath.EvalSymlinks("/etc/resolv.conf")
	if err != nil {
		return false
	}
	if strings.HasPrefix(target, "/run/systemd/resolve/") {
		return true
	}
	content, err := os.ReadFile(target)
	return err == nil && strings.Contains(string(content), "127.0.0.53")
}

func registerNames(ifname string, service netip.Addr, domain string) error {
	if !resolverInUse() {
		return errors.New("systemd-resolved is not this system's resolver")
	}
	steps := [][]string{
		{"dns", ifname, service.String()},
		{"domain", ifname, "~" + domain},
		{"default-route", ifname, "false"},
		{"dnssec", ifname, "no"},
		{"llmnr", ifname, "no"},
		{"mdns", ifname, "no"},
	}
	for _, step := range steps {
		if err := run("resolvectl", step...); err != nil {
			return err
		}
	}
	return nil
}

func unregisterNames() {}

func configureInterface(name string, addr4 netip.Prefix, addr6 netip.Prefix, mtu int) error {
	if err := run("ip", "link", "set", "dev", name, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	if addr4.IsValid() {
		if err := run("ip", "addr", "replace", addr4.String(), "dev", name); err != nil {
			return err
		}
	}
	return run("ip", "-6", "addr", "replace", addr6.String(), "dev", name, "nodad")
}
