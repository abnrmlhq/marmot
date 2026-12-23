package main

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	defaultInterface = "utun"
	systemSocket     = "/var/run/marmot.sock"
)

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

const resolverFile = "/etc/resolver/marmot"

func registerNames(ifname string, service netip.Addr, domain string) error {
	if err := os.MkdirAll("/etc/resolver", 0o755); err != nil {
		return err
	}
	return os.WriteFile("/etc/resolver/"+domain, []byte("nameserver "+service.String()+"\n"), 0o644)
}

func unregisterNames() { os.Remove(resolverFile) }

func addRoute(family string, prefix netip.Prefix, name string) error {
	err := run("route", "-q", "-n", "add", family, prefix.Masked().String(), "-interface", name)
	if err != nil && strings.Contains(err.Error(), "File exists") {
		return nil
	}
	return err
}

func configureInterface(name string, addr4 netip.Prefix, addr6 netip.Prefix, mtu int) error {
	if err := run("ifconfig", name, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	if addr4.IsValid() {
		host := addr4.Addr().String()
		if err := run("ifconfig", name, "inet", host+"/32", host, "alias"); err != nil {
			return err
		}
		if err := addRoute("-inet", addr4, name); err != nil {
			return err
		}
	}
	if err := run("ifconfig", name, "inet6", addr6.String(), "alias"); err != nil {
		return err
	}
	return addRoute("-inet6", addr6, name)
}
