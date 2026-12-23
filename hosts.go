package main

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strings"

	"marmot/internal/mesh"
	"marmot/internal/wire"
)

const (
	hostsBegin  = "# marmot begin"
	hostsEnd    = "# marmot end"
	hostsDomain = ".marmot"
)

type device struct {
	Key    wire.Key
	Name   string
	Addr6  string
	Addr4  string
	Frugal bool
}

func devices(s mesh.Status) []device {
	all := []device{{Key: s.Key, Name: s.Name, Addr6: s.Addr6.String()}}
	if s.Owns4 {
		all[0].Addr4 = s.Addr4.String()
	}
	for _, p := range s.Peers {
		d := device{Key: p.Key, Name: p.Name, Addr6: p.Addr6.String(), Frugal: p.Frugal}
		if p.Owns4 {
			d.Addr4 = p.Addr4.String()
		}
		all = append(all, d)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Key.Less(all[j].Key) })
	taken := map[string]bool{}
	for i := range all {
		if taken[all[i].Name] {
			all[i].Name += "-" + all[i].Key.Short()[:4]
		}
		taken[all[i].Name] = true
	}
	return all
}

func findDevice(s mesh.Status, query string) (device, bool) {
	query = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(query)), hostsDomain)
	all := devices(s)
	if key, err := wire.ParseKey(query); err == nil {
		for _, d := range all {
			if d.Key == key {
				return d, true
			}
		}
		return device{}, false
	}
	for _, d := range all {
		if d.Name == query {
			return d, true
		}
	}
	return device{}, false
}

func hostsBlock(all []device) string {
	var b strings.Builder
	b.WriteString(hostsBegin + "\n")
	for _, d := range all {
		names := d.Name + hostsDomain + " " + d.Key.String() + hostsDomain
		fmt.Fprintf(&b, "%s %s\n", d.Addr6, names)
		if d.Addr4 != "" {
			fmt.Fprintf(&b, "%s %s\n", d.Addr4, names)
		}
	}
	b.WriteString(hostsEnd + "\n")
	return b.String()
}

func replaceHostsBlock(existing string, block string) string {
	var kept []string
	inside := false
	for _, line := range strings.Split(existing, "\n") {
		switch {
		case strings.TrimSpace(line) == hostsBegin:
			inside = true
		case strings.TrimSpace(line) == hostsEnd:
			inside = false
		case !inside:
			kept = append(kept, line)
		}
	}
	body := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if body != "" {
		body += "\n"
	}
	return body + block
}

func syncHosts(path string, block string) error {
	existing, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	updated := []byte(replaceHostsBlock(string(existing), block))
	if bytes.Equal(existing, updated) {
		return nil
	}
	if err := writeAtomic(path, updated, 0o644); err != nil {
		return os.WriteFile(path, updated, 0o644)
	}
	return nil
}
