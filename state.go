package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"

	"marmot/internal/mesh"
	"marmot/internal/wire"
)

const (
	defaultDir  = "/var/lib/marmot"
	defaultPort = 41820
	tunnelMTU   = 1280
)

var defaultSTUN = []string{"stun.cloudflare.com:3478", "stun.cloudflare.com:53"}

type State struct {
	PrivateKey  wire.Key         `json:"private_key"`
	SignKey     wire.Key         `json:"sign_key"`
	Cert        []byte           `json:"cert"`
	Root        wire.Key         `json:"root"`
	RootKey     *wire.Key        `json:"root_key,omitempty"`
	Subnet      netip.Prefix     `json:"subnet"`
	Port        uint16           `json:"port"`
	Interface   string           `json:"interface"`
	Bootstrap   []mesh.Bootstrap `json:"bootstrap"`
	Advertise   []string         `json:"advertise"`
	STUN        []string         `json:"stun"`
	Hosts       bool             `json:"hosts"`
	NoDirectory bool             `json:"no_directory,omitempty"`
}

func (s State) Network() wire.Network { return wire.Network{Root: s.Root, Subnet: s.Subnet} }

func (s State) certificate() (wire.Cert, error) {
	cert, rest, err := wire.ParseCert(s.Cert)
	if err != nil || len(rest) != 0 || !cert.Valid(s.Root) || cert.Key != s.PrivateKey.Public() {
		return cert, errors.New("this device's certificate is missing or does not match its keys")
	}
	return cert, nil
}

func sealState(s State) (string, error) {
	raw, err := json.Marshal(s)
	return string(raw), err
}

func openState(sealed string) (State, error) {
	var s State
	if err := json.Unmarshal([]byte(sealed), &s); err != nil {
		return s, errors.New("this device's stored identity is unreadable")
	}
	if _, err := s.certificate(); err != nil {
		return s, err
	}
	return s, s.Network().Validate()
}

type paths struct{ dir string }

func (p paths) state() string   { return filepath.Join(p.dir, "state.json") }
func (p paths) peers() string   { return filepath.Join(p.dir, "peers.json") }
func (p paths) revoked() string { return filepath.Join(p.dir, "revoked.json") }

func (p paths) socket() string {
	if p.dir == defaultDir {
		return systemSocket
	}
	return filepath.Join(p.dir, "marmot.sock")
}

func (p paths) loadState() (State, error) {
	var s State
	raw, err := os.ReadFile(p.state())
	if errors.Is(err, os.ErrNotExist) {
		return s, errors.New("this device has not joined a network yet: run 'marmot init' or 'marmot join <invite>'")
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	return s, s.Network().Validate()
}

func (p paths) saveState(s State) error {
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return err
	}
	return writeJSON(p.state(), s)
}

func (p paths) loadPeers() []wire.Record {
	var encoded [][]byte
	raw, err := os.ReadFile(p.peers())
	if err != nil || json.Unmarshal(raw, &encoded) != nil {
		return nil
	}
	var records []wire.Record
	for _, e := range encoded {
		if rec, err := wire.ParseRecord(e); err == nil {
			records = append(records, rec)
		}
	}
	return records
}

func (p paths) savePeers(records []wire.Record) error {
	encoded := make([][]byte, 0, len(records))
	for _, rec := range records {
		encoded = append(encoded, rec.Append(nil))
	}
	return writeJSON(p.peers(), encoded)
}

func (p paths) loadRevocations() wire.Revocations {
	var encoded []byte
	raw, err := os.ReadFile(p.revoked())
	if err != nil || json.Unmarshal(raw, &encoded) != nil {
		return wire.Revocations{}
	}
	list, err := wire.ParseRevocations(encoded)
	if err != nil {
		return wire.Revocations{}
	}
	return list
}

func (p paths) saveRevocations(list wire.Revocations) error {
	return writeJSON(p.revoked(), list.Append(nil))
}

func writeJSON(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(raw, '\n'), 0o600)
}

func writeAtomic(path string, content []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".marmot-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
