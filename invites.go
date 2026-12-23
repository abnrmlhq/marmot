package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"marmot/internal/mesh"
	"marmot/internal/wire"
)

type pendingInvite struct {
	Token     wire.Key `json:"token"`
	Name      string   `json:"name"`
	Admin     bool     `json:"admin"`
	Expires   int64    `json:"expires"`
	ClaimedBy wire.Key `json:"claimed_by"`
}

type inviteStore struct {
	dir string
	mu  sync.Mutex
}

func (p paths) invites() *inviteStore { return &inviteStore{dir: filepath.Join(p.dir, "invites")} }

func (s *inviteStore) path(id wire.InviteID) string { return filepath.Join(s.dir, id.String()+".json") }

func (s *inviteStore) Add(inv wire.Invite, name string, admin bool, lifetime time.Duration) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	return writeJSON(s.path(inv.ID()), pendingInvite{Token: inv.Token, Name: name, Admin: admin, Expires: time.Now().Add(lifetime).Unix()})
}

func (s *inviteStore) Promised(name string) bool {
	entries, _ := os.ReadDir(s.dir)
	for _, entry := range entries {
		var pending pendingInvite
		raw, err := os.ReadFile(filepath.Join(s.dir, entry.Name()))
		if err == nil && json.Unmarshal(raw, &pending) == nil && pending.Name == name && time.Now().Unix() < pending.Expires {
			return true
		}
	}
	return false
}

func (s *inviteStore) load(id wire.InviteID) (pendingInvite, bool) {
	var pending pendingInvite
	raw, err := os.ReadFile(s.path(id))
	if err != nil || json.Unmarshal(raw, &pending) != nil {
		return pending, false
	}
	if time.Now().Unix() >= pending.Expires {
		os.Remove(s.path(id))
		return pending, false
	}
	return pending, true
}

func (s *inviteStore) Pending(id wire.InviteID) (mesh.PendingInvite, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, ok := s.load(id)
	return mesh.PendingInvite{Token: pending.Token, Name: pending.Name, Admin: pending.Admin}, ok
}

func (s *inviteStore) Claim(id wire.InviteID, joiner wire.Key) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, ok := s.load(id)
	if !ok {
		return false
	}
	if pending.ClaimedBy.IsZero() {
		pending.ClaimedBy = joiner
		if writeJSON(s.path(id), pending) != nil {
			return false
		}
	}
	return pending.ClaimedBy == joiner
}

func (s *inviteStore) Sweep() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range entries {
		var pending pendingInvite
		path := filepath.Join(s.dir, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &pending) != nil || time.Now().Unix() >= pending.Expires {
			os.Remove(path)
		}
	}
}
