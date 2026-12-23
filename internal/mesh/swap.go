package mesh

import (
	"net/netip"
	"sync"
	"time"
)

type SwappableConn struct {
	listen   func() (PacketConn, error)
	lock     sync.RWMutex
	current  PacketConn
	deadline time.Time
	closed   bool
}

func NewSwappableConn(first PacketConn, reopen func() (PacketConn, error)) *SwappableConn {
	return &SwappableConn{listen: reopen, current: first}
}

func (s *SwappableConn) active() (PacketConn, bool) {
	s.lock.RLock()
	defer s.lock.RUnlock()
	return s.current, s.closed
}

func (s *SwappableConn) Swap() error {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.closed {
		return nil
	}
	s.current.Close()
	next, err := s.listen()
	if err != nil {
		return err
	}
	next.SetReadDeadline(s.deadline)
	s.current = next
	return nil
}

func (s *SwappableConn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	for {
		conn, _ := s.active()
		n, from, err := conn.ReadFrom(b)
		if err == nil {
			return n, from, nil
		}
		if replacement, closed := s.active(); closed || replacement == conn {
			return n, from, err
		}
	}
}

func (s *SwappableConn) WriteTo(b []byte, to netip.AddrPort) error {
	conn, _ := s.active()
	return conn.WriteTo(b, to)
}

func (s *SwappableConn) SetReadDeadline(t time.Time) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.deadline = t
	return s.current.SetReadDeadline(t)
}

func (s *SwappableConn) Close() error {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.closed = true
	return s.current.Close()
}
