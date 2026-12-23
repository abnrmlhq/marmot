package speedtest

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	Port        = 41821
	Send        = 'U'
	Receive     = 'D'
	MaxSeconds  = 15
	maxSessions = 8
	chunk       = 256 << 10
	sendChunk   = 32 << 10
	lingering   = 3 * time.Second
)

var errNoCount = errors.New("the other device did not say how much arrived: update marmot on it")

type Result struct {
	SendMbit    float64
	ReceiveMbit float64
}

func Serve(listener net.Listener) {
	sessions := make(chan struct{}, maxSessions)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case sessions <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-sessions }()
			defer conn.Close()
			serveOne(conn)
		}()
	}
}

func serveOne(conn net.Conn) {
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	seconds := min(int(header[1]), MaxSeconds)
	conn.SetDeadline(time.Now().Add(time.Duration(seconds+2) * time.Second))
	switch header[0] {
	case Send:
		conn.SetReadDeadline(time.Now().Add(time.Duration(seconds) * time.Second))
		received, _ := io.Copy(io.Discard, conn)
		conn.SetDeadline(time.Now().Add(lingering))
		if _, err := conn.Write(binary.BigEndian.AppendUint64(nil, uint64(received))); err != nil {
			return
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		io.Copy(io.Discard, conn)
	case Receive:
		conn.SetWriteDeadline(time.Now().Add(time.Duration(seconds) * time.Second))
		buf := make([]byte, chunk)
		for {
			if _, err := conn.Write(buf); err != nil {
				return
			}
		}
	}
}

func Run(dial func() (net.Conn, error), seconds int, streams int) (Result, error) {
	if seconds < 1 || seconds > MaxSeconds {
		return Result{}, errors.New("a speed test runs for 1 to 15 seconds")
	}
	if streams < 1 || streams > maxSessions {
		return Result{}, errors.New("a speed test uses 1 to 8 streams")
	}
	sent, err := measure(dial, Send, seconds, streams)
	if err != nil {
		return Result{}, err
	}
	received, err := measure(dial, Receive, seconds, streams)
	return Result{SendMbit: sent, ReceiveMbit: received}, err
}

func measure(dial func() (net.Conn, error), direction byte, seconds int, streams int) (float64, error) {
	var conns []net.Conn
	defer func() {
		for _, conn := range conns {
			conn.Close()
		}
	}()
	for range streams {
		conn, err := dial()
		if err != nil {
			return 0, err
		}
		conns = append(conns, conn)
	}
	var moved atomic.Int64
	var uncounted atomic.Bool
	var running sync.WaitGroup
	started := time.Now()
	length := time.Duration(seconds) * time.Second
	deadline := started.Add(length)
	for _, conn := range conns {
		running.Add(1)
		go func() {
			defer running.Done()
			conn.SetDeadline(deadline)
			if _, err := conn.Write([]byte{direction, byte(seconds)}); err != nil {
				return
			}
			if direction == Receive {
				buf := make([]byte, chunk)
				for {
					n, err := conn.Read(buf)
					moved.Add(int64(n))
					if err != nil {
						return
					}
				}
			}
			buf := make([]byte, sendChunk)
			for {
				if _, err := conn.Write(buf); err != nil {
					break
				}
			}
			conn.SetReadDeadline(time.Now().Add(lingering))
			count := make([]byte, 8)
			if _, err := io.ReadFull(conn, count); err != nil {
				uncounted.Store(true)
				return
			}
			moved.Add(int64(binary.BigEndian.Uint64(count)))
		}()
	}
	running.Wait()
	if uncounted.Load() {
		return 0, errNoCount
	}
	if moved.Load() == 0 {
		return 0, errors.New("no data moved: the other device did not take part")
	}
	elapsed := time.Since(started)
	if direction == Send {
		elapsed = length
	}
	return float64(moved.Load()) * 8 / elapsed.Seconds() / 1e6, nil
}
