package speedtest

import (
	"net"
	"testing"
	"time"
)

func served(t *testing.T) func() (net.Conn, error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go Serve(listener)
	return func() (net.Conn, error) { return net.Dial("tcp", listener.Addr().String()) }
}

func TestBothDirectionsAreMeasured(t *testing.T) {
	result, err := Run(served(t), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if result.SendMbit < 10 || result.ReceiveMbit < 10 {
		t.Fatalf("loopback measured %.1f up, %.1f down", result.SendMbit, result.ReceiveMbit)
	}
}

func TestServerStopsSendingWhenTheAskedTimeIsUp(t *testing.T) {
	conn, err := served(t)()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte{Receive, 1})
	started := time.Now()
	conn.SetReadDeadline(started.Add(10 * time.Second))
	buf := make([]byte, 64<<10)
	for {
		if _, err := conn.Read(buf); err != nil {
			break
		}
	}
	if took := time.Since(started); took > 4*time.Second {
		t.Fatalf("the server kept sending for %v after being asked for 1s", took)
	}
}

func TestServerRefusesMoreThanItsSessionLimit(t *testing.T) {
	dial := served(t)
	var held []net.Conn
	defer func() {
		for _, conn := range held {
			conn.Close()
		}
	}()
	for range maxSessions {
		conn, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte{Send, 5})
		held = append(held, conn)
	}
	time.Sleep(100 * time.Millisecond)
	extra, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	extra.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("a session beyond the limit was served")
	}
}

func TestOutOfRangeRequestsAreRefused(t *testing.T) {
	dial := served(t)
	if _, err := Run(dial, 0, 1); err == nil {
		t.Fatal("a zero-second test ran")
	}
	if _, err := Run(dial, 5, 99); err == nil {
		t.Fatal("a 99-stream test ran")
	}
}
