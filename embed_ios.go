package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"marmot/internal/mesh"
	"marmot/internal/tundns"
	"marmot/internal/wire"
)

const (
	utunNameOption  = 2
	systemProtocol  = 2
	highestTunnelFd = 1024
	logLimit        = 256 << 10
	memoryTarget    = 24 << 20
)

type embedded struct {
	Error   string       `json:"error,omitempty"`
	Joined  bool         `json:"joined"`
	Running bool         `json:"running"`
	Name    string       `json:"name,omitempty"`
	Key     string       `json:"key,omitempty"`
	Addr6   string       `json:"addr6,omitempty"`
	Addr4   string       `json:"addr4,omitempty"`
	Prefix6 string       `json:"prefix6,omitempty"`
	Subnet  string       `json:"subnet,omitempty"`
	DNS     string       `json:"dns,omitempty"`
	Domain  string       `json:"domain,omitempty"`
	MTU     int          `json:"mtu,omitempty"`
	Admin   bool         `json:"admin"`
	Memory  uint64       `json:"memory,omitempty"`
	Secret  string       `json:"secret,omitempty"`
	Invite  string       `json:"invite,omitempty"`
	Status  *mesh.Status `json:"status,omitempty"`
}

type session struct {
	node    *mesh.Node
	conn    *mesh.SwappableConn
	stopped chan struct{}
}

var (
	sessionLock sync.Mutex
	live        *session
)

func answer(out embedded, err error) *C.char {
	if err != nil {
		out.Error = err.Error()
	}
	raw, _ := json.Marshal(out)
	return C.CString(string(raw))
}

func describe(secret string) (embedded, error) {
	out := embedded{}
	if secret == "" {
		return out, nil
	}
	st, err := openState(secret)
	if err != nil {
		return out, err
	}
	cert, err := st.certificate()
	if err != nil {
		return out, err
	}
	network := st.Network()
	self := st.PrivateKey.Public()
	out.Joined = true
	out.Name = cert.Name
	out.Key = self.String()
	out.Addr6 = network.Addr6(self).String()
	out.Addr4 = network.Addr4(self).String()
	out.Prefix6 = network.Prefix6().String()
	out.Subnet = network.Subnet.String()
	out.DNS = tundns.ServiceAddr(network.Prefix6()).String()
	out.Domain = tundns.Domain
	out.MTU = tunnelMTU
	out.Admin = st.RootKey != nil
	var usage runtime.MemStats
	runtime.ReadMemStats(&usage)
	out.Memory = usage.Sys
	sessionLock.Lock()
	defer sessionLock.Unlock()
	if live != nil {
		out.Running = true
		status := live.node.Status()
		out.Status = &status
	}
	return out, nil
}

func join(text string) (string, error) {
	invite, err := wire.ParseInvite(strings.TrimSpace(text))
	if err != nil {
		return "", err
	}
	st := State{Port: defaultPort, Interface: defaultInterface, STUN: defaultSTUN}
	if st.PrivateKey, err = wire.NewPrivateKey(); err != nil {
		return "", err
	}
	if st.SignKey, err = wire.NewSigningSeed(); err != nil {
		return "", err
	}
	if _, err := redeem(&st, invite); err != nil {
		return "", err
	}
	return sealState(st)
}

func offer(p paths, secret string, name string, admin bool) (string, error) {
	st, err := openState(secret)
	if err != nil {
		return "", err
	}
	sessionLock.Lock()
	current := live
	sessionLock.Unlock()
	if current == nil {
		return "", errors.New("connect first: an invite is redeemed by this device while it is running")
	}
	made, err := offerInvite(p, st, current.node.Status(), name, admin, 24*time.Hour, nil)
	if err != nil {
		return "", err
	}
	return made.invite.String(), nil
}

func expel(p paths, secret string, name string) error {
	st, err := openState(secret)
	if err != nil {
		return err
	}
	sessionLock.Lock()
	current := live
	sessionLock.Unlock()
	if current == nil {
		return errors.New("connect first")
	}
	target, found := findDevice(current.node.Roster(), name)
	if !found {
		return fmt.Errorf("no device called %q on this network", name)
	}
	if err := recordRevocation(p, st, target.Key); err != nil {
		return err
	}
	current.node.ApplyRevocations(p.loadRevocations())
	return nil
}

func networkChanged() {
	sessionLock.Lock()
	current := live
	sessionLock.Unlock()
	if current == nil {
		return
	}
	if err := current.conn.Swap(); err != nil {
		log.Printf("reopen socket after a network change: %v", err)
	}
	current.node.NetworkChanged()
}

func tunnelDevice() (tun.Device, error) {
	for fd := 0; fd <= highestTunnelFd; fd++ {
		name, err := unix.GetsockoptString(fd, systemProtocol, utunNameOption)
		if err != nil || !strings.HasPrefix(name, "utun") {
			continue
		}
		own, err := unix.Dup(fd)
		if err != nil {
			return nil, err
		}
		if err := unix.SetNonblock(own, true); err != nil {
			unix.Close(own)
			return nil, err
		}
		return tun.CreateTUNFromFile(os.NewFile(uintptr(own), "/dev/tun"), 0)
	}
	return nil, errors.New("the system has not handed this extension a tunnel interface")
}

func logTo(p paths) {
	path := filepath.Join(p.dir, "marmot.log")
	if info, err := os.Stat(path); err == nil && info.Size() > logLimit {
		os.Remove(path)
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
}

func start(p paths, secret string) error {
	sessionLock.Lock()
	defer sessionLock.Unlock()
	if live != nil {
		return errors.New("already running")
	}
	logTo(p)
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(memoryTarget)
	st, err := openState(secret)
	if err != nil {
		return err
	}
	cert, err := st.certificate()
	if err != nil {
		return err
	}
	network := st.Network()
	first, port, err := mesh.ListenUDP(st.Port)
	if err != nil {
		if first, port, err = mesh.ListenUDP(0); err != nil {
			return err
		}
	}
	udp := mesh.NewSwappableConn(first, func() (mesh.PacketConn, error) {
		reopened, _, err := mesh.ListenUDP(port)
		return reopened, err
	})
	invites := p.invites()
	invites.Sweep()
	device, err := tunnelDevice()
	if err != nil {
		udp.Close()
		return err
	}
	ifname, _ := device.Name()
	var running atomic.Pointer[mesh.Node]
	device = tundns.Wrap(device, tundns.ServiceAddr(network.Prefix6()), rosterLookup(&running))
	changed := make(chan struct{}, 1)
	node, err := mesh.Start(mesh.Config{
		Network:     network,
		PrivateKey:  st.PrivateKey,
		SignKey:     st.SignKey,
		Cert:        cert,
		RootKey:     st.RootKey,
		Invites:     invites,
		Directory:   directoryFor(st),
		Frugal:      true,
		Timing:      mesh.DefaultTiming().Frugal(),
		Conn:        udp,
		Port:        port,
		STUN:        st.STUN,
		Bootstrap:   st.Bootstrap,
		LocalAddrs:  func() []netip.Addr { return localAddrs(ifname, network) },
		Known:       p.loadPeers(),
		Revocations: p.loadRevocations(),
		OnRevocations: func(list wire.Revocations) {
			if err := p.saveRevocations(list); err != nil {
				log.Printf("remember revocations: %v", err)
			}
		},
		Logf: log.Printf,
		OnChange: func() {
			select {
			case changed <- struct{}{}:
			default:
			}
		},
	}, device)
	if err != nil {
		return err
	}
	running.Store(node)
	current := &session{node: node, conn: udp, stopped: make(chan struct{})}
	live = current
	log.Printf("marmot up: %s key %s on %s, udp %d", cert.Name, node.Key(), ifname, port)
	go func() {
		for {
			select {
			case <-changed:
				time.Sleep(2 * time.Second)
				if err := p.savePeers(remember(node.Records(), p.loadPeers())); err != nil {
					log.Printf("remember peers: %v", err)
				}
			case <-current.stopped:
				return
			}
		}
	}()
	return nil
}

func stop() {
	sessionLock.Lock()
	defer sessionLock.Unlock()
	if live == nil {
		return
	}
	close(live.stopped)
	live.node.Close()
	live = nil
	log.Printf("marmot down")
}

func guarded(work func() error) (err error) {
	defer func() {
		if failure := recover(); failure != nil {
			err = fmt.Errorf("internal error: %v", failure)
		}
	}()
	return work()
}

//export marmotDescribe
func marmotDescribe(secret *C.char) *C.char {
	text := C.GoString(secret)
	var out embedded
	err := guarded(func() (err error) {
		out, err = describe(text)
		return err
	})
	return answer(out, err)
}

//export marmotJoin
func marmotJoin(invite *C.char) *C.char {
	text := C.GoString(invite)
	var out embedded
	err := guarded(func() (err error) {
		out.Secret, err = join(text)
		return err
	})
	return answer(out, err)
}

//export marmotStart
func marmotStart(dir *C.char, secret *C.char) *C.char {
	p := paths{dir: C.GoString(dir)}
	text := C.GoString(secret)
	return answer(embedded{}, guarded(func() error { return start(p, text) }))
}

//export marmotInvite
func marmotInvite(dir *C.char, secret *C.char, name *C.char, admin C.int) *C.char {
	p := paths{dir: C.GoString(dir)}
	text, wanted := C.GoString(secret), C.GoString(name)
	var out embedded
	err := guarded(func() (err error) {
		out.Invite, err = offer(p, text, wanted, admin != 0)
		return err
	})
	return answer(out, err)
}

//export marmotRevoke
func marmotRevoke(dir *C.char, secret *C.char, name *C.char) *C.char {
	p := paths{dir: C.GoString(dir)}
	text, wanted := C.GoString(secret), C.GoString(name)
	return answer(embedded{}, guarded(func() error { return expel(p, text, wanted) }))
}

//export marmotNetworkChanged
func marmotNetworkChanged() {
	networkChanged()
}

//export marmotStop
func marmotStop() {
	stop()
}
