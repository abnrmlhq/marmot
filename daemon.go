package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"marmot/internal/mesh"
	"marmot/internal/speedtest"
	"marmot/internal/tundns"
	"marmot/internal/wire"
)

const (
	hostsPath           = "/etc/hosts"
	rememberedAbsentees = 32
)

type reply struct {
	Error  string       `json:"error,omitempty"`
	Status *mesh.Status `json:"status,omitempty"`
	Device *device      `json:"device,omitempty"`
}

func up(p paths) error {
	st, err := p.loadState()
	if err != nil {
		return err
	}
	cert, err := st.certificate()
	if err != nil {
		return err
	}
	network := st.Network()
	udp, port, err := mesh.ListenUDP(st.Port)
	if err != nil {
		return fmt.Errorf("listen on udp %d: %w", st.Port, err)
	}
	tunDevice, err := tun.CreateTUN(st.Interface, tunnelMTU)
	if err != nil {
		udp.Close()
		return fmt.Errorf("create tunnel interface (needs root or CAP_NET_ADMIN): %w", err)
	}
	ifname, err := tunDevice.Name()
	if err != nil {
		ifname = st.Interface
	}
	invites := p.invites()
	invites.Sweep()
	changed := make(chan struct{}, 1)
	var running atomic.Pointer[mesh.Node]
	service := tundns.ServiceAddr(network.Prefix6())
	tunDevice = tundns.Wrap(tunDevice, service, rosterLookup(&running))
	node, err := mesh.Start(mesh.Config{
		Network:     network,
		PrivateKey:  st.PrivateKey,
		SignKey:     st.SignKey,
		Cert:        cert,
		RootKey:     st.RootKey,
		Conn:        udp,
		Port:        port,
		STUN:        st.STUN,
		Bootstrap:   st.Bootstrap,
		Advertise:   st.Advertise,
		LocalAddrs:  func() []netip.Addr { return localAddrs(ifname, network) },
		Known:       p.loadPeers(),
		Revocations: p.loadRevocations(),
		Invites:     invites,
		Directory:   directoryFor(st),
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
	}, tunDevice)
	if err != nil {
		return err
	}
	running.Store(node)
	defer node.Close()

	self := node.Key()
	addr4 := netip.PrefixFrom(network.Addr4(self), network.Subnet.Bits())
	addr6 := netip.PrefixFrom(network.Addr6(self), 64)
	if err := configureInterface(ifname, addr4, addr6, tunnelMTU); err != nil {
		return err
	}
	if clash, found := overlappingLocalPrefix(network.Subnet, ifname); found {
		log.Printf("warning: the network's range %v overlaps %v on this device; devices in the overlap may be unreachable", network.Subnet, clash)
	}
	log.Printf("marmot up: %s key %s on %s, %s and %s, udp %d", cert.Name, self, ifname, addr6.Addr(), addr4.Addr(), port)

	os.Remove(p.socket())
	listener, err := net.Listen("unix", p.socket())
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	defer os.Remove(p.socket())
	defer listener.Close()
	os.Chmod(p.socket(), 0o666)
	go serveControl(listener, node, p)

	speed, err := listenOnTunnel(addr6.Addr(), speedtest.Port)
	if err != nil {
		log.Printf("speed test service unavailable: %v", err)
	} else {
		defer speed.Close()
		go speedtest.Serve(speed)
	}

	namesInHostsFile := false
	if st.Hosts {
		if err := registerNames(ifname, service, tundns.Domain); err != nil {
			log.Printf("names: %v; listing .%s names in %s instead", err, tundns.Domain, hostsPath)
			namesInHostsFile = true
		} else {
			log.Printf("names: .%s is answered at %v", tundns.Domain, service)
			defer unregisterNames()
		}
	}
	publish := func() {
		if err := p.savePeers(remember(node.Records(), p.loadPeers())); err != nil {
			log.Printf("remember peers: %v", err)
		}
		if namesInHostsFile {
			if err := syncHosts(hostsPath, hostsBlock(devices(node.Roster()))); err != nil {
				log.Printf("update %s: %v", hostsPath, err)
			}
		}
	}
	publish()
	if namesInHostsFile {
		defer syncHosts(hostsPath, "")
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	var settle <-chan time.Time
	for {
		select {
		case <-changed:
			if settle == nil {
				settle = time.After(2 * time.Second)
			}
		case <-settle:
			settle = nil
			publish()
		case <-signals:
			log.Printf("marmot down")
			return nil
		case <-node.Wait():
			return errors.New("tunnel device closed")
		}
	}
}

func listenOnTunnel(addr netip.Addr, port uint16) (net.Listener, error) {
	var listener net.Listener
	var err error
	for attempt := 0; attempt < 20; attempt++ {
		if listener, err = net.Listen("tcp6", netip.AddrPortFrom(addr, port).String()); err == nil {
			return listener, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil, err
}

func rosterLookup(running *atomic.Pointer[mesh.Node]) tundns.Lookup {
	return func(label string) (tundns.Answer, bool) {
		current := running.Load()
		if current == nil {
			return tundns.Answer{}, false
		}
		d, found := findDevice(current.Roster(), label)
		if !found {
			return tundns.Answer{}, false
		}
		answer := tundns.Answer{Addr6: netip.MustParseAddr(d.Addr6)}
		if d.Addr4 != "" {
			answer.Addr4 = netip.MustParseAddr(d.Addr4)
		}
		return answer, true
	}
}

func remember(current, previous []wire.Record) []wire.Record {
	present := map[wire.Key]bool{}
	for _, rec := range current {
		present[rec.Key] = true
	}
	var absent []wire.Record
	for _, rec := range previous {
		if !present[rec.Key] {
			absent = append(absent, rec)
		}
	}
	sort.Slice(absent, func(i, j int) bool { return absent[i].Seq > absent[j].Seq })
	if len(absent) > rememberedAbsentees {
		absent = absent[:rememberedAbsentees]
	}
	return append(current, absent...)
}

func serveControl(listener net.Listener, node *mesh.Node, p paths) {
	for {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			command, argument, _ := strings.Cut(strings.TrimSpace(line), " ")
			status := node.Roster()
			if command == "status" {
				status = node.Status()
			}
			var out reply
			switch command {
			case "status":
				out.Status = &status
			case "resolve":
				if d, ok := findDevice(status, argument); ok {
					out.Device = &d
				} else {
					out.Error = fmt.Sprintf("no device called %q on this network", argument)
				}
			case "reload":
				node.ApplyRevocations(p.loadRevocations())
			default:
				out.Error = "unknown command"
			}
			json.NewEncoder(c).Encode(out)
		}()
	}
}

func ask(p paths, request string) (reply, error) {
	var out reply
	c, err := net.DialTimeout("unix", p.socket(), 2*time.Second)
	if err != nil {
		return out, errors.New("marmot is not running on this device (start it with 'sudo marmot up' or 'sudo systemctl start marmot')")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintln(c, request); err != nil {
		return out, err
	}
	if err := json.NewDecoder(c).Decode(&out); err != nil {
		return out, err
	}
	if out.Error != "" {
		return out, errors.New(out.Error)
	}
	return out, nil
}
