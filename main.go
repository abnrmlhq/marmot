package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"marmot/internal/mesh"
	"marmot/internal/speedtest"
	"marmot/internal/wire"
)

const usage = `marmot: a private WireGuard mesh for your own devices

  marmot install                 install the binary and a systemd service (root)
  marmot init [flags]            start a new network on this device (root)
  marmot invite <name> [flags]   print a single-use invite for a device to be called <name> (root, admin device)
  marmot join <invite> [flags]   join this device to a network (root)
  marmot revoke <name|key>       remove a device from the network for good (root, admin device)
  marmot up                      run the daemon in the foreground (root)
  marmot status [-l] [--json]    show devices and how each is reached
  marmot addr <name|key>         print the address of a device
  marmot dial <name|key> <port>  connect stdin/stdout to a TCP port on a device
  marmot speedtest <name|key>    measure throughput to a device through the tunnel
  marmot version                 print this build's version number
  marmot update [--check]        install the latest signed release (root)
  marmot autoupdate on|off       let this device install signed releases by itself (root)
  marmot directory on|off        publish this device's sealed address to the public directory and look lost devices up there (root; default on)
  marmot uninstall               remove the service and binary (root)

flags for init and join:
  --port PORT            UDP port (default 41820)
  --advertise HOST:PORT  a public address that reaches this device's UDP port (repeatable)
  --stun HOST:PORT       STUN server (repeatable; default stun.cloudflare.com)
  --no-names             do not publish <device>.marmot names on this device
  --name NAME            this device's name (init only; default: hostname)
  --subnet CIDR          IPv4 range for the network (init only; default a random 10.x.0.0/16)

flags for speedtest:
  --seconds N            how long each direction runs (default 5, at most 15)
  --streams N            parallel connections (default 1, at most 8)

flags for invite:
  --expires DURATION     how long the invite stays valid (default 24h)
  --admin                let the new device invite and revoke devices too
  --advertise HOST:PORT  an extra address the new device should try

Every command accepts --dir DIR (or MARMOT_DIR) to use a state directory other than /var/lib/marmot.
`

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := dispatch(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "marmot:", err)
		os.Exit(1)
	}
}

type options struct {
	dir       string
	name      string
	port      uint
	advertise list
	stun      list
	noHosts   bool
	subnet    string
	expires   time.Duration
	admin     bool
	seconds   int
	streams   int
	long      bool
	check     bool
	json      bool
	rest      []string
}

func parse(command string, args []string) (options, error) {
	var o options
	var positional []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		args = args[1:]
	}
	fs := flag.NewFlagSet("marmot "+command, flag.ContinueOnError)
	dir := os.Getenv("MARMOT_DIR")
	if dir == "" {
		dir = defaultDir
	}
	fs.StringVar(&o.dir, "dir", dir, "")
	fs.StringVar(&o.name, "name", "", "")
	fs.UintVar(&o.port, "port", defaultPort, "")
	fs.Var(&o.advertise, "advertise", "")
	fs.Var(&o.stun, "stun", "")
	fs.BoolVar(&o.noHosts, "no-names", false, "")
	fs.BoolVar(&o.noHosts, "no-hosts", false, "")
	fs.StringVar(&o.subnet, "subnet", "", "")
	fs.DurationVar(&o.expires, "expires", 24*time.Hour, "")
	fs.BoolVar(&o.admin, "admin", false, "")
	fs.BoolVar(&o.long, "l", false, "")
	fs.BoolVar(&o.check, "check", false, "")
	fs.IntVar(&o.seconds, "seconds", 5, "")
	fs.IntVar(&o.streams, "streams", 1, "")
	fs.BoolVar(&o.json, "json", false, "")
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	o.rest = append(positional, fs.Args()...)
	return o, nil
}

func dispatch(command string, args []string) error {
	o, err := parse(command, args)
	if err != nil {
		return err
	}
	p := paths{o.dir}
	switch command {
	case "init":
		return enrol(p, o, nil)
	case "join":
		if len(o.rest) != 1 {
			return errors.New("usage: marmot join <invite>")
		}
		inv, err := wire.ParseInvite(o.rest[0])
		if err != nil {
			return err
		}
		return enrol(p, o, &inv)
	case "invite":
		if len(o.rest) != 1 {
			return errors.New("usage: marmot invite <name-for-the-new-device>")
		}
		return invite(p, o, o.rest[0])
	case "revoke":
		if len(o.rest) != 1 {
			return errors.New("usage: marmot revoke <name|key>")
		}
		return revoke(p, o.rest[0])
	case "up":
		return up(p)
	case "status":
		return status(p, o)
	case "addr":
		if len(o.rest) != 1 {
			return errors.New("usage: marmot addr <name|key>")
		}
		d, err := resolve(p, o.rest[0])
		if err != nil {
			return err
		}
		fmt.Println(d.Addr6)
		return nil
	case "dial":
		if len(o.rest) != 2 {
			return errors.New("usage: marmot dial <name|key> <port>")
		}
		return dial(p, o.rest[0], o.rest[1])
	case "speedtest":
		if len(o.rest) != 1 {
			return errors.New("usage: marmot speedtest <name|key>")
		}
		return speedTest(p, o.rest[0], o.seconds, o.streams)
	case "version":
		fmt.Println(buildVersion)
		return nil
	case "update":
		return selfUpdate(o.check)
	case "autoupdate":
		if len(o.rest) != 1 {
			return errors.New("usage: marmot autoupdate on|off")
		}
		return autoUpdate(o.rest[0])
	case "directory":
		if len(o.rest) != 1 {
			return errors.New("usage: marmot directory on|off")
		}
		return setDirectory(p, o.rest[0])
	case "install":
		return install()
	case "uninstall":
		return uninstall()
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q; run 'marmot help'", command)
}

func checkHostPorts(values []string) error {
	for _, v := range values {
		host, port, err := net.SplitHostPort(v)
		if err != nil || host == "" || port == "" || len(v) > 255 {
			return fmt.Errorf("%q is not HOST:PORT", v)
		}
	}
	return nil
}

func enrol(p paths, o options, invite *wire.Invite) error {
	if _, err := os.Stat(p.state()); err == nil {
		return fmt.Errorf("this device already belongs to a network (%s); remove that file to start over", p.state())
	}
	if o.port == 0 || o.port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if err := checkHostPorts(o.advertise); err != nil {
		return err
	}
	if err := checkHostPorts(o.stun); err != nil {
		return err
	}
	private, err := wire.NewPrivateKey()
	if err != nil {
		return err
	}
	signSeed, err := wire.NewSigningSeed()
	if err != nil {
		return err
	}
	st := State{
		PrivateKey: private,
		SignKey:    signSeed,
		Port:       uint16(o.port),
		Interface:  defaultInterface,
		Advertise:  o.advertise,
		STUN:       o.stun,
		Hosts:      !o.noHosts,
	}
	if len(st.STUN) == 0 {
		st.STUN = defaultSTUN
	}
	var cert wire.Cert
	if invite != nil {
		if o.subnet != "" || o.name != "" {
			return errors.New("--subnet and --name are decided by the inviting device")
		}
		if cert, err = redeem(&st, *invite); err != nil {
			return err
		}
	} else {
		name := o.name
		if name == "" {
			name, _ = os.Hostname()
		}
		name = wire.CleanName(name)
		var subnet netip.Prefix
		if o.subnet != "" {
			if subnet, err = netip.ParsePrefix(o.subnet); err != nil {
				return err
			}
		}
		network, rootSeed, err := wire.NewNetwork(subnet)
		for attempt := 0; err == nil && o.subnet == "" && attempt < 50; attempt++ {
			if _, clash := overlappingLocalPrefix(network.Subnet, ""); !clash {
				break
			}
			network, rootSeed, err = wire.NewNetwork(subnet)
		}
		if err != nil {
			return err
		}
		if cert, err = wire.IssueCert(rootSeed, private.Public(), signSeed.SigningPublic(), name, time.Now()); err != nil {
			return fmt.Errorf("%q cannot be a device name: %w (choose one with --name)", name, err)
		}
		st.Root, st.Subnet, st.RootKey = network.Root, network.Subnet, &rootSeed
	}
	st.Cert = cert.Append(nil)
	if clash, found := overlappingLocalPrefix(st.Subnet, ""); found {
		fmt.Fprintf(os.Stderr, "warning: the network's range %v overlaps %v on this device; devices in the overlap may be unreachable by IPv4\n", st.Subnet, clash)
	}
	if err := p.saveState(st); err != nil {
		return err
	}
	network := st.Network()
	public := private.Public()
	fmt.Printf("device      %s\npublic key  %s\naddress     %s  %s\n", cert.Name, public, network.Addr6(public), network.Addr4(public))
	if st.RootKey != nil {
		fmt.Println("this device is an admin: it can invite and revoke devices")
	}
	if p.dir == defaultDir && serviceInstalled() {
		if err := restartService(); err != nil {
			return err
		}
		fmt.Println("marmot service started")
	} else {
		fmt.Println("start it with: sudo marmot up")
	}
	if invite == nil {
		fmt.Println("add another device with: sudo marmot invite <name>")
	}
	return nil
}

func redeem(st *State, invite wire.Invite) (wire.Cert, error) {
	udp, _, err := mesh.ListenUDP(0)
	if err != nil {
		return wire.Cert{}, err
	}
	defer udp.Close()
	grant, err := mesh.Enrol(udp, invite, st.PrivateKey, st.SignKey, nil, 20*time.Second)
	if err != nil {
		return wire.Cert{}, err
	}
	st.Root, st.Subnet, st.RootKey = grant.Network.Root, grant.Network.Subnet, grant.RootKey
	for _, addr := range invite.Bootstrap {
		st.Bootstrap = append(st.Bootstrap, mesh.Bootstrap{Key: invite.Inviter, Addr: addr})
	}
	st.Cert = grant.Cert.Append(nil)
	return grant.Cert, nil
}

var errNotAdmin = errors.New("this device is not an admin: run this on the device that created the network, or one invited with --admin")

func adminState(p paths) (State, error) {
	st, err := p.loadState()
	if err != nil {
		return st, err
	}
	if st.RootKey == nil {
		return st, errNotAdmin
	}
	return st, nil
}

type inviteOffer struct {
	invite    wire.Invite
	contacts  []string
	confirmed bool
}

func offerInvite(p paths, st State, status mesh.Status, name string, admin bool, expires time.Duration, advertise []string) (inviteOffer, error) {
	var offer inviteOffer
	if st.RootKey == nil {
		return offer, errNotAdmin
	}
	if expires <= 0 {
		return offer, errors.New("--expires must be a positive duration such as 1h")
	}
	if !wire.UsableName(name) {
		return offer, fmt.Errorf("%q cannot be a device name: use a-z, 0-9 and '-' (try %q)", name, wire.CleanName(name))
	}
	if _, taken := findDevice(status, name); taken || p.invites().Promised(name) {
		return offer, fmt.Errorf("the name %q is already taken on this network", name)
	}
	candidates := append(append([]string{}, advertise...), st.Advertise...)
	offer.confirmed = len(candidates) > 0 || status.NAT == "open"
	for _, ep := range status.Endpoints {
		candidates = append(candidates, ep.String())
	}
	seen := map[string]bool{}
	for _, c := range candidates {
		if !seen[c] && len(offer.contacts) < 8 {
			seen[c] = true
			offer.contacts = append(offer.contacts, c)
		}
	}
	if len(offer.contacts) == 0 {
		return offer, errors.New("this device knows no address for itself yet: wait a few seconds and try again")
	}
	var err error
	if offer.invite, err = wire.NewInvite(st.PrivateKey.Public(), offer.contacts); err != nil {
		return offer, err
	}
	return offer, p.invites().Add(offer.invite, name, admin, expires)
}

func invite(p paths, o options, name string) error {
	st, err := adminState(p)
	if err != nil {
		return err
	}
	if err := checkHostPorts(o.advertise); err != nil {
		return err
	}
	answer, err := ask(p, "status")
	if err != nil {
		return fmt.Errorf("an invite is redeemed by this device, so it has to be running: %w", err)
	}
	offer, err := offerInvite(p, st, *answer.Status, name, o.admin, o.expires, o.advertise)
	if err != nil {
		return err
	}
	fmt.Println(offer.invite.String())
	role := "a device"
	if o.admin {
		role = "an ADMIN device (it will be able to invite and revoke others)"
	}
	fmt.Fprintf(os.Stderr, "\nThis invite admits %s named %q, once, and expires in %v. On the new device run:\n  sudo marmot join <invite>\n", role, name, o.expires)
	fmt.Fprintf(os.Stderr, "The new device will contact this one at: %s\n", strings.Join(offer.contacts, ", "))
	if !offer.confirmed {
		fmt.Fprintf(os.Stderr, "None of those is known to accept connections from the internet: they were discovered, not confirmed.\nJoining is certain to work from this LAN. From elsewhere it works only if this device has a public address or\nUDP %d is forwarded to it; in that case pass --advertise PUBLIC_HOST:%d so the invite says so.\n", st.Port, st.Port)
	}
	return nil
}

func recordRevocation(p paths, st State, target wire.Key) error {
	if st.RootKey == nil {
		return errNotAdmin
	}
	if target == st.PrivateKey.Public() {
		return errors.New("refusing to revoke this device itself")
	}
	list, err := p.loadRevocations().With(*st.RootKey, target)
	if err != nil {
		return err
	}
	return p.saveRevocations(list)
}

func revoke(p paths, query string) error {
	st, err := adminState(p)
	if err != nil {
		return err
	}
	target, err := resolve(p, query)
	if err != nil {
		return err
	}
	if err := recordRevocation(p, st, target.Key); err != nil {
		return err
	}
	if _, err := ask(p, "reload"); err != nil {
		return err
	}
	fmt.Printf("%s (%s) is removed from the network; other devices drop it as the notice reaches them\n", target.Name, target.Key)
	return nil
}

func since(unix int64) string {
	if unix == 0 {
		return "never"
	}
	d := time.Since(time.Unix(unix, 0)).Round(time.Second)
	if d < 0 {
		d = 0
	}
	return d.String() + " ago"
}

func status(p paths, o options) error {
	answer, err := ask(p, "status")
	if err != nil {
		return err
	}
	s := answer.Status
	if o.json {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}
	fmt.Printf("%s  %s  %s  udp %d  nat %s\n", s.Name, s.Addr6, s.Addr4, s.Port, s.NAT)
	if o.long {
		fmt.Printf("public key %s\n", s.Key)
	}
	if s.Admin {
		fmt.Println("admin: can invite and revoke devices")
	}
	for _, revoked := range s.Revoked {
		if revoked == s.Key {
			fmt.Println("THIS DEVICE HAS BEEN REMOVED FROM THE NETWORK")
		}
	}
	endpoints := make([]string, 0, len(s.Endpoints))
	for _, ep := range s.Endpoints {
		endpoints = append(endpoints, ep.String())
	}
	fmt.Printf("reachable at %s\n", strings.Join(endpoints, ", "))
	fmt.Println(directoryLine(*s, time.Now()))
	if !s.Owns4 {
		fmt.Printf("IPv4 %s is also claimed by another device; use names, keys or IPv6 for this one\n", s.Addr4)
	}
	if len(s.Peers) == 0 && len(s.Bootstrap) > 0 {
		fmt.Printf("\nnot connected: no device has answered at %s\nthis device must be able to reach one of those addresses over UDP to join\n", strings.Join(s.Bootstrap, ", "))
		return nil
	}
	if len(s.Peers) == 0 {
		fmt.Println("\nno other devices yet: run 'sudo marmot invite <name>' and join one")
		return nil
	}
	fmt.Println()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	header := "NAME\tIPV4\tPATH\tRTT\tHANDSHAKE\tRX\tTX"
	if o.long {
		header += "\tIPV6\tKEY"
	}
	fmt.Fprintln(w, header)
	for _, peer := range s.Peers {
		path, rtt := "unreachable", "-"
		switch peer.Path {
		case mesh.PathDirect:
			path = "direct " + peer.Addr.String()
			rtt = (time.Duration(peer.RTTMicros) * time.Microsecond).Round(100 * time.Microsecond).String()
		case mesh.PathRelay:
			path = "relay via " + peer.Via
		}
		addr4 := peer.Addr4.String()
		if !peer.Owns4 {
			addr4 = "(conflict)"
		}
		row := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%d\t%d", peer.Name, addr4, path, rtt, since(peer.LastHandshake), peer.RxBytes, peer.TxBytes)
		if o.long {
			row += fmt.Sprintf("\t%s\t%s", peer.Addr6, peer.Key)
		}
		fmt.Fprintln(w, row)
	}
	return w.Flush()
}

func resolve(p paths, query string) (device, error) {
	answer, err := ask(p, "resolve "+query)
	if err != nil {
		return device{}, err
	}
	return *answer.Device, nil
}

func speedTest(p paths, query string, seconds int, streams int) error {
	d, err := resolve(p, query)
	if err != nil {
		return err
	}
	if d.Frugal {
		return fmt.Errorf("%s is a phone and does not serve speed tests: run the test from its app instead", d.Name)
	}
	target := net.JoinHostPort(d.Addr6, strconv.Itoa(speedtest.Port))
	result, err := speedtest.Run(func() (net.Conn, error) { return net.DialTimeout("tcp", target, 10*time.Second) }, seconds, streams)
	if err != nil {
		return fmt.Errorf("speed test with %s: %w", d.Name, err)
	}
	fmt.Printf("%s  send %.0f Mbit/s  receive %.0f Mbit/s\n", d.Name, result.SendMbit, result.ReceiveMbit)
	return nil
}

func dial(p paths, query string, port string) error {
	d, err := resolve(p, query)
	if err != nil {
		return err
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(d.Addr6, port), 15*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(os.Stdout, c)
		done <- err
	}()
	go func() {
		io.Copy(c, os.Stdin)
		c.(*net.TCPConn).CloseWrite()
	}()
	return <-done
}
