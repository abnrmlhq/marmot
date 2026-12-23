# marmot

A private mesh for your own devices: WireGuard between every pair, NAT traversal with public STUN, and any device you install it on relays for the others. One binary, no account, no coordination server.

## Use it

On the first device:

```sh
sudo ./marmot install         # copies the binary to /usr/local/bin and enables a systemd service
sudo marmot init              # creates the network and starts the service
sudo marmot invite laptop     # prints a single-use invite for a device that will be called "laptop"
```

On the new device:

```sh
sudo ./marmot install
sudo marmot join <invite>
```

Then, from any of them:

```sh
marmot status                 # every device, and whether it is reached directly or through a relay
ssh laptop.marmot             # every device is <name>.marmot and <key>.marmot
marmot dial <key> 22          # dial a device by its key; usable as an ssh ProxyCommand
marmot speedtest laptop       # throughput to a device through the tunnel, both directions
marmot addr <name|key>        # the address behind a name or key
sudo marmot revoke laptop     # remove a lost device for good (admin device only)
```

Without systemd, skip `install` and run `sudo marmot up` under whatever supervises your services.

## Dial keys, not IPs

A device is its key. Its IPv6 address is computed from the network and the key, so it never changes and nothing has to allocate it. `<key>.marmot` resolves to it, and `marmot dial <key> <port>` pipes stdin/stdout to it:

```
Host desk
    ProxyCommand marmot dial rdejbna7jxx6pxrbaf5rov4wvh2nnxugsvkfdlkxvs4v4tj3gipa %p
```

Each device also gets an IPv4 address derived the same way, from a random `10.x.0.0/16` chosen at `init` (`--subnet` overrides it). Two keys can hash to the same IPv4 address; the lower key keeps it and `marmot status` flags the other, which stays reachable by name, key and IPv6.

## Names

Each device answers DNS for `.marmot` itself, inside the tunnel, at a fixed service address in the network's range (`<network prefix>::53`). Nothing listens on a port and nothing leaves the device. The operating system only has to be told to send `.marmot` there:

- **Linux with systemd-resolved:** registered on the tunnel interface, so it disappears with the interface.
- **Linux without it:** falls back to a marked block of `.marmot` names in `/etc/hosts`.
- **macOS:** a file in `/etc/resolver` (written, never run).
- **iOS:** would be the VPN profile's DNS settings with `marmot` as a match domain (no app exists yet).

Only suffixed names are published, so a device called `nas` cannot shadow another host called `nas`. `--no-names` turns this off.

## Updates

Release builds know one GitHub repository and one release public key. `sudo marmot update` fetches the latest release's manifest, checks its signature against that key, downloads the build for this OS and architecture, checks it against the signed hash, confirms it runs, then swaps the binary and restarts the service. The previous binary is kept beside it as `marmot.previous`.

- `marmot update --check` only reports.
- `sudo marmot autoupdate on` installs an hourly systemd timer that runs the update; `off` removes it. It is off unless you turn it on.
- A release is only accepted if its version is higher than the running one, so an old release cannot be replayed as a downgrade.
- The signature is made with a key that never goes to GitHub, so someone who takes over the repository can publish files but cannot make devices install them.
- Builds made with plain `go build` have no release source and refuse to update.

To cut a release: `hack/release.sh` builds every platform from a clean tree, stamps the version (UTC timestamp) and signs the manifest, then prints the `gh release create` command. It needs `release.repo` (`owner/name`), `release.pub`, and the private key at `~/.config/marmot/release.key` (`go run ./hack/release keygen <file>` makes one and prints the public half).

The iOS app is not covered: it is updated by reinstalling it.

## How devices find each other

- Every device uses one UDP port (41820 by default) for WireGuard, STUN and marmot's own messages, so the address STUN reports is the one peers can punch through to.
- Each device publishes a record: its name, the addresses it might be reachable at (LAN, STUN-mapped, addresses other devices saw it at, `--advertise`), and which devices it currently reaches directly. Records spread by gossip between devices that have a path to each other.
- Each pair keeps probing each other's addresses. Once a probe is answered they talk directly; both sides probing at once is what opens most home NATs.
- While a pair has no direct path, their WireGuard packets are wrapped and sent through any device that reaches both. The relay sees only ciphertext. The pair moves to a direct path as soon as one works and falls back if it stops; the WireGuard session carries on across the change.
- Two devices behind symmetric NATs (some mobile and corporate networks) stay relayed.

## Finding a device that moved

Gossip only travels between devices that already have a path. When every path to a device is lost, for example a phone leaves home Wi-Fi and none of your devices has a public address, neither side can tell the other where it now is. For that case each device also publishes its record to the BitTorrent DHT, a public key-value network with no operator, and looks lost devices up there.

- **What is published.** The device's signed record (name, addresses, device keys), encrypted with a key derived from the network's root key, about once every 45 minutes and when its addresses change. It is stored as a signed mutable item (BEP 44) under the device's signing key and a per-device salt.
- **What is looked up.** Only devices this one has no path to, starting a few seconds after the path is lost and thinning out to once every 5 minutes. A newer record found there is checked like any other (root certificate, device signature) and its addresses are probed, which opens this side's NAT towards them.
- **What outsiders learn.** DHT nodes see the publishing device's IP address, its signing public key, and ciphertext. They cannot read the addresses or forge an entry. Anyone who has been a member of the network can decrypt entries, including a device you later revoked, so a revoked device can still learn where the others are (it cannot connect to them).
- **What it cannot do.** It replaces neither STUN nor a relay. A device behind a symmetric NAT publishes an address that does not work for other destinations; such a pair still needs a device both can reach, unless they can use IPv6.
- **Turning it off.** `sudo marmot directory off`, then restart. `marmot status` shows whether it is on and when this device last published.

Bootstrap nodes are `router.bittorrent.com`, `dht.transmissionbt.com`, `router.utorrent.com` and `dht.libtorrent.org`. marmot is a read-only participant: it stores nothing for others.

## What you need

- **One reachable device to join through.** STUN tells a device its public address; it cannot introduce two devices that have never talked. A new device joins by contacting the addresses in the invite, so either it is on the same LAN as the inviting device, or the inviting device has a public address or a forwarded UDP port. For a forwarded port, say so: `sudo marmot invite laptop --advertise my.home.example:41820`. The inviting device must be an admin and must be running. After joining, devices remember each other and reconnect on their own, and find each other through the public directory when they have moved.
- **A relay when two devices cannot connect directly.** Any device that both can reach serves; a device with a public address or forwarded port always qualifies.
- **UDP 41820 allowed in** on devices with a host firewall, if you want others to reach them first.
- Linux with `/dev/net/tun`. The daemon runs as root (or with CAP_NET_ADMIN).

## STUN

The default server is `stun.cloudflare.com` on ports 3478 and 53. Cloudflare's documentation describes its STUN service as free and unlimited (https://developers.cloudflare.com/realtime/turn/faq/). Two ports are queried to tell a cone NAT from a symmetric one. Pass `--stun host:port` (repeatable) to `init` or `join` to use others, or edit `stun` in `/var/lib/marmot/state.json`. marmot works without STUN when devices are on one LAN or have advertised addresses.

## Trust

There is no shared network secret. Each device holds its own keys, and membership is a certificate.

- **Root key.** `init` creates a signing key for the network. The device holding it is an admin: only an admin can admit or remove devices. `invite --admin` copies the root key to another device so it can do the same.
- **Certificates.** Joining gives a device a certificate, signed by the root key, binding its WireGuard key, its signing key and the name the admin chose. Devices cannot rename themselves, and names that could shadow system hosts (`localhost`) are refused.
- **Invites.** An invite is a random ticket plus the inviting device's key and addresses. It admits one device, once, and expires (24h by default, `--expires`). It contains no key material for the network. The exchange is encrypted to the inviting device's key, so someone who sees the invite and records the join still cannot read the answer. The first device to redeem an invite wins: send it over a channel you trust.
- **Records.** Every device signs its own address record. Another member cannot publish or alter a record for a key it does not hold.
- **Control traffic.** Probes, gossip and relay frames are encrypted and authenticated between each pair of devices using their WireGuard keys. Packets from keys without a valid certificate are dropped unanswered, so outsiders cannot probe, read gossip or use your devices as relays.
- **Data.** Traffic between two devices is WireGuard end to end. Relays carry ciphertext.
- **Revocation.** `marmot revoke <name|key>` signs a notice with the root key. As it spreads, every device drops the revoked one, refuses its records and stops relaying for it. Until the notice reaches a device, that device still talks to the revoked one. The list holds 30 entries.
- **Rate limits.** Join attempts and packets from unknown keys are limited per source address.

What this does not protect against:

- **A stolen admin device.** The root key is in `/var/lib/marmot/state.json` (root-only). Whoever has it can admit devices; the only remedy is a new network. Keep the number of admin devices small.
- **A device whose only link to the network is the revoked device.** The notice cannot reach it, so it keeps trusting the revoked device until it gets a direct path to another member. The model in `spec/` shows this (`Line4.cfg`).
- **A stolen ordinary device before you revoke it.** It is a full member until then: there are no ACLs between devices.
- **Metadata.** Control packets carry the sender's public key in clear, so an observer on the path can tell which of your devices are talking.
- **Replays.** Control messages have no replay window. Gossip answers go only to addresses a peer has just proven it holds, so a replay cannot aim traffic at a third party, but a replayed probe gets a same-sized reply.
- **Local users.** `marmot status` works for any local user (the control socket is world-accessible) and shows device names and addresses. Inviting and revoking need root.
- **Review.** The control protocol is new and has had no independent review. WireGuard itself is the standard `wireguard-go`.

The systemd unit drops every capability except CAP_NET_ADMIN and applies the usual hardening options. The unit runs that way on two machines (Arch and Debian-family, both amd64).

## Limits

- Only device-to-device traffic: no subnet routes or exit nodes.
- **Linux** on amd64 is the tested platform: two machines run it as a service, including self-update. The arm and arm64 builds have not been run.
- **macOS** compiles and its tests pass there, with interface and resolver setup written for it, but the daemon has never been run on it and there is no service installer.
- **iOS** has an app in `ios/` (a SwiftUI app and a packet tunnel extension around the same Go core) that you build and sign yourself; it is not on the App Store. It has run on one iPhone: joining by invite, direct paths on Wi-Fi and on mobile data, and being found again through the public directory after leaving Wi-Fi. See `ios/README.md` for what has not been tried. No Windows or Android.
- Tunnel MTU is 1280 so relayed packets fit in ordinary paths.
- A device that moves to a network where no other device can reach it is found again through the public directory in about a minute, not seconds.
- The first packet to a device can wait up to 5 seconds if it is sent before a path exists, because WireGuard retries its handshake on that timer.

## Building and testing

```sh
go build -o marmot .
go test ./...              # includes a simulated internet with cone and symmetric NATs
./hack/smoke.sh ./marmot   # runs two real daemons with real tunnel devices in a user namespace; no root needed
./hack/build.sh            # cross-builds into dist/
MARMOT_LIVE_STUN="stun.cloudflare.com:3478" go test -run Live ./internal/stun
MARMOT_LIVE_DHT=1 go test -run Live ./internal/dht   # publishes a throwaway entry to the public DHT and reads it back
```

`spec/Marmot.tla` is a TLA+ model of how records and revocations spread (not of probing, NAT traversal, relaying or joining). With `tla2tools.jar` in `spec/tools/`:

```sh
cd spec && java -cp tools/tla2tools.jar tlc2.TLC -config Signed.cfg MC.tla
```

`Signed` and `Ring4` are expected to pass. `Unsigned` (no signature checks), `Unfair` (no fairness) and `Line4` (revoking the only bridge) are expected to fail, each with a counterexample.

The scenario tests in `internal/mesh/mesh_test.go` cover connectivity (direct, hole punching through port-restricted NATs, relay between symmetric NATs, relay through a port-forwarded device, failover to a relay and back, same-LAN discovery, reconnecting from remembered peers) and attacks (a member forging another's record or name, a revocation not signed by the root, a revoked device trying to stay, a device certified by a different network, a reused invite, a non-admin admitting devices).
