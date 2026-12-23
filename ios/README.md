# Marmot for iOS

A SwiftUI app (`App/`) and a packet tunnel extension (`Tunnel/`) that runs the Go core as a static library. The extension joins, runs the mesh and answers `.marmot` names; the app only starts it and shows its status.

## Build and install

Needs a Mac with Xcode and Go, and a paid Apple developer team (the Network Extension entitlement is not available to free accounts).

1. Create `ios/Config/Local.xcconfig`:

   ```
   DEVELOPMENT_TEAM = <your team id>
   BUNDLE_PREFIX = <reverse-dns prefix you own>
   ```

2. With the phone connected and unlocked, in Terminal on the Mac:

   ```sh
   ios/install.sh <phone name>
   ```

   This builds the Go core, lets Xcode register the app, extension and app group with your team, and installs the app.

Or run `ios/build-core.sh`, open `ios/Marmot.xcodeproj` and press Run.

## Use

On an admin device run `sudo marmot invite <name>`, paste the invite into the app and tap Join. iOS asks once for permission to add a VPN configuration.

## How it behaves on a phone

- **Battery.** The phone marks itself frugal in its signed record. It and every device talking to it then keep paths alive four times less often (every 20 s instead of 5 s), and its background timers are slower.
- **No relaying.** Other devices never pick a frugal device as a relay, and it drops relay requests anyway. It still uses relays itself.
- **Network changes.** When the phone's underlying network changes (Wi-Fi to cellular and back) the extension reopens its socket, forgets what it learned about its public address and re-probes every device at once. A device that hears from the phone at a new address re-checks the old one straight away and drops it within about two seconds if it is dead.
- **Identity.** The device's keys are in the keychain, readable only on this device after first unlock, and never in a backup. The shared container is excluded from backup and holds public data only, except on an admin phone, where it also holds the tokens of invites that have not been redeemed or expired yet. Deleting the app or leaving the network discards the identity.
- **Admin.** A phone joined with an admin invite can create invites and remove devices from the app. A device redeems an invite by reaching the phone directly, so do that on the same Wi-Fi.
- **Staying up.** Once joined and connected, the VPN is marked connect-on-demand, so iOS restarts the tunnel whenever it stops it (after sleep, for instance). Turning the toggle off clears that first. The app has a log screen showing the tunnel's own log, including why iOS stopped it.
- **Memory.** The Go heap is capped at a 24 MB target, and the app shows the tunnel's memory use and what iOS still allows it.

## Limits

- Run on one iPhone so far. Seen working there: joining by invite, direct paths on Wi-Fi and mobile data, staying connected while idle, the memory display, the speed test, and reconnecting through the public directory after leaving Wi-Fi. Not yet tried on a device: restarting on demand after iOS stops the tunnel, `.marmot` names from apps on the phone, inviting and removing devices from the phone, and a move from mobile data back to Wi-Fi.
- Desktop devices need this version too, or they keep pinging the phone at the desktop rate and may try to relay through it.
