#!/bin/sh
set -eu

if [ "$(id -u)" != 0 ]; then
	exec unshare -Urnm "$0" "$@"
fi

bin=$(realpath "${1:-./marmot}")
work=$(mktemp -d)
pids=""
cleanup() {
	for pid in $pids; do kill "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

ip link set lo up

cp /etc/hosts "$work/hosts"
mount --bind "$work/hosts" /etc/hosts

unshare -n sleep 600 &
ns_a=$!
unshare -n sleep 600 &
ns_b=$!
pids="$ns_a $ns_b"

"$bin" init --dir "$work/a" --name alpha --port 41820 --advertise 127.0.0.1:41820 >"$work/a.init"
sed -i 's/"interface": "[^"]*"/"interface": "bra"/' "$work/a/state.json"
"$bin" up --dir "$work/a" 2>"$work/a.log" &
alpha=$!
pids="$pids $alpha"
sleep 1

invite=$("$bin" invite beta --dir "$work/a" 2>/dev/null)
if "$bin" invite beta --dir "$work/a" >/dev/null 2>&1; then
	echo "the same name was promised twice"; exit 1
fi
"$bin" join "$invite" --dir "$work/b" --port 41821 --no-hosts >"$work/b.init"
sed -i 's/"interface": "[^"]*"/"interface": "brb"/' "$work/b/state.json"
"$bin" up --dir "$work/b" 2>"$work/b.log" &
pids="$pids $!"
sleep 3

field() { "$bin" status --json --dir "$work/$1" | sed -n "s/^  \"$2\": \"\\(.*\\)\",\$/\\1/p" | head -1; }
a4=$(field a addr4); a6=$(field a addr6); b4=$(field b addr4); b6=$(field b addr6)
bkey=$(field b key)

ip link set bra netns "$ns_a"
ip link set brb netns "$ns_b"
in_a() { nsenter -t "$ns_a" -n "$@"; }
in_b() { nsenter -t "$ns_b" -n "$@"; }
in_a ip link set bra up
in_a ip addr add "$a4/16" dev bra
in_a ip -6 addr add "$a6/64" dev bra nodad
in_b ip link set brb up
in_b ip addr add "$b4/16" dev brb
in_b ip -6 addr add "$b6/64" dev brb nodad

echo "== status on alpha"
"$bin" status -l --dir "$work/a"
echo "== ping beta over IPv4 through the tunnel"
in_a ping -c 3 -W 5 "$b4"
echo "== ping beta over IPv6 through the tunnel"
in_a ping -c 3 -W 5 "$b6"

echo "== names answered inside the tunnel"
dns=$(echo "$a6" | cut -d: -f1-4)::53
got6=$(in_a dig +short +tries=1 +time=3 "@$dns" beta.marmot AAAA)
got4=$(in_a dig +short +tries=1 +time=3 "@$dns" "$bkey.marmot" A)
echo "beta.marmot -> $got6, <key>.marmot -> $got4"
[ "$got6" = "$b6" ]
[ "$got4" = "$b4" ]
in_a dig +tries=1 +time=3 "@$dns" nobody.marmot AAAA | grep -o "status: [A-Z]*"

echo "== dial beta by key"
in_b python3 -c 'import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("::", 9000)); s.listen(1)
c, _ = s.accept(); c.sendall(b"hello-from-beta\n"); c.close()' &
pids="$pids $!"
sleep 1
got=$(in_a "$bin" dial "$bkey" 9000 --dir "$work/a" </dev/null)
echo "received: $got"
[ "$got" = hello-from-beta ]

echo "== status on beta"
"$bin" status --dir "$work/b"
echo "== the invite is spent"
if "$bin" join "$invite" --dir "$work/c" --port 41822 --no-hosts 2>"$work/c.err"; then
	echo "a used invite admitted a second device"; exit 1
fi
tail -1 "$work/c.err" | cut -c1-60
echo "== only an admin can invite or revoke"
if "$bin" invite gamma --dir "$work/b" >/dev/null 2>"$work/b.err"; then
	echo "a non-admin issued an invite"; exit 1
fi
tail -1 "$work/b.err" | cut -c1-48
echo "== names in /etc/hosts while running"
grep -c "beta.marmot" /etc/hosts
grep -q "$bkey.marmot" /etc/hosts
if grep -qE "[[:space:]]beta([[:space:]]|$)" /etc/hosts; then
	echo "a bare name was published"; exit 1
fi
echo "== revoke beta"
"$bin" revoke beta --dir "$work/a"
sleep 2
if in_a ping -c 1 -W 2 "$b6" >/dev/null 2>&1; then
	echo "the revoked device still answers through the tunnel"; exit 1
fi
"$bin" status --dir "$work/a" | tail -2
"$bin" status --dir "$work/b" | grep REMOVED
echo "== names gone after shutdown"
kill "$alpha"
wait "$alpha" || true
! grep -q marmot /etc/hosts
echo "SMOKE OK"
