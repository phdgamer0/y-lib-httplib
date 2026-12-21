#!/usr/bin/env bash
# VM-only tests of the Socket library: tasks (the waiting calls yield) and TLS against a local server (python3 with the ssl module and openssl are needed;
# the TLS part is skipped without them). libtest.sh does not run these (a native build has no tasks for a dynamic file and its libraries run through the VM bridge).
# usage (NEW=1 writes missing .expected files): tests/vmonly.sh <build dir with liby-socket.so> <path to ymm>
set -u
here="$(cd "$(dirname "$0")" && pwd)"
b="$(cd "${1:?build dir}" && pwd)"
Y="$(cd "$(dirname "${2:?ymm}")" && pwd)/$(basename "$2")"
w="$(mktemp -d)"; trap 'rm -rf "$w"; [ -n "${spid:-}" ] && kill "$spid" 2>/dev/null' EXIT
cp "$b"/liby-socket.so "$w"/; cp "$here"/vmonly/* "$w"/
cd "$w" || exit 1
clean() { grep -a -v "Program finished" | awk '{ buf = buf $0 "\n" } /^warning: .*\([0-9]+ warnings?\)$/ { buf = "" } END { printf "%s", buf }'; }
fail=0
for t in tasks.ymm; do
	x=${t%.ymm}
	timeout 60 "$Y" "$t" 2>&1 | clean > "$x.out"
	[ -n "${NEW:-}" ] && [ ! -f "$here/vmonly/$x.expected" ] && cp "$x.out" "$here/vmonly/$x.expected" && echo "new: $x.expected"
	if ! diff "$here/vmonly/$x.expected" "$x.out" > "$x.diff"; then echo "FAIL $x"; head -10 "$x.diff"; fail=1; else echo "ok $x"; fi
done
if command -v python3 >/dev/null && command -v openssl >/dev/null; then
	openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
	python3 -I "$here/vmonly/tls_server.py" cert.pem key.pem > port.txt &
	spid=$!
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do [ -s port.txt ] && break; sleep 0.25; done
	port="$(head -1 port.txt)"
	sed "s/@PORT@/$port/g" "$here/vmonly/tls.ymm" > tls.ymm
	timeout 60 "$Y" tls.ymm 2>&1 | clean > tls.out
	[ -n "${NEW:-}" ] && [ ! -f "$here/vmonly/tls.expected" ] && cp tls.out "$here/vmonly/tls.expected" && echo "new: tls.expected"
	if ! diff "$here/vmonly/tls.expected" tls.out > tls.diff; then echo "FAIL tls"; head -10 tls.diff; fail=1; else echo "ok tls"; fi
else
	echo "skip tls (python3 or openssl missing)"
fi
exit $fail
