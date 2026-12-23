#!/usr/bin/env bash
# Library tests without the rebuild of libtest.sh: check.sh <ymm> <build dir> [-n] [test names...]
# Runs tests/*.ymm on the VM (and with -n also as native programs) in a scratch folder and compares with <name>.expected.
set -u
Y=$(readlink -f "$1"); B=$(readlink -f "$2"); shift 2
native=0; [ "${1:-}" = "-n" ] && { native=1; shift; }
here=$(cd "$(dirname "$0")" && pwd)
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
cp "$B"/liby-*.so "$w"/; cp -r "$here"/. "$w"/; [ -f "$here/LIBS" ] && while read -r dep; do cp "$here/../../$dep"/build/liby-*.so "$w"/; done < "$here/LIBS"
cd "$w"
echo 'import Http
import Socket
import Crypto' > d.ymm; YMM_LIB_DESCRIBE=$w "$Y" d.ymm > /dev/null 2>&1
clean() { grep -a -v "Program finished" | awk '{ buf = buf $0 "\n" } /^warning: .*\([0-9]+ warnings?\)$/ { buf = "" } END { printf "%s", buf }'; }
names=("$@"); [ ${#names[@]} = 0 ] && names=($(ls *.ymm | sed 's/\.ymm$//' | grep -v '^d$'))
fail=0
for x in "${names[@]}"; do
	( ulimit -c 0; ulimit -v 6000000; timeout 120 "$Y" "$x.ymm" 2>&1 | clean > "$x.vm" )
	if [ -n "${NEW:-}" ] && [ ! -f "$x.expected" ]; then cp "$x.vm" "$here/$x.expected"; cp "$x.vm" "$x.expected"; echo "new: $x.expected"; fi
	diff "$x.expected" "$x.vm" > "$x.diff" 2>&1 && echo "ok   $x (vm)" || { echo "FAIL $x (vm)"; head -${LINES_SHOWN:-10} "$x.diff"; fail=1; continue; }
	[ $native = 1 ] || continue
	TMPDIR=/tmp timeout 600 "$Y" -t "$x.ymm" > "$x.build" 2>&1 || { echo "FAIL $x (native build)"; tail -n 4 "$x.build"; fail=1; continue; }
	( ulimit -c 0; ulimit -v 6000000; timeout 120 ./"$x" 2>&1 | clean > "$x.n" )
	cmp -s "$x.vm" "$x.n" && echo "ok   $x (native)" || { echo "FAIL $x (native)"; diff "$x.vm" "$x.n" | head -8; fail=1; }
done
exit $fail
