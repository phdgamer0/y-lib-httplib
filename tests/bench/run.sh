#!/usr/bin/env bash
# Benchmarks of the HTTP server: requests per second and latency for a plain-text route, a JSON route and a 100 KB body,
# keep-alive, 64 connections, on the VM and as a native program with 1, 2, 4 and all workers; 1000 idle connections' memory.
# usage: run.sh <ymm> <new lib build dir> <old lib build dir> <loadgen> [<beast_server>] [seconds=4] [repeats=3]  > results.tsv
# Everything runs on 127.0.0.1 with free ports; every server is stopped by its pid. The machine should be quiet: the spread is printed.
set -u
YMM=$(readlink -f "$1"); NEW=$(readlink -f "$2"); OLD=$(readlink -f "$3"); LG=$(readlink -f "$4"); BEAST=${5:-}; SECS=${6:-4}; REP=${7:-3}
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
waitport() { for i in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
prep() { # <name> <libdir>: a folder with the library, its description and the program
  d=$W/$1; mkdir -p "$d"; cp "$2"/liby-*.so "$d"/; sed "s/PORT/\${PORT}/" "$HERE/srv.ymm" > /dev/null
  (cd "$d" && echo 'import Http' > describe.ymm && YMM_LIB_DESCRIBE="$d" "$YMM" describe.ymm >/dev/null 2>&1)
}
prep new "$NEW"; prep old "$OLD"
echo -e "lib\tmode\tworkers\troute\trun\trps\tp50_ms\tp99_ms\terrors"
start() { # <lib> <mode> <workers> -> sets PID, PORT
  PORT=$(port); d=$W/$1; sed "s/PORT/$PORT/" "$HERE/srv.ymm" > "$d/srv_$PORT.ymm"
  if [ "$2" = vm ]; then (cd "$d" && exec "$YMM" "srv_$PORT.ymm" > "$d/out.$PORT" 2>&1) & PID=$!
  else
    [ -x "$d/srv_native" ] || (cd "$d" && TMPDIR=/tmp "$YMM" -t -o srv_native "srv_$PORT.ymm" > "$d/build.log" 2>&1) || { echo "native build failed for $1" >&2; return 1; }
    # the native program has the port compiled in: rebuild per port is slow, so the program is built once with a fixed port
    :
  fi
}
for lib in new old; do
  d=$W/$lib; FIXED=$(port); echo "$FIXED" > "$d/fixed.port"
  src=srv.ymm; [ "$lib" = old ] && src=srv_old.ymm
  sed "s/PORT/$FIXED/" "$HERE/$src" > "$d/srv.ymm"
  (cd "$d" && TMPDIR=/tmp "$YMM" -t -o srv_native srv.ymm > build.log 2>&1) || { echo "native build failed ($lib)" >&2; tail -5 "$d/build.log" >&2; }
done
run_cfg() { # lib mode workers
  lib=$1; mode=$2; wk=$3; d=$W/$lib; P=$(cat "$d/fixed.port")
  if [ "$mode" = vm ]; then (cd "$d" && exec "$YMM" srv.ymm > out.log 2>&1) & else (cd "$d" && YMM_WORKERS=$wk exec ./srv_native > out.log 2>&1) & fi
  PID=$!
  if ! waitport "$P"; then echo "no server ($lib $mode $wk)" >&2; kill $PID 2>/dev/null; wait $PID 2>/dev/null; return; fi
  for route in plain json big; do
    for r in $(seq 1 "$REP"); do
      o=$("$LG" "$P" "/$route" "$SECS" 64 2 2>&1)
      echo -e "$lib\t$mode\t$wk\t$route\t$r\t$(echo "$o" | awk '{print $2"\t"$4"\t"$7"\t"$12}')"
    done
  done
  kill $PID 2>/dev/null; wait $PID 2>/dev/null
}
NCPU=$(nproc)
for lib in new old; do
  run_cfg $lib vm 1
  for wk in 1 2 4 $NCPU; do run_cfg $lib native $wk; done
done
if [ -n "$BEAST" ]; then
  for wk in 1 2 4 $NCPU; do
    "$BEAST" $wk "$W/beast.port" & BP=$!; sleep 0.5; P=$(cat "$W/beast.port")
    for route in plain json big; do for r in $(seq 1 "$REP"); do
      o=$("$LG" "$P" "/$route" "$SECS" 64 2 2>&1); echo -e "beast\tnative\t$wk\t$route\t$r\t$(echo "$o" | awk '{print $2"\t"$4"\t"$7"\t"$12}')"; done; done
    kill $BP; wait $BP 2>/dev/null
  done
fi
# 1000 idle connections: RSS of the server before and after (native, 1 worker and all workers; VM)
idle() { # lib mode wk
  lib=$1; mode=$2; wk=$3; d=$W/$lib; P=$(cat "$d/fixed.port")
  if [ "$mode" = vm ]; then (cd "$d" && exec "$YMM" srv.ymm > out.log 2>&1) & else (cd "$d" && YMM_WORKERS=$wk exec ./srv_native > out.log 2>&1) & fi
  PID=$!; waitport "$P" || { kill $PID; return; }
  a=$(awk '/VmRSS/{print $2}' /proc/$PID/status)
  coproc LGP { "$LG" "$P" /plain 1 1000 1 --idle; }
  read -r line <&"${LGP[0]}"; sleep 1
  b=$(awk '/VmRSS/{print $2}' /proc/$PID/status)
  echo "x" >&"${LGP[1]}"; wait $LGP_PID 2>/dev/null
  echo -e "idle\t$lib\t$mode\t$wk\t${a}KB\t${b}KB\t$(( (b - a) / 1000 )) bytes/conn\t$line"
  kill $PID 2>/dev/null; wait $PID 2>/dev/null
}
for lib in new old; do idle $lib vm 1; idle $lib native 1; idle $lib native "$NCPU"; done
