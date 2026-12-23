# y-lib-httplib 0.3: design (D210)

**Goal.** HTTP, HTTPS, WebSocket and sockets that run on y-- tasks: one task per connection, all workers of a native program serve requests, a handler may spawn tasks, use channels and call other libraries. A thin `Socket` layer and an abstract `Http` layer in one library.

## Feasibility: Boost.Asio / Beast
* Asio's own reactor and thread pool would be a second scheduler beside the y-- one (two epoll loops, handlers cannot park a y-- task). So Asio's I/O is **not used**. Beast is used as a parser only: `http::request_parser` / `response_parser` run on a small `SyncStream` (`wire.hpp`, `ParkStream`) whose `read_some` / `write_some` call `net::Conn`, which waits through `concWaitFdFor` (the task parks, the worker runs another task). No `io_context` thread exists.
* TLS is OpenSSL directly on the non-blocking descriptor (`SSL_read` / `SSL_write`, park on WANT_READ / WANT_WRITE). Client verification is on by default (chain, host name or IP; `set_verify(false)` is explicit).
* Responses are written by hand (one `write` for a small answer); WebSocket framing is RFC 6455 by hand (Beast's websocket stream is not safe with concurrent senders; ours has an outbox with one active writer).
* DNS: `getaddrinfo` on a helper thread through `concOffload` (the task parks).
* Boost headers only (no compiled Boost libraries). System Boost >= 1.83, else yenv / CMake download the pinned 1.92.0 archive (SHA-256 checked, only `boost/` is unpacked).

## The core mechanism (smallest general one)
`ylang/conc.hpp` got three things (D210, `docs/library-abi.md`):
* `concSpawn(std::function<void()>)`: a detached task with a plain C++ body (VM: a task of the scheduler; native: `ys::spawn_detached`, any worker).
* `ConcBridgeGuard` (`concBridgeLock/Unlock`): the bridge lock as a scope. Native library calls used to hold ONE lock for the whole call. Now a connection task runs parse / TLS / socket waits / write **without** the lock and takes it only to make, read or free a `Value` and to call the y-- handler.
* Native programs that use the VM bridge turn the VM cycle collector off (a `Value` held by native code is no root; the collector ran the `Server` destructor under a running server: found by this work).

VM: one worker, same code path (`concBridgeLock` is a no-op), handlers run as tasks of the program's scheduler (the old library ran handlers on the program thread via `handle()`).

## Server
`serveConn` is the per-connection loop (keep-alive, `Expect: 100-continue`, chunked in/out, Range/ETag/304 files, SSE, WebSocket upgrade). Limits (defaults): head 16 KiB (431), body 8 MiB (413), head timeout 10 s (408), body read 30 s, write 30 s, keep-alive 5 s, 1000 requests per connection, 10000 connections (503). Each spawned task needs a 64-72 KB stack slot, so `max_connections` is the back-pressure. `stop()`: close the listener, end idle connections, let busy ones finish (grace 5 s), then cut.
Security: Content-Length together with Transfer-Encoding is refused (400), header names/values with CR/LF/NUL are refused on both sides (a handler that sets one gets a 500), static `mount` refuses `..`, `\`, NUL, encoded variants and symlinks that leave the folder, redirects never go from https to http and drop `Authorization` / `Cookie` across hosts.

## Numbers (12 hardware threads, shared with other jobs: noisy; `tests/bench/run.sh`, 3 s x 3 runs, 64 keep-alive connections, mean [min-max])
| server | plain | JSON | 100 KB |
|---|---|---|---|
| new, VM | 9.4k [6.5-13.4k] | 7.7k [6.2-10.6k] | 4.7k [3.8-6.2k] |
| new, native, 1 worker | 9.1k [7.6-10.0k] | 11.0k [8.5-15.6k] | 4.6k [3.8-5.3k] |
| new, native, 2 workers | 12.9k [8.5-18.8k] | 8.7k [7.4-10.5k] | 3.9k [3.2-4.9k] |
| new, native, 4 workers | 11.1k [10.7-11.3k] | 11.4k [7.2-16.0k] | 4.2k [3.8-4.7k] |
| new, native, 12 workers | 15.5k [12.0-18.8k] | 12.1k [10.6-13.7k] | 3.8k [3.5-4.2k] |
| plain Beast C++ (async, upper bound), 1 / 2 / 4 workers | 35k / 97k / 106k | 35k / 102k / 147k | 18k / 28k / 18k |
Latency p50 (new native 12 workers): plain 0.83 ms, JSON 1.7 ms; p99 about 24 ms (a y-- handler runs under the bridge lock; Beast p99 2-5 ms). 1000 idle connections: +37 KB per connection (a task stack slot), VM and native alike.
The old library (cpp-httplib, handlers on the program thread) could not be measured reliably: its numbers swing between 0 and 30k rps with hundreds of connection errors in the same configuration (its accept queue is only served while the program calls `handle()`), so no ratio is claimed. It uses no memory for idle connections (they wait in the kernel backlog), which is not a feature.
**Honest reading.** The new server is correct and uses all workers for I/O, but throughput of tiny handlers is 10-15 percent of a native C++ server: every request still crosses the bridge lock twice (make the request `Value`, call the handler, read the response). Adding workers helps little for a trivial handler and helps when handlers wait (see `tests/server_tasks.ymm`: six handlers that wait 0.3 s take 0.3 s). Next step to speed it up: a typed handler API that hands plain C++ structs to a native handler without `Value`s.
ThreadSanitizer: a native server (program, runtime files and the library instrumented), 4 workers, 3 routes under load (about 3 s each): no report.

## Not done / limits
Proxy, digest auth, compression options, progress callbacks, `Client.upload`, host map, `Server.set_workers` / `handle` are gone (see README). The error text of a native y-- handler that throws is not visible to the library (native errors are `ys::Error`, not a C++ exception the library can read): the client gets a 500 and the log line says "handler failed". macOS and Windows were checked by reading only.
