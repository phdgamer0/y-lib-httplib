# HTTP, HTTPS, WebSocket and sockets for y--

HTTP and HTTPS client and server and WebSocket on [Boost.Beast](https://www.boost.org/doc/libs/release/libs/beast/) (headers only) and
OpenSSL, plus TCP, UDP, Unix-domain and TLS sockets, as y-- objects. Every connection is a **y-- task**: in a native program all
workers serve requests, in the VM the tasks share the one worker; a handler may wait, spawn tasks, use channels and call other
libraries. This folder builds two libraries: `Http` (`liby-http`) and `Socket` (`liby-socket`). Design, numbers and limits:
[docs/design.md](docs/design.md).

Two layers: `Socket` is a thin layer over the system's sockets (timeouts, parking in tasks, `bytes` in and out, non-blocking name
lookup); `Http` is the abstract one for fast scripts: `Http.get(url)` is one line.

```ymm
import Http

define function hello(req, res): {
    res.set_content("hello " + req.query["name"], "text/plain")
}
define function user(req, res): {
    res.set_json({"id": req.params["id"]})
}

define function main(): {
    let server = Http.Server()
    server.get("/hello", hello)
    server.get("/users/:id", user)
    server.mount("/static", "public")
    let port = server.start("127.0.0.1", 0)          ~ returns at once; server.listen(host, port) waits until stop()

    let r = Http.get(f"http://127.0.0.1:{port}/hello?name=ada")
    println(r.status, r.ok, r.text, r.headers["content-type"])
    println(Http.get(f"http://127.0.0.1:{port}/users/7").json())       ~ {"id" : "7"}
    println(Http.post_json(f"http://127.0.0.1:{port}/users/7", {"x": 1}).status)
    server.stop()                                      ~ graceful: idle connections end, running requests finish
}
```

Typed (`#mode=strict`) handlers take `Http.Request` and `Http.ServerResponse`; use `req.query_value("n")`, `req.param`, `req.cookie`,
`req.form_value`, `req.header(...)` and the `res.set_*` methods (the dict fields are `any`, usable in untyped code). `examples/` has a
small JSON API and a chat on WebSocket.

## What changed since 0.2 (every changed call)

The server moved from cpp-httplib to Boost.Beast and tasks, the client too. Kept: `Http.Server`, `Http.Client(base_url)` and its
`get/head/options/post/put/patch/remove/request/post_form/post_multipart/download/stream/events`, the handler form
`handler(req, res)`, `req.query / params / matches / form / files / headers / cookies ...`, `res.body / status / content_type /
headers`, `set_content`, `set_redirect`, `set_file`, `set_stream`, `set_events`, `mount`, hooks, `websocket`, the enums, `FormItem`,
helper functions, `Http.WebSocketClient`, and all of `Socket` (new: `bytes` accepted everywhere, `read_bytes`, `read_exact`).

| change | why |
|---|---|
| `Server.handle(timeout)` removed; `start` / `listen` serve at once, handlers are tasks | the program no longer has to pump the server |
| `Server.set_workers`, `set_idle_interval`, `set_no_delay`, `set_ipv6_only`, `set_default_mime_type`, `set_trusted_proxies`, `set_tls_versions`, `unmount`, `set_websocket_ping`, `on_expect_continue`, `on_file_request`, `on_network_error`, `on_log_uncompressed` removed | tied to cpp-httplib internals; workers are the program's workers, TLS is 1.2 and up |
| new `set_max_connections`, `set_max_header`, `set_max_requests`, `set_header_timeout`, `served`, `connection_count`, `use`, `head`, `ServerResponse.set_json`, `set_cookie`, `WebSocketConnection.ping` | limits and the abstract layer |
| `Http.get/head/post/put/patch/remove/post_json/post_form(url, ...)` new | one-liners; named arguments are not available to libraries yet, so `post(url, json: x)` is `post_json(url, x)` |
| `Response`: `.text`, `.json()`, `.ok`, `.raise_for_status()`, `.trailers` | abstract layer |
| `Client.set_read_timeout / set_write_timeout / set_connection_timeout / set_max_time` -> `set_timeout(seconds)` | one deadline per call |
| `Client.set_proxy*`, `set_digest_auth`, `set_compress`, `set_decompress` (gzip is always decoded when zlib is there), `set_host_map`, `set_interface`, `set_no_delay`, `set_keep_alive`, `set_url_encode`, `set_path_encode`, `set_verify_hostname`, `on_*_progress`, `on_log`, `on_error`, `upload`, `base_url`, `host`, `port`, `is_connected` removed | not rebuilt; ask if one is needed |
| `Client.post_json` new; certificate verification stays on by default (`set_verify(false)` is the explicit opt-out) | |
| `WebSocketClient.set_read_timeout / set_write_timeout / set_ping_interval / set_ca_file` -> `set_timeout`; `read(timeout?)` | |
| WebSocket handler data of a binary message is `bytes`, not `list[int]`; `send_bytes` takes bytes, list[int] or str | built-in bytes |
| `Server.close` / `closed` kept; a server also stops when its last reference dies | |
| error text of a native handler that throws is not shown (the client gets a 500) | native errors are not C++ exceptions |
| a request line, header or body that is malformed or too big is answered by the library (400, 408, 413, 431) before any handler runs; a header or cookie with CR/LF is refused (500 from the handler that set it) | security |

## Limits and security defaults

Head 16 KiB (431), body 8 MiB (413), head timeout 10 s (408), body read 30 s, write 30 s, keep-alive 5 s, 1000 requests per
connection, 10000 connections (503), WebSocket message 16 MiB. A request with both `Content-Length` and `Transfer-Encoding` is
refused. `mount` never leaves its folder (`..`, `\`, NUL, encoded forms, symlinks). Redirects never downgrade https to http and
drop `Authorization` / `Cookie` when they change the host. Each connection task takes a 64-72 KB stack slot: keep
`set_max_connections` in line with your memory (about 37 KB of resident memory per idle connection measured).

## Building and testing

Boost >= 1.83 headers (system, `-DYHTTP_BOOST_ROOT=`, or the pinned 1.92.0 archive that CMake and `yenv install httplib`
download and check by SHA-256; only `boost/` is unpacked) and OpenSSL. With `y---lang`, `y-lib-kit` and a built `y-lib-crypto`
next to this folder: `tests/check.sh <ymm> <build dir> [-n] [names]` runs the tests on the VM (and with `-n` as native executables);
`bash ../y-lib-kit/libtest.sh . ../y---lang` also builds and rewrites `docs/`. Every test is local (127.0.0.1, port 0).

- `http.ymm`: routes, patterns, request and response fields, redirects, forms, multipart, cookies, static files and ranges, helpers.
- `security.ymm`: request smuggling, header injection, path traversal, oversized heads and bodies, slow clients (raw sockets).
- `tls.ymm`: HTTPS with a private authority, verification on by default, wrong host name, new certificate, mutual TLS, secure WebSocket.
- `websocket.ymm`: text, binary, large messages, broadcast, close from either side.
- `server_tasks.ymm` (`#mode=strict`): handlers as tasks on all workers.
- `sockets.ymm`, `socket_io.ymm`, `vmonly.sh`: the Socket layer.
- `bench/`: `loadgen.cpp`, `beast_server.cpp`, `run.sh` (rps, p50/p99, idle memory; see docs/design.md).

## Documentation

Full documentation, including manual pages and reference texts, is in the [`docs/`](docs/) directory:
- `http.man`, `socket.man`: UNIX troff man pages
- `http.txt`, `socket.txt`: plain text references
- `http.json`, `socket.json`: the description files the language server reads

```bash
man -l docs/http.man
```

## Installation

This library is an official external module for the **y--** (**Ymm**) programming language. You can install it with
**`yenv`**:

```bash
yenv install httplib
```

This clones the repository, builds the shared libraries (`liby-http.so`, `liby-socket.so`; `.dll` on Windows) and
registers them in `~/.yenv/lib/`.

On Windows (Visual Studio) OpenSSL is linked into the DLLs (`libssl_static.lib` of the OpenSSL 3 developer package), so no OpenSSL DLL is needed at run time.
A refused connection to a closed port on another machine is reported by Windows 10 2004 and later. Unix-domain sockets work on Windows 10 1803 and later (`Socket` only, stream type;
the `Http` client does not connect to a Unix socket there). `Socket.Socket.listen_tcp` and the `Http` server do not turn address reuse on there: Windows would let another program take the port.

## Code of other projects

The libraries `y-http` and `y-socket` contain code of these projects.

- Boost.Asio and Boost.Beast from Boost 1.83 or later (a system Boost, or the headers of Boost 1.92.0 that CMake downloads and checks). They are header-only and are compiled into the library on every system. Boost Software License 1.0: [LICENSE_1_0.txt](https://github.com/boostorg/boost/blob/boost-1.92.0/LICENSE_1_0.txt).
- OpenSSL 3, from the OpenSSL that is installed on the build machine. On Windows its static libraries are linked into `y-http.dll` and `y-socket.dll`. On Linux and macOS the library links the OpenSSL of the system and contains none. OpenSSL 3 is under the Apache License 2.0: [LICENSE.txt](https://github.com/openssl/openssl/blob/openssl-3.5.0/LICENSE.txt).
- zlib, only when CMake finds a zlib package (on Windows normally none). It is linked as the build finds it. zlib licence: [LICENSE](https://github.com/madler/zlib/blob/v1.4/LICENSE).

## License

This project is licensed under the same license as the **y--** programming language. See the [LICENSE](LICENSE) file for details.

### Socket and tasks (0.2.0, still valid)

Inside a task (VM, other tasks alive) a waiting `Socket` call parks the task and the others run; `Socket.resolve` and connects look names up on a helper thread. `read`, `read_line`, `write` and `accept` take a `timeout` (seconds, TimeoutError). Failures are `SocketError` (an IOError, `e.code` is the errno). `connect_tls` is a TLS client (OpenSSL, certificate checked unless `verify` is false). Needs ymm with `concWaitFdFor` (concurrency 1.3). VM-only tests: `tests/vmonly.sh <build dir> <ymm>`.
