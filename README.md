# HTTP, HTTPS, WebSocket and sockets for y--

HTTP and HTTPS client and server and WebSocket on [cpp-httplib](https://github.com/yhirose/cpp-httplib) 0.38 and
OpenSSL, plus TCP, UDP and Unix-domain sockets, as y-- objects. This folder builds two libraries: `Http`
(`liby-http`) and `Socket` (`liby-socket`).

```ymm
import Http

define function hello(req, res): {
    res.body = "hello " + req.query["name"]
}

define function user(req, res): {
    res.set_content("{\"id\": \"" + req.params["id"] + "\"}", "application/json")
}

define function main(): {
    let server = Http.Server()
    server.get("/hello", hello)
    server.get("/users/:id", user)
    server.mount("/static", "public")
    let port = server.start("127.0.0.1", 0)         ~ returns at once; server.listen(host, port) blocks

    let client = Http.Client(f"http://127.0.0.1:{port}")
    let r = client.get("/hello", {"name": "ada"})    ~ the dict is the query: /hello?name=ada
    println(r.status, r.ok, r.headers["content-type"], r.body)
    let made = client.post("/users/7", "{\"name\": \"x\"}", "application/json")
    println(made.status === Http.Status.OK)
}
```

## The objects

| Object | Made with | Main methods |
|---|---|---|
| `Client` | `Http.Client("https://example.org")` | `get`, `head`, `options`, `post`, `put`, `patch`, `remove` (DELETE), `request`, `post_form`, `post_multipart`, `upload`, `download`, `stream`, `events`; `set_timeout`, `set_ca_pem`, `set_verify`, `set_certificate`, `set_basic_auth`, `set_digest_auth`, `set_bearer_token`, `set_proxy`, `set_default_headers`, `set_follow_redirects`, `set_compress`, `set_tls_versions`, `set_family`, `set_host_map`, ...; `on_download_progress`, `on_upload_progress`, `on_log`, `on_error` |
| `Response` | what a client call returns | fields `status`, `ok`, `reason`, `body`, `headers`, `trailers`, `location`, `version`; `header(name, fallback?)`, `has_header`, `bytes()` |
| `ResponseStream`, `EventStream` | `client.stream(path)`, `client.events(path)` | `read`, `read_bytes`, `read_all`, `ended`; `next()` (a `ServerEvent`), `last_id()` |
| `Server` | `Http.Server()`, `Http.Server(cert_pem, key_pem, client_ca_pem?, key_password?)` | `get`, `post`, `put`, `patch`, `remove`, `options`, `route`, `websocket`, `mount`, `start`, `listen`, `handle`, `stop`, hooks (`before_routing`, `before_handler`, `after_routing`, `on_error`, `on_exception`, `on_file_request`, `on_log`, `on_log_uncompressed`, `on_network_error`, `on_expect_continue`), settings (`set_default_headers`, `set_max_body`, `set_keep_alive`, `set_read_timeout`, `set_write_timeout`, `set_idle_interval`, `set_no_delay`, `set_family`, `set_ipv6_only`, `set_trusted_proxies`, `set_workers`, `set_tls_versions`, `set_mime_type`, `set_default_mime_type`, `set_websocket_ping`), `update_certificates`, `port`, `is_running`, `is_tls`, `connections` |
| `Request`, `ServerResponse` | given to every handler | `request.method`, `path`, `query`, `params`, `matches`, `body`, `headers`, `form`, `files`, `ranges`, `remote_addr`, `sni`, `client_cert`, `header(...)`, `bytes()`; `response.status`, `body`, `content_type`, `headers`, `set_content`, `set_header`, `set_redirect`, `set_file`, `set_stream`, `set_events` |
| `FormItem`, `ServerEvent`, `PeerCertificate` | `Http.FormItem(name, content, filename?, content_type?)`, `FormItem.from_file(name, path)`, `Http.ServerEvent(data, event?, id?, retry?)` | the parts of a multipart form, a server-sent event, a TLS client's certificate |
| `WebSocketClient`, `WebSocketConnection`, `WebSocketMessage` | `Http.WebSocketClient("ws://host/path")`; a server's `websocket` handler gets the connection | `connect`, `send`, `send_bytes`, `read`, `disconnect`, `is_open`, `protocol`, `set_headers`, `set_ca_pem`, `set_verify`, ...; `conn.send`, `send_bytes`, `disconnect`, `is_open`, field `request` |
| `Socket.Socket` | `Socket.Socket(Family.INET, Type.STREAM)`, `Socket.Socket.connect_tcp(host, port, timeout?)`, `Socket.Socket.connect_tls(host, port, timeout?, verify?, ca_file?)`, `Socket.Socket.listen_tcp(host, port)`, `Socket.Socket.bind_udp(host, port)`, `Socket.Socket.pair()` | `bind`, `listen`, `accept`, `connect`, `send`, `send_all`, `recv`, `recv_bytes`, `recv_exact`, `read`, `read_line`, `write`, `is_tls`, `send_to`, `recv_from`, `set_timeout`, `set_blocking`, `wait_readable`, `wait_writable`, `set_option`, `get_option`, `set_linger`, `shutdown`, `local_address`, `peer_address`, `available`, `join_multicast`, `leave_multicast` |
| `Socket.Address`, `Socket.Datagram` | `Socket.Address("127.0.0.1", 8080)`; `recv_from` returns a `Datagram` | fields `host`, `port`; `to_str()`; `data`, `address`, `bytes()` |

Functions that belong to no object are module functions with snake_case names. `Http`: `url_encode`, `url_decode`,
`path_encode`, `path_decode`, `encode_query`, `parse_query`, `status_text`, `guess_mime_type`, `range_header`,
`features`, `version`. `Socket`: `resolve`, `reverse_lookup`, `get_host_name`, `is_ip_address`, `select`.

Fixed sets of values are y-- enums: `Http.Method`, `Http.Status` (every status code), `Http.Family`,
`Http.TlsVersion`, `Http.HookResult`, `Http.WebSocketEvent`, `Http.CloseCode`, `Http.Feature`; `Socket.Family`,
`Socket.Type`, `Socket.Protocol`, `Socket.Shutdown`, `Socket.MessageFlag` (given one after another:
`sock.recv(100, Socket.MessageFlag.PEEK)`), `Socket.Option` (`sock.set_option(Socket.Option.REUSE_ADDR, true)`).
Where a method is asked, a `Method` member or a str such as `"PROPFIND"` works. `delete` is a keyword, so the DELETE
verb of clients and servers is `remove`.

## No init, no stop, no free

- Nothing needs starting: a client connects with its first call, a server starts with `start` or `listen`. The
  system's socket layer (Windows: WSAStartup) starts with the first socket and ends with the last.
- Every object frees what it owns when its last reference goes, or with `close()`: a server stops and its thread is
  joined, a WebSocket and a socket are closed, a Unix socket's file is removed. `stop()` and `close()` may be called
  by hand.
- A server's connections are dropped when it stops: idle keep-alive clients and open WebSockets do not delay it.
  (Dropping idle HTTP connections uses the descriptors of this process and is done on Linux and macOS; on Windows
  `stop()` can wait up to the keep-alive time, 5 s by default, for them.)

## Clients

```ymm
let c = Http.Client("https://example.org/api")        ~ the path prefix goes before every path
c.set_timeout(10)
c.set_bearer_token("secret")
c.set_ca_pem(ca_pem)                                   ~ trust a private authority (see the Crypto library)
let r = c.get("/items", {"page": 2}, {"Accept": "application/json"})   ~ path, query dict, headers dict
c.post("/items", "{\"n\": 1}", "application/json")     ~ path, body (str or bytes), content type, headers, query
c.post_form("/login", {"user": "ada", "password": "x"})
c.post_multipart("/upload", [Http.FormItem("title", "report"), Http.FormItem.from_file("doc", "report.pdf")])
c.download("/big.zip", "big.zip")                      ~ straight to a file
let s = c.stream("/log")                               ~ read the body piece by piece
let e = c.events("/updates")                           ~ server-sent events: e.next() is a ServerEvent
```

A failed request raises `IOError` (no connection, TLS failure, cancelled) or `TimeoutError`; a 404 or 500 is a normal
`Response`. HTTPS checks the server's certificate unless `set_verify(false)`. The `set_` methods change the client
for later requests (the connection is made anew). A progress function `on_download_progress(fn)` is called as
`fn(done, total)` and cancels the request when it returns false. The client's calls wait for the answer; while they
wait, a server of the same program still answers.

## Servers

A handler is `handler(request, response)`: it reads the `Request` and fills in the `ServerResponse`. A route
`"/users/:id"` puts `id` in `request.params`; a pattern with regular-expression syntax (`"/n/(\\d+)"`) puts the groups
in `request.matches`. Handlers run on the thread of the program, one request at a time, so they may read and change
any variable without locks. The network work happens on other threads; a request waits until the program takes it:

- `server.listen(host, port)` takes requests until `server.stop()` (a handler may call it).
- `server.start(host, port)` returns at once with the port (port 0 picks a free one); then call `server.handle(wait)`
  from the program's own loop, for example once per frame of a game.
- A request the program itself makes while its server runs is answered too, so a test can call its own server.

An error in a handler is printed and the client gets a 500; with `server.on_exception(fn)` the function builds the
page instead. Replies besides `body` and `content_type`: `response.set_redirect(url, status?)`,
`response.set_file(path, content_type?)` (sent from disk), `response.set_stream(next, content_type?)` (chunked,
`next()` returns the pieces, `None` ends), `response.set_events(next)` (server-sent events: `next()` returns a
`ServerEvent`). Hooks take `(request, response)` too; `before_routing` and `before_handler` return
`Http.HookResult.HANDLED` when they filled in the answer, `on_error`, `after_routing` and `on_file_request` change an
answer that exists, `on_log` only looks.

HTTPS and mutual TLS: `Http.Server(cert_pem, key_pem, client_ca_pem?, key_password?)` with PEM texts (made with the
Crypto library); `request.client_cert` is the client's `PeerCertificate` and `request.sni` the host name it asked for.
`update_certificates` changes the certificate of a running server; `set_tls_versions(lowest, highest?)` limits the
protocol on both client and server.

### WebSocket

```ymm
import Http

let server = Http.Server()
let E = Http.WebSocketEvent

define function chat(conn, event, data): {
    if event === E.TEXT: {
        for other in server.connections() do: {
            other.send(data)                 ~ to everyone
        }
    }
}

define function main(): {
    server.websocket("/chat", chat)
    server.listen("0.0.0.0", 8080)
}
```

The handler gets `OPEN` (data `None`), `TEXT` (a str), `BINARY` (a list of ints) and `CLOSE`, on the program's thread
like every other handler. A client: `let w = Http.WebSocketClient("ws://host/chat")`, `w.connect()`, `w.send(...)`,
`w.read()` (a `WebSocketMessage`, or `None` once the connection closed).

## Sockets

```ymm
import Socket

let listener = Socket.Socket.listen_tcp("127.0.0.1", 0)
let client = Socket.Socket.connect_tcp("127.0.0.1", listener.local_address().port, 2.0)
let conn = listener.accept()
client.send_all("ping")
println(conn.recv(100), conn.peer_address().to_str())
let ready = Socket.select([conn], [], [], 0.5)         ~ [readable, writable, errors]
```

Calls wait until done. `set_timeout(seconds)` makes `recv`, `send`, `accept` and `connect` raise `TimeoutError` after that
long (`None` waits for ever); `set_blocking(false)` makes them return or raise at once. Data is a str (taken as its
bytes) or a list of ints from 0 to 255. A send to a closed connection raises `IOError`; it does not stop the program.
A socket call does not serve a server of the same program: use the `Http` client for that.

## Limits

- A secure WebSocket client (`wss://`) with the certificate check on must connect by host name; the underlying
  library does not match a certificate against an IP address there.
- Every handler is called from `listen()` or `handle()`; a program that does neither for 60 seconds lets the waiting
  request fail with status 504.
- Closing a WebSocket from the server's side (`conn.disconnect()`) returns at once; the library waits up to 5 s for
  the client's answer in the background.
- The proxy settings are tested up to the failing connection only (no proxy server in the tests).

## Not covered

- Streaming a request body into a handler (`ContentReader`) and a client's `ContentReceiver` callbacks: a server
  reads the whole body (limit it with `set_max_body`), a client has `download` and `stream` instead.
- Multipart bodies produced piece by piece (`FormDataProvider`); `upload` does that for plain bodies.
- Certificate verification callbacks (`set_server_certificate_verifier`, session verifier) and the raw TLS context.
- `set_socket_options`, `new_task_queue` and `set_header_writer` of cpp-httplib (the number of connection threads is
  `set_workers`).
- Windows: written to build with Winsock, but not built or run there. Raw sockets: no network-interface listing, no
  `sendfile`.
- Not run by the tests: digest authentication and real proxies (the calls are made), `on_network_error` firing,
  `events` with `reconnect`.

## Building and testing

Written on [`y-lib-kit`](../y-lib-kit). With `y---lang`, `y-lib-kit` and a built `y-lib-crypto` next to this folder:
`bash ../y-lib-kit/libtest.sh . ../y---lang` builds both libraries, runs `tests/` on the VM, from `.ymc` and as a
native executable, and rewrites `docs/` (`http.txt`, `http.man`, `http.json`, `socket.txt`, `socket.man`,
`socket.json`). Every test is local: servers on 127.0.0.1, certificates made in the test.

- `http.ymm`: routes of every method, patterns, request and response fields, redirects, forms, multipart, files, download, ranges, authentication, helpers and the error checks.
- `server.ymm`: every hook, static files and their headers, compression, the client's settings, progress and log functions, upload, streams, server-sent events, `on_exception`, `on_expect_continue`, IPv6.
- `tls.ymm`: HTTPS with a private authority, TLS versions, replaced certificates, encrypted keys, mutual TLS, secure and plain WebSocket, closing from either side.
- `sockets.ymm`: TCP, UDP, IPv6, Unix sockets, `select`, timeouts, options, multicast, name lookups, errors.

All four also pass under AddressSanitizer: configure a second build with `-DCMAKE_CXX_FLAGS="-fsanitize=address
-fno-omit-frame-pointer"` and run the tests with `LD_PRELOAD=$(gcc -print-file-name=libasan.so)` and
`ASAN_OPTIONS=detect_leaks=0`.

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

## License

This project is licensed under the same license as the **y--** programming language. See the [LICENSE](LICENSE) file for details.

### Socket and tasks (0.2.0)

Inside a task (VM, other tasks alive) a waiting `Socket` call parks the task and the others run; `Socket.resolve` and connects look names up on a helper thread. `read`, `read_line`, `write` and `accept` take a `timeout` (seconds, TimeoutError). Failures are `SocketError` (an IOError, `e.code` is the errno). `connect_tls` is a TLS client (OpenSSL, certificate checked unless `verify` is false). Needs ymm with `concWaitFdFor` (concurrency 1.3). VM-only tests: `tests/vmonly.sh <build dir> <ymm>`.
