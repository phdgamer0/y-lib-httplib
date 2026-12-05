# HTTP / HTTPS Client and Server for y-- (Ymm)

HTTP and HTTPS client and server for y--, on cpp-httplib and OpenSSL, plus raw TCP and UDP sockets. This folder
builds two libraries: `Http` (`liby-http`) and `Socket` (`liby-socket`).

- **Client:** `Get`, `Head`, `Delete`, `Options`, `Post`, `Put`, `Patch`, `Request` (any method), `PostForm`
  (multipart upload), `Download` (straight to a file), `Stream` (read the body piece by piece), `Events`
  (server-sent events), and a persistent `Client` that keeps its connection. Options: headers, query, timeouts,
  redirects, basic, digest and bearer auth, proxy with its own auth, client certificate, private certificate
  authority, compression, local interface, IPv4 or IPv6, host map, response size limit, Range requests.
- **Server:** routes with `:name` parts, hooks (`before`, `beforeHandler`, `after`, `onError`, `onLog`, `onFile`,
  `onNetworkError`, `onExpectContinue`), static folders with content types, default headers, keep-alive and
  timeouts, trusted proxies, replies from a file, streamed replies and server-sent events, HTTPS and mutual TLS
  from PEM text (made with the Crypto library), gzip / Brotli / zstd when their libraries are installed.
- **WebSocket:** server routes with sub-protocols and a list of open connections; a client for `ws://` and `wss://`.
- **Socket:** TCP and UDP, IPv4 and IPv6, timeouts, non-blocking mode, socket options.

## Installation

This library is an official external module for the **y--** (**Ymm**) programming language. You can install it effortlessly via **`yenv`**:

```bash
yenv install httplib
```

This will automatically clone the repository, build the shared library (`liby-httplib.so` / `y-httplib.dll`), and register it in `~/.yenv/lib/`.

## Usage

```ymm
import Http

let visits = 0

define function hello(req): {
    visits = visits + 1
    return f"hello {req.query["name"]}, visit {visits}"
}

define function user(req): {
    return Http.Json("{\"id\": \"" + req.params["id"] + "\"}")
}

define function main(): {
    let server = Http.Server()
    server.Get("/hello", hello)
    server.Get("/users/:id", user)
    server.mount("/static", "public")
    server.listen("0.0.0.0", 8080)          ~ blocks; a handler may call server.stop()
}
```

A client:

```ymm
import Http

define function main(): {
    let r = Http.Get("https://example.org/", {"timeout": 10})
    println(r.status, r.ok, r.headers["content-type"])
    let made = Http.Post("https://example.org/items", "{\"name\": \"x\"}", "application/json", {"token": "secret"})
    println(made.status)
}
```

### How handlers run

A handler runs on the thread of the program, one request at a time, so it may read and change any variable
without locks. The network work happens on other threads; a request waits until the program takes it:

- `server.listen(host, port)` takes requests until `server.stop()`.
- `server.start(host, port)` returns at once with the port (port 0 picks a free one); then call `server.handle(wait)`
  from the program's own loop, for example once per frame of a game.
- A request the program itself makes while its server runs is answered too, so a test can call its own server.

A handler returns a str (sent as `text/plain`), `None` (204), or a dict with `"status"`, `"body"`, `"type"`,
`"headers"`, `"file"` or `"stream"`; `Http.Json`, `Http.Html`, `Http.Redirect`, `Http.File`, `Http.StreamReply` and
`Http.EventsReply` build such a dict. An error in a handler is printed and
the client gets a 500; the server goes on.

### WebSocket

```ymm
import Http

let server = Http.Server()

define function chat(conn, event, data): {
    if event === "text": {
        for other in server.connections() do: {
            other.send(data)                 ~ to everyone
        }
    }
}

define function main(): {
    server.WebSocket("/chat", chat)
    server.listen("0.0.0.0", 8080)
}
```

The handler gets `"open"`, `"text"` (data is a str), `"binary"` (data is a list of ints) and `"close"`, on the
program's thread like every other handler. A client: `let w = Http.WebSocket("ws://host/chat")`, then `w.send(...)`
and `w.read()`.

### Limits

- A secure WebSocket client (`wss://`) with the certificate check on must connect by host name; the underlying
  library does not match a certificate against an IP address there.
- A stream function and a WebSocket handler are called from `listen()` or `handle()`; a program that does neither
  for 60 seconds lets the waiting request fail with status 504.
- Not run by the tests: a proxy, digest auth, `onNetworkError`, `onExpectContinue`, `Events` with reconnect.

### Changed from the first version

- A request takes the whole url: `Http.Get("http://host/path")`, not `Http.Get("http://host", "/path")`.
- A failed request raises `IOError` or `TimeoutError`; it returned `None` before.
- HTTPS checks the server's certificate (it did not). Pass `{"caPem": ...}` for a private authority, or
  `{"verify": false}` to switch the check off.
- A handler's str result is `text/plain` (it was `application/json`); use `Http.Json(text)`.
- `Http.SSLServer(certPath, keyPath)` is now `Http.Server(certPem, keyPem)` with the PEM text.
- `set_mount_point` is `mount`. `Socket.create` and the socket methods keep their names; `import Socket` now works
  by itself.

## Building and testing

Written on [`y-lib-kit`](../y-lib-kit). With `y---lang`, `y-lib-kit` and a built `y-lib-crypto` next to this
folder: `bash ../y-lib-kit/libtest.sh . ../y---lang` builds both libraries, runs `tests/` (a loopback HTTP and HTTPS
server, TCP and UDP sockets) on the VM, from `.ymc` and as a native executable, and rewrites `docs/`.

## Documentation

Full documentation, including manual pages and reference texts, are available in the [`docs/`](docs/) directory:
- `httplib.man`: UNIX troff man page
- `httplib.txt`: Plaintext documentation reference

You can view the documentation using:
```bash
man -l docs/httplib.man
```

## License

This project is licensed under the same license as the **y--** programming language. See the [LICENSE](LICENSE) file for details.
