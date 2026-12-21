"""Tiny TLS line-echo server for tests/vmonly.sh: prints its port on the first line, then serves every connection in a thread.
Each line gets the answer "tls echo <line>"; the line "big" answers with 200000 bytes of 'x' and a newline."""
import socket
import ssl
import sys
import threading

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(8)
print(srv.getsockname()[1], flush=True)


def serve(raw):
    try:
        with ctx.wrap_socket(raw, server_side=True) as s:
            f = s.makefile("rwb")
            for line in f:
                text = line.rstrip(b"\r\n")
                if text == b"big":
                    f.write(b"x" * 200000 + b"\n")
                else:
                    f.write(b"tls echo " + text + b"\n")
                f.flush()
    except (ssl.SSLError, OSError):
        pass


while True:
    c, _ = srv.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
