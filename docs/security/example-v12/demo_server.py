#!/usr/bin/env python3
"""Local demo target for the V12 example. Listens on 127.0.0.1 only.

    python3 demo_server.py CERT KEY [--allow-tls11]

HTTPS on 28443 (TLS 1.2 and 1.3), and HTTP on 28080 that only redirects to it.
--allow-tls11 makes it deliberately weak, to show the check failing.
"""
import http.server
import ssl
import sys
import threading


class Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello\n")

    do_HEAD = do_GET

    def log_message(self, *_):
        pass


class Redirect(Hello):
    def do_GET(self):
        self.send_response(301)
        self.send_header("Location", "https://localhost:28443/")
        self.end_headers()

    do_HEAD = do_GET


class Server(http.server.ThreadingHTTPServer):
    def finish_request(self, request, address):
        if self.tls:
            request = self.tls.wrap_socket(request, server_side=True)
        super().finish_request(request, address)

    def handle_error(self, *_):
        pass        # scanners abort handshakes on purpose


def main(cert, key, *flags):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if "--allow-tls11" in flags:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1_1
    plain, tls = Server(("127.0.0.1", 28080), Redirect), Server(("127.0.0.1", 28443), Hello)
    plain.tls, tls.tls = None, ctx
    threading.Thread(target=plain.serve_forever, daemon=True).start()
    print("ready", flush=True)
    tls.serve_forever()


if __name__ == "__main__":
    main(*sys.argv[1:])
