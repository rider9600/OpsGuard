import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status = 500 if self.server.unhealthy else 200 if self.path == "/health" else 404
        body = b"ok\n" if status == 200 else b"error\n"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def server(port, host="127.0.0.1"):
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.unhealthy = False
    return httpd


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--container", action="store_true")
    parser.add_argument("--crash", action="store_true")
    args = parser.parse_args()
    if args.crash:
        print('{"level":"ERROR","message":"Service startup failed during controlled crash"}', flush=True)
        return 1
    with server(args.port, "0.0.0.0" if args.container else "127.0.0.1") as httpd:
        httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
