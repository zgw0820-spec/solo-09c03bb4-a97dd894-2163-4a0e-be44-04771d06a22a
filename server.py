#!/usr/bin/env python3
"""Policy library service entry point.

Usage: python3 server.py [--host HOST] [--port PORT] [--data-dir DIR]
"""

from __future__ import annotations

import argparse
from http.server import ThreadingHTTPServer

from policy.service import PolicyHandler
from policy.store import Store


class PolicyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(host: str, port: int, data_dir: str = None) -> PolicyServer:
    server = PolicyServer((host, port), PolicyHandler)
    server.store = Store(data_dir)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="policy library service")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--data-dir", default=None,
                        help="journal directory for version persistence")
    args = parser.parse_args()

    server = make_server(args.host, args.port, args.data_dir)
    print(f"policy-db listening on http://{args.host}:{args.port} "
          f"(versions: {server.store.latest_id()})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.store.close()
        server.server_close()


if __name__ == "__main__":
    main()
