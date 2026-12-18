#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Rate-limit e2e helpers (tools/ci/e2e.sh), against Apache on 127.0.0.1:80 with Host site-a.test.

  rate_parallel.py parallel SRC PATH N [HOLD]   N requests whose rate counting overlaps: all send their headers (phase
                                         1 counts), then after HOLD seconds (default 2) their bodies (the record is stored
                                         at the end of a request)
  rate_parallel.py slow SRC PATH SECONDS one POST that sends its body over SECONDS seconds, 600 bytes a second (above
                                         mod_reqtimeout's MinRate, so Apache keeps it open; stored when it ends)
Prints the status codes.
"""

import socket
import sys
import time


def request(src: str, path: str, length: int) -> socket.socket:
    s = socket.socket()
    s.bind((src, 0))
    s.connect(("127.0.0.1", 80))
    s.sendall(
        f"POST {path} HTTP/1.1\r\nHost: site-a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {length}\r\nConnection: close\r\n\r\n".encode()
    )
    return s


def status(s: socket.socket) -> str:
    data = b""
    while b"\r\n" not in data:
        chunk = s.recv(200)
        if not chunk:
            break
        data += chunk
    s.close()
    return data.split(b" ")[1].decode() if data.count(b" ") else "000"


def main(argv: list) -> None:
    mode, src, path, n = argv[1], argv[2], argv[3], int(argv[4])
    if mode == "parallel":
        socks = [request(src, path, 1) for _ in range(n)]
        time.sleep(float(argv[5]) if len(argv) > 5 else 2)  # every request counted in phase 1, none stored yet
        for s in socks:
            s.sendall(b"a")
        print(" ".join(status(s) for s in socks))
    else:
        s = request(src, path, n * 600)
        try:
            for _ in range(n):
                time.sleep(1)
                s.sendall(b"a" * 600)
            print(status(s))
        except OSError as e:  # the server closed it early: say so, the caller's check fails
            print(f"000 ({e})")


if __name__ == "__main__":
    main(sys.argv)
