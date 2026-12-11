#!/usr/bin/env python3
"""Load/stress tests for uwsd.

Each phase hammers one aspect of the server (keep-alive floods, body
forwarding, pipelining, abrupt disconnects, slowloris) and ends with a
health check that the server is still serving correctly. The final phase
verifies that file descriptors are not leaked.

Run standalone (python3 tests/stress_uwsd.py [bin]) or via ctest
(uwsd_stress). Every phase prints PASS/FAIL with diagnostic output.
"""

import os
import socket
import struct
import subprocess
import sys
import time

import uwsd_harness as h

BIN = os.environ.get("UWSD_BIN", str(h.ROOT / "build" / "uwsd"))

ECHO = h.ROOT / "tests" / "stress_echo.uc"
FILE = h.ROOT / "tests" / "test.txt"

results = []


def note(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS" if ok else "FAIL") + " " + name +
          (("  " + detail) if detail and not ok else ""))


def echo_request(body=b"", close=False):
    head = b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n" % len(body)
    if close:
        head += b"Connection: close\r\n"
    return head + b"\r\n" + body


def read_exact(sock, n, timeout=10.0):
    """Read exactly n bytes or raise."""
    sock.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise RuntimeError("connection closed after %d of %d bytes" %
                               (len(buf), n))
        buf += chunk
    return buf


def read_one_response(sock):
    """Read one complete response (status line, headers, body) from sock."""
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("connection closed mid-header")
        head += chunk

    rest = head.split(b"\r\n\r\n", 1)[1]
    headers = head.split(b"\r\n\r\n", 1)[0]

    clen = None
    chunked = False
    for line in headers.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.lower() == b"content-length":
            clen = int(v)
        elif k.lower() == b"transfer-encoding" and b"chunked" in v.lower():
            chunked = True

    body = rest
    if clen is not None:
        while len(body) < clen:
            body += sock.recv(min(65536, clen - len(body)))
    elif chunked:
        while True:
            line = b""
            while not line.endswith(b"\r\n"):
                c = sock.recv(1)
                if not c:
                    raise RuntimeError("closed mid chunk size")
                line += c
            size = int(line.strip().split(b";")[0], 16)
            if size == 0:
                while True:  # consume trailers until blank line
                    c = sock.recv(1)
                    if not c or c == b"\n":
                        break
                    if c == b"\r":
                        c = sock.recv(1)
                        if c == b"\n":
                            break
                break
            body += read_exact(sock, size + 2)[:-2]

    return headers, body


def phase_flood(port, conns=4, reqs=100):
    """Keep-alive flood over CGI: many requests, few connections."""
    ok = True
    detail = ""
    for i in range(conns):
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        for r in range(reqs):
            body = ("req-%d-%d" % (i, r)).encode() * 3
            s.sendall(echo_request(body))
            _, rb = read_one_response(s)
            if rb != body:
                ok = False
                detail = "conn %d req %d: echo mismatch (%r)" % (i, r, rb[:40])
                break
        s.close()
        if not ok:
            break
    return ok, detail


def phase_bodies(port):
    """Forward bodies of assorted sizes through the CGI echo path."""
    sizes = [0, 1, 15, 1024, 65536, 300000]
    for size in sizes:
        body = bytes((j * 7 + 3) & 0xFF for j in range(size))
        s = socket.create_connection(("127.0.0.1", port), timeout=15)
        s.sendall(echo_request(body, close=True))
        try:
            _, rb = read_one_response(s)
        finally:
            s.close()
        if rb != body:
            return False, "size %d: echoed %d bytes" % (size, len(rb))
    return True, ""


def phase_pipelining(port, depth=16):
    """Pipeline many requests per connection and verify all replies."""
    for conn in range(3):
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        bodies = [("pipe-%d-%d" % (conn, r)).encode() * 2
                  for r in range(depth)]
        payload = b"".join(echo_request(b) for b in bodies)
        s.sendall(payload)
        for want in bodies:
            _, rb = read_one_response(s)
            if rb != want:
                s.close()
                return False, "conn %d: %r != %r" % (conn, rb[:30], want[:30])
        s.close()
    return True, ""


def phase_abrupt(port):
    """RST and half-closed connections mid-request must not wedge the server."""
    port_ok = True

    # (1) send a partial request, then hard RST via SO_LINGER(0)
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nshort")
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()

    # (2) full headers, no body, then plain close
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\n")
    s.close()

    # (3) garbage bytes, then close
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(bytes(range(256)) * 4)
    s.close()

    # server must still serve
    time.sleep(0.3)
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    body = b"still alive"
    s.sendall(echo_request(body))
    try:
        _, rb = read_one_response(s)
        port_ok = rb == body
    finally:
        s.close()

    return port_ok, "" if port_ok else "server unhealthy after abrupt phase"


def phase_slowloris(port, count=6):
    """Trickle headers in slowly; they must time out without affecting others."""
    slow = []
    try:
        for i in range(count):
            s = socket.create_connection(("127.0.0.1", port), timeout=10)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            slow.append(s)

        # drip one header line per second; request-timeout is 2s, so every
        # slow connection should be reaped within ~3s
        deadline = time.time() + 3.5
        while time.time() < deadline and slow:
            for s in slow:
                try:
                    s.sendall(b"X-Slow: %d\r\n" % int(time.time()))
                except OSError:
                    pass
            time.sleep(0.5)
            still = []
            for s in slow:
                s.settimeout(0.0)
                try:
                    if s.recv(4096) == b"":
                        s.close()  # server closed us
                        continue
                    still.append(s)
                except (BlockingIOError, socket.timeout):
                    still.append(s)
                except OSError:
                    try:
                        s.close()
                    except OSError:
                        pass
                    continue
                finally:
                    try:
                        s.settimeout(10)
                    except OSError:
                        pass
            slow = still

        # meanwhile a fast request must succeed immediately
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        try:
            head, rb = read_one_response(s)
            fast_ok = b"200" in head and rb == FILE.read_bytes()
        finally:
            s.close()

        for s in slow:
            s.close()

        return fast_ok, "" if fast_ok else "fast request failed during slowloris"
    except OSError as e:
        for s in slow:
            try:
                s.close()
            except OSError:
                pass
        return False, str(e)


def proxy_backend(c):
    """Fixed-content mock backend: answers every request with proxy-ok-123."""
    buf = b""
    try:
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = c.recv(4096)
                if not chunk:
                    return
                buf += chunk
            head, buf = buf.split(b"\r\n\r\n", 1)
            clen = 0
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    clen = int(line.split(b":", 1)[1])
            while len(buf) < clen:
                chunk = c.recv(4096)
                if not chunk:
                    return
                buf += chunk
            buf = buf[clen:]
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n"
                      b"Content-Type: text/plain\r\n\r\nproxy-ok-123")
    except OSError:
        pass


def phase_proxy(port):
    """Drive a real mock backend through the proxy path."""
    ok = True
    detail = ""
    for i in range(30):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        body = ("p%d" % i).encode() * 5
        s.sendall(echo_request(body, close=(i % 5 == 4)))
        try:
            head, rb = read_one_response(s)
            if rb != b"proxy-ok-123" or b"200" not in head:
                ok = False
                detail = "iter %d: %r" % (i, rb[:40])
                break
        except RuntimeError as e:
            ok = False
            detail = "iter %d: %s" % (i, e)
            break
        finally:
            s.close()
    return ok, detail


def health(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s.sendall(echo_request(b"health check"))
        _, rb = read_one_response(s)
        return rb == b"health check"
    finally:
        s.close()


def fd_count(pid):
    return len(os.listdir("/proc/%d/fd" % pid))


def main():
    if len(sys.argv) > 1:
        h.BIN = sys.argv[1]

    global BIN
    BIN = h.BIN

    if not os.path.exists(BIN):
        print("uwsd binary not found:", BIN)
        return 1

    # CGI echo + file + proxy-tcp + slowloris listener in one server
    cgi_port = h.free_port()
    file_port = h.free_port()
    proxy_port = h.free_port()
    slow_port = h.free_port()
    up = h.MockUpstream(proxy_backend)

    cfg = (
        "listen 127.0.0.1:%d {\n  run-script %s;\n}\n"
        "listen 127.0.0.1:%d {\n  serve-file %s;\n}\n"
        "listen 127.0.0.1:%d {\n  proxy-tcp 127.0.0.1:%d;\n}\n"
        "listen 127.0.0.1:%d {\n  request-timeout 2;\n  serve-file %s;\n}\n"
        % (cgi_port, ECHO, file_port, FILE,
           proxy_port, up.port, slow_port, FILE)
    )

    cfgf = open("/tmp/uwsd-stress.cfg", "w")
    cfgf.write(cfg)
    cfgf.close()

    proc = subprocess.Popen([BIN, "--config", "/tmp/uwsd-stress.cfg"],
                            stdout=subprocess.DEVNULL,
                            stderr=open("/tmp/uwsd-stress.err", "w"))
    if not h.wait_port(cgi_port):
        proc.kill()
        print("uwsd did not start")
        return 1

    try:
        fds0 = fd_count(proc.pid)

        note("keep-alive flood", *phase_flood(cgi_port))
        note("body sizes", *phase_bodies(cgi_port))
        note("pipelining", *phase_pipelining(cgi_port))
        note("abrupt disconnects", *phase_abrupt(cgi_port))
        note("slowloris", *phase_slowloris(slow_port))

        for name, port in (("cgi", cgi_port), ("file", file_port),
                           ("slow", slow_port)):
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=3)
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                d, c, t = h.read_response(s, 3.0)
                s.close()
                note("health after slowloris (%s)" % name,
                     d.startswith(b"HTTP/1.1 200"), d[:40].decode("latin1", "replace"))
            except OSError as e:
                note("health after slowloris (%s)" % name, False, str(e))

        note("proxy path", *phase_proxy(proxy_port))

        data, closed, timedout = h.raw_request(
            file_port,
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            timeout=5)
        note("file path",
             data.startswith(b"HTTP/1.1 200") and data.endswith(FILE.read_bytes()),
             data[:60].decode("latin1", "replace"))

        time.sleep(0.5)
        note("health check", health(cgi_port), "server unhealthy at end")

        fds1 = fd_count(proc.pid)
        note("no fd leak", fds1 <= fds0 + 16,
             "fds %d -> %d" % (fds0, fds1))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        up.close()

    failed = [n for n, ok, _ in results if not ok]
    print("\n%d/%d phases passed" % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())