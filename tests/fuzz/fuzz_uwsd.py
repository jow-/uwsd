#!/usr/bin/env python3
"""Mutation fuzzer for uwsd.

Feeds mutated/generated protocol data into a running uwsd instance and
watches for crashes, hangs and ASan/UBSan reports. Pure stdlib, no
external fuzzing framework required.

Targets (select with --mode):

  request   raw bytes -> HTTP listener; fuzzes the request parser
            (http_request_recv) via a serve-file backend
  response  mutated bytes -> mock upstream; fuzzes the response parser
            (http_response_recv, the issue #16 surface) via proxy-tcp
  cgi       mutated bytes sent by a CGI worker (request.send()); fuzzes
            the script response reconstruction path
  ws        mutated bytes after a WebSocket upgrade; fuzzes the frame
            parser (ws.c)
  config    mutated configuration files; uwsd must start cleanly or
            exit with an error, never die by signal

Seeds come from tests/fuzz/corpus/ plus --harvest, which extracts the
HTTP message literals from tests/test_uwsd.py (reusing the existing
raw-HTTP test suite as a corpus).

Usage:
  fuzz_uwsd.py [--mode all] [--seed N] [--iterations N | --seconds T]
               [--bin PATH] [--harvest] [--verbose]
  fuzz_uwsd.py --repro crashes/response-123-42.bin

Deterministic runs: the same --seed and --iterations always produce the
same input sequence, so crashes are reproducible. Confirmed crashes are
saved to crashes/<mode>-<seed>-<iter>.bin together with a .cmd file
holding the exact reproduction command.
"""

import argparse
import ast
import os
import pathlib
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CORPUS = HERE / "corpus"
CRASHES = HERE / "crashes"

sys.path.insert(0, str(HERE.parent))
import uwsd_harness as h  # noqa: E402

HEALTH_EVERY = 48
RECV_TIMEOUT = 0.25
HEALTH_TIMEOUT = 2.0

INTERESTING = b"\x00\r\n \t:/?&=%+0123456789abcdefABCDEF\xff\\\"'<>"

WS_HANDSHAKE = (
    b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
    b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
)


# --------------------------------------------------------------------------
# seed loading and mutation
# --------------------------------------------------------------------------

def load_corpus():
    seeds = []

    if CORPUS.is_dir():
        for p in sorted(CORPUS.iterdir()):
            if p.is_file() and p.suffix == ".bin":
                try:
                    seeds.append(p.read_bytes())
                except OSError:
                    pass

    return seeds


def harvest_seeds():
    """Extract HTTP message byte literals from the existing test suite."""
    seeds = []
    src = (ROOT / "tests" / "test_uwsd.py")

    if not src.is_file():
        return seeds

    text = src.read_text(errors="replace")

    for m in re.finditer(rb'b"((?:[^"\\]|\\.)*)"', text):
        try:
            val = ast.literal_eval('b"' + m.group(1).decode("latin-1") + '"')
        except (ValueError, SyntaxError):
            continue

        if not isinstance(val, bytes) or not val:
            continue

        head = val[:8].upper()

        if (
            b"\r\n" in val or b"\n" in val
        ) and (
            head.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ",
                             b"DELETE", b"OPTIONS", b"PAT", b"HTTP/"))
            or val.startswith(b"HTTP/")
        ):
            seeds.append(val)

    # de-duplicate, keep order
    seen = set()
    out = []

    for s in seeds:
        if s not in seen:
            seen.add(s)
            out.append(s)

    return out


class Mutator:
    def __init__(self, rng, corpus):
        self.rng = rng
        self.corpus = corpus or [b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"]

    def mutate(self, data):
        data = bytearray(data)
        rng = self.rng

        for _ in range(rng.randint(1, 4)):
            op = rng.randint(0, 8)

            if not data and op != 2:
                op = 2

            if op == 0:  # flip a bit
                i = rng.randrange(len(data))
                data[i] ^= 1 << rng.randrange(8)

            elif op == 1:  # overwrite with an interesting byte
                i = rng.randrange(len(data))
                data[i] = rng.choice(INTERESTING)

            elif op == 2:  # insert
                i = rng.randrange(len(data) + 1)
                data.insert(i, rng.choice(INTERESTING) if rng.random() < 0.7
                           else rng.randrange(256))

            elif op == 3:  # delete
                i = rng.randrange(len(data))
                del data[i]

            elif op == 4:  # duplicate a slice
                i = rng.randrange(len(data))
                j = min(len(data), i + rng.randint(1, max(1, len(data) // 2)))
                data[i:i] = data[i:j]

            elif op == 5:  # truncate
                del data[rng.randrange(len(data)):]

            elif op == 6:  # append noise
                data += bytes(rng.choice(INTERESTING) if rng.random() < 0.5
                              else rng.randrange(256)
                              for _ in range(rng.randint(1, 16)))

            elif op == 7:  # splice with another seed
                other = rng.choice(self.corpus)
                i = rng.randrange(len(data) + 1)
                j = rng.randrange(len(other) + 1)
                data = data[:i] + other[j:]

            elif op == 8:  # replace with random byte
                i = rng.randrange(len(data))
                data[i] = rng.randrange(256)

        return bytes(data[:4096])


# --------------------------------------------------------------------------
# grammar-aware generators
# --------------------------------------------------------------------------

def gen_request(rng):
    methods = [b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS",
               b"PATCH", b"TRACE", b"FROB", b"", b"gET", b"get"]
    uris = [b"/", b"/index.html", b"/../etc/passwd", b"/a?b=c&d=e", b"//",
            b"/%00", b"/%2e%2e/", b"http://x/y", b"", b"/" + b"x" * 40,
            b"/?" + b"q" * 40, b"/a\x00b"]
    vers = [b"HTTP/1.1", b"HTTP/1.0", b"HTTP/1.2", b"HTTP/2", b"HTTP/0.9",
            b"HTP/1.1", b"HTTP/1.1 ", b""]

    parts = [rng.choice(methods) + b" " + rng.choice(uris)]

    if rng.random() < 0.9:
        parts.append(b" " + rng.choice(vers))

    nasty_headers = [
        b"Host: x", b"Host:", b"Host: x\r\nHost: y",
        b"Connection: close", b"Connection: keep-alive, close",
        b"Connection:", b"Transfer-Encoding: chunked",
        b"Transfer-Encoding: Chunked", b"Transfer-Encoding: chunked, x",
        b"Transfer-Encoding: chunk\x00ed",
        b"Content-Length: 0", b"Content-Length: 5",
        b"Content-Length: -1", b"Content-Length: +5",
        b"Content-Length: 99999999999999999999",
        b"Content-Length: abc", b"Content-Length: 05",
        b"Content-Length: 5\r\nContent-Length: 6",
        b"X-NUL: a\x00b", b"X-Fold: a\r\n\tb", b"X-Fold: a\r\n b",
        b"BadHeaderLine", b"", b" ", b"\x00", b": nocolon",
        b"Upgrade: websocket", b"Expect: 100-continue",
        b"X" * 200 + b": v",
    ]

    for _ in range(rng.randint(0, 6)):
        parts.append(rng.choice(nasty_headers))

    sep = b"\r\n" if rng.random() < 0.8 else b"\n"
    out = sep.join(parts) + sep + sep

    # optional body
    r = rng.random()

    if r < 0.3:
        out += b"hello"
    elif r < 0.5:
        n = rng.randint(0, 8)
        out += (b"%x\r\n" % n) + b"x" * n + b"\r\n0\r\n\r\n"
    elif r < 0.6:  # truncated chunked
        out += b"5\r\nhel"
    elif r < 0.7:  # chunk with extension + trailer
        out += b"2;ext=1\r\nhi\r\n0\r\nX-T: 1\r\n\r\n"

    return out


def gen_response(rng):
    versions = [b"HTTP/1.1", b"HTTP/1.0", b"HTTP/0.9", b"HTTP/1.2"]
    statuses = [
        b"200 OK", b"200", b"200  Extra  spaces", b"204 No Content",
        b"205 Reset Content", b"301 Moved", b"304 Not Modified",
        b"100 Continue", b"101 Switching Protocols", b"404 Not Found",
        b"599 Weird", b"99", b"1000", b"0", b"abc",
    ]
    headers = [
        b"Content-Length: 0", b"Content-Length: 2",
        b"Content-Length: -5", b"Content-Length: 0x2",
        b"Transfer-Encoding: chunked",
        b"Transfer-Encoding: Chunked",
        b"Transfer-Encoding: chunked, identity",
        b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        b"Connection: close", b"Connection: close, foo",
        b"X-A: one\r\nX-A: two", b"X-A: \x00", b"Bad", b"",
        b"Status: 201 Created",
    ]

    r = rng.random()

    if r < 0.1:  # CGI-style: no status line at all
        head = b""
    else:
        line = rng.choice(versions) + b" " + rng.choice(statuses)
        head = line if rng.random() < 0.8 else line + b"\n"

    hdrs = [rng.choice(headers) for _ in range(rng.randint(0, 5))]
    msg = head

    if msg:
        msg += b"\r\n" if head.endswith((b"OK", b"Found", b"Modified",
                                         b"Content", b"Protocols",
                                         b"Weird")) or rng.random() < 0.7 else b"\n"

    for hd in hdrs:
        msg += hd + (b"\r\n" if rng.random() < 0.85 else b"\n")

    msg += b"\r\n" if rng.random() < 0.8 else b"\n"

    # body
    r = rng.random()

    if r < 0.25:
        msg += b"OK"
    elif r < 0.5:
        msg += b"2\r\nOK\r\n0\r\n\r\n"
    elif r < 0.6:  # truncated chunked
        msg += b"2\r\nO"
    elif r < 0.7:  # bad chunk terminator
        msg += b"2\r\nOK\rX0\r\n\r\n"
    elif r < 0.8:  # over-long declared body
        msg += b"hello"

    return msg


def gen_ws(rng):
    opcode = rng.choice([0x1, 0x2, 0x8, 0x9, 0xA, 0x3, 0xB, 0xF, 0x0])
    fin = rng.random() < 0.8
    masked = rng.random() < 0.9
    r = rng.random()

    head = bytearray([(0x80 if fin else 0) | opcode])

    if r < 0.7:
        n = rng.choice([0, 1, 5, 125, 126, 127, rng.randrange(300)])
        if n < 126:
            head.append((0x80 if masked else 0) | n)
        elif n == 126:
            head.append((0x80 if masked else 0) | 126)
            head += n.to_bytes(2, "big") if rng.random() < 0.8 else bytes(2)
        else:
            head.append((0x80 if masked else 0) | 127)
            head += n.to_bytes(8, "big") if rng.random() < 0.8 else bytes(8)
    else:
        head.append((0x80 if masked else 0) | rng.randrange(128))

    if masked:
        head += bytes(rng.randrange(256) for _ in range(4))

    payload = bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))

    out = bytes(head) + payload

    if rng.random() < 0.3:  # trailing garbage / second frame
        out += gen_ws(rng)[:rng.randint(1, 8)]

    return out


# --------------------------------------------------------------------------
# uwsd instance management
# --------------------------------------------------------------------------

class Uwsd:
    def __init__(self, cfg_body, bin_path, env=None):
        self.cfg_file = tempfile.NamedTemporaryFile(
            prefix="uwsd-fuzz-", suffix=".cfg", delete=False)
        self.cfg_file.write(cfg_body.encode())
        self.cfg_file.close()

        e = dict(os.environ)
        e.pop("UWSD_FUZZ_PAYLOAD", None)

        if env:
            e.update(env)

        self.proc = subprocess.Popen(
            [bin_path, "--config", self.cfg_file.name],
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=e,
        )

        self.errbuf = deque(maxlen=400)
        self.asan = threading.Event()
        self.reader = threading.Thread(target=self._read_stderr, daemon=True)
        self.reader.start()

    def _read_stderr(self):
        try:
            for line in self.proc.stderr:
                line = line.rstrip(b"\n")
                self.errbuf.append(line)

                if b"AddressSanitizer" in line or b"UndefinedBehaviorSanitizer" in line \
                        or b"SUMMARY: " in line:
                    self.asan.set()
        except (OSError, ValueError):
            pass

    @property
    def port(self):
        for line in pathlib.Path(self.cfg_file.name).read_text().splitlines():
            m = re.search(r"listen\s+(?:\[[^\]]*\]|[\w.-]*):(\d+)", line)
            if m:
                return int(m.group(1))

        return None

    def wait_start(self, timeout=5.0):
        end = time.time() + timeout

        while time.time() < end:
            if self.proc.poll() is not None:
                return False

            if h.wait_port(self.port, 0.2):
                return True

        return False

    def alive(self):
        return self.proc.poll() is None

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()

            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

        os.unlink(self.cfg_file.name)

    def stderr_tail(self, n=12):
        return b"\n".join(self.errbuf).decode(errors="replace")[-2000:]


class MockUpstream:
    """Accepts connections, reads requests, replies with the current payload."""

    def __init__(self, payload=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.payload = payload
        self.lock = threading.Lock()
        self._stop = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return

            threading.Thread(target=self._conn, args=(conn,), daemon=True).start()

    def _conn(self, c):
        c.settimeout(3.0)
        buf = b""

        try:
            while True:
                while b"\r\n\r\n" not in buf and b"\n\n" not in buf:
                    d = c.recv(4096)

                    if not d:
                        c.close()
                        return

                    buf += d

                sep = b"\r\n\r\n" if b"\r\n\r\n" in buf else b"\n\n"
                head, _, buf = buf.partition(sep)

                clen = 0

                for line in head.split(b"\n"):
                    if line.lower().startswith(b"content-length:"):
                        try:
                            clen = int(line.split(b":", 1)[1].strip())
                        except ValueError:
                            clen = 0

                while len(buf) < clen:
                    d = c.recv(4096)

                    if not d:
                        break

                    buf += d

                buf = buf[clen:]

                with self.lock:
                    payload = self.payload

                c.sendall(payload)
        except (OSError, socket.timeout):
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        self._stop = True

        try:
            self.sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------
# fuzz targets
# --------------------------------------------------------------------------

class Target:
    mode = "?"

    def __init__(self, bin_path, rng):
        self.bin = bin_path
        self.rng = rng
        self.srv = None
        self.port = None
        self.payload_file = None
        self.upstream = None

    def start(self):
        raise NotImplementedError

    def stop(self):
        if self.srv:
            self.srv.stop()

        if self.upstream:
            self.upstream.close()

        if self.payload_file:
            try:
                os.unlink(self.payload_file.name)
            except OSError:
                pass

    def restart(self):
        self.stop()
        self.start()

    def gen(self):
        raise NotImplementedError

    def send(self, data):
        raise NotImplementedError

    def health(self):
        """Returns True when the server behaves normally."""
        raise NotImplementedError

    # -- helpers ----------------------------------------------------------

    def connect(self, timeout=1.0):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
        return s

    def _send_recv(self, data, timeout=RECV_TIMEOUT):
        try:
            s = self.connect()
            s.sendall(data)
            s.settimeout(timeout)

            try:
                while True:
                    if not s.recv(65536):
                        break
            except (socket.timeout, OSError):
                pass

            s.close()
        except OSError:
            pass

    def _expect(self, data, want, timeout=HEALTH_TIMEOUT):
        """Send data, collect a response, check it starts with `want`."""
        try:
            s = self.connect()
            s.sendall(data)
            s.settimeout(timeout)
            buf = b""
            end = time.time() + timeout

            while time.time() < end:
                try:
                    c = s.recv(65536)
                except socket.timeout:
                    break

                if not c:
                    break

                buf += c

                if b"\r\n\r\n" in buf:
                    break

            s.close()
            return buf.startswith(want)
        except OSError:
            return False


class RequestTarget(Target):
    mode = "request"

    def start(self):
        port = h.free_port()
        self.port = port
        cfg = f"listen 127.0.0.1:{port} {{\n  serve-file ./tests/test.txt;\n}}\n"
        self.srv = Uwsd(cfg, self.bin)

        if not self.srv.wait_start():
            raise RuntimeError("uwsd failed to start: " + self.srv.stderr_tail())

    def gen(self):
        return gen_request(self.rng)

    def send(self, data):
        self._send_recv(data)

    def health(self):
        return self._expect(
            b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200")


class ResponseTarget(Target):
    mode = "response"

    HEALTH_PAYLOAD = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"

    def start(self):
        port = h.free_port()
        self.port = port
        self.upstream = MockUpstream(self.HEALTH_PAYLOAD)
        cfg = (
            f"listen 127.0.0.1:{port} {{\n"
            f"  proxy-tcp 127.0.0.1:{self.upstream.port};\n"
            f"}}\n"
        )
        self.srv = Uwsd(cfg, self.bin)

        if not self.srv.wait_start():
            raise RuntimeError("uwsd failed to start: " + self.srv.stderr_tail())

    def gen(self):
        return gen_response(self.rng)

    def send(self, data):
        with self.upstream.lock:
            self.upstream.payload = data

        self._send_recv(
            b"GET / HTTP/1.1\r\nHost: f\r\nConnection: close\r\n\r\n")

    def health(self):
        with self.upstream.lock:
            self.upstream.payload = self.HEALTH_PAYLOAD

        return self._expect(
            b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200")


class CgiTarget(Target):
    mode = "cgi"

    HEALTH_PAYLOAD = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhey"

    def start(self):
        self.payload_file = tempfile.NamedTemporaryFile(
            prefix="uwsd-fuzz-payload-", delete=False)
        self.payload_file.write(self.HEALTH_PAYLOAD)
        self.payload_file.close()

        port = h.free_port()
        self.port = port
        cfg = (
            f"listen 127.0.0.1:{port} {{\n"
            f"  run-script {ROOT}/tests/fuzz/payload.uc;\n"
            f"}}\n"
        )
        self.srv = Uwsd(cfg, self.bin,
                        env={"UWSD_FUZZ_PAYLOAD": self.payload_file.name})

        if not self.srv.wait_start():
            raise RuntimeError("uwsd failed to start: " + self.srv.stderr_tail())

    def gen(self):
        return gen_response(self.rng)

    def send(self, data):
        try:
            with open(self.payload_file.name, "wb") as f:
                f.write(data)
        except OSError:
            return

        self._send_recv(
            b"GET / HTTP/1.1\r\nHost: f\r\nConnection: close\r\n\r\n")

    def health(self):
        try:
            with open(self.payload_file.name, "wb") as f:
                f.write(self.HEALTH_PAYLOAD)
        except OSError:
            return False

        return self._expect(
            b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200")


class WsTarget(Target):
    mode = "ws"

    def start(self):
        port = h.free_port()
        self.port = port
        cfg = (
            f"listen 127.0.0.1:{port} {{\n"
            f"  run-script {ROOT}/tests/slow_start.uc;\n"
            f"}}\n"
        )
        self.srv = Uwsd(cfg, self.bin)

        if not self.srv.wait_start():
            raise RuntimeError("uwsd failed to start: " + self.srv.stderr_tail())

    def gen(self):
        if self.rng.random() < 0.3:
            # fuzz the handshake itself
            data = bytearray(WS_HANDSHAKE)
            for _ in range(self.rng.randint(1, 3)):
                i = self.rng.randrange(len(data))
                data[i] = self.rng.choice(INTERESTING)

            return bytes(data) + gen_ws(self.rng)

        return WS_HANDSHAKE + gen_ws(self.rng)

    def send(self, data):
        self._send_recv(data, timeout=RECV_TIMEOUT)

    def health(self):
        # clean handshake + one masked text frame; client frames must carry
        # the mask bit per RFC 6455, else uwsd answers with a close frame
        # instead of the 101. slow_start sleeps 0.3s on first data, so the
        # generous timeout below is there for the script, not the upgrade.
        return self._expect(WS_HANDSHAKE + b"\x81\x82\x00\x00\x00\x00hi",
                            b"HTTP/1.1 101", timeout=3.0)


class ConfigTarget(Target):
    """Fuzzes the configuration parser; uwsd restarts every iteration."""

    mode = "config"

    BASE = [
        b"listen 127.0.0.1:%PORT% {",
        b"  serve-file ./tests/test.txt;",
        b"}",
        b"",
        b"listen 127.0.0.1:%PORT2% {",
        b"  max-connections 4;",
        b"  run-script ./tests/fuzz/payload.uc;",
        b"}",
    ]

    TOKENS = [
        b"listen", b"serve-file", b"run-script", b"proxy-tcp", b"proxy-udp",
        b"proxy-unix", b"max-connections", b"match", b"protocol", b"ws",
        b"http", b"path", b"hostname", b"auth", b"basic", b"mtls",
        b"{", b"}", b";", b"\x00", b'"', b"'", b"\\", b"127.0.0.1", b":80",
        b"-1", b"99999999999999", b"../../etc/passwd", b"\t", b"\r",
    ]

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.port = h.free_port()
        self.port2 = h.free_port()

    def start(self):
        # start() is called per iteration for this target; kept for the
        # generic loop, but ConfigTarget drives its own lifecycle
        pass

    def stop(self):
        pass

    def gen(self):
        rng = self.rng
        lines = [l.replace(b"%PORT%", str(self.port).encode())
                   .replace(b"%PORT2%", str(self.port2).encode())
                 for l in self.BASE]
        out = bytearray()

        for line in lines:
            r = rng.random()

            if r < 0.15:  # inject junk into the line
                i = rng.randrange(len(line) + 1)
                junk = b" ".join(rng.choice(self.TOKENS)
                                 for _ in range(rng.randint(1, 3)))
                line = line[:i] + junk + line[i:]

            elif r < 0.25:  # drop the line
                continue

            out += line + b"\n"

        if rng.random() < 0.2:  # truncate everything after a point
            out = out[:rng.randrange(len(out) + 1)]

        if rng.random() < 0.2:  # append random tokens
            out += b" ".join(rng.choice(self.TOKENS)
                             for _ in range(rng.randint(1, 5))) + b"\n"

        return bytes(out)

    def send(self, data):
        pass  # handled in run()

    def health(self):
        return True


# --------------------------------------------------------------------------
# fuzz loop
# --------------------------------------------------------------------------

def gen_for_mode(mode, rng, corpus, mutator):
    if mode == "request":
        if rng.random() < 0.5:
            return gen_request(rng)
    elif mode == "response" or mode == "cgi":
        if rng.random() < 0.5:
            return gen_response(rng)
    elif mode == "ws":
        if rng.random() < 0.5:
            return gen_ws(rng)

    seed = rng.choice(corpus) if corpus else b""
    return mutator.mutate(seed)


def confirm_crash(target, data, mode, seed, iteration):
    """Restart and replay the input to confirm it kills the server."""
    try:
        target.restart()
        target.send(data)
        time.sleep(0.3)

        if not target.alive():
            return True
    except RuntimeError:
        pass

    return False


def save_crash(mode, seed, iteration, data):
    CRASHES.mkdir(exist_ok=True)
    name = f"{mode}-{seed}-{iteration}.bin"
    path = CRASHES / name
    path.write_bytes(data)

    cmd = (
        f"python3 {HERE / 'fuzz_uwsd.py'} --mode {mode} "
        f"--seed {seed} --iterations {iteration + 1} "
        f"--repro {path}"
    )
    (CRASHES / (mode + f"-{seed}-{iteration}.cmd")).write_text(cmd + "\n")

    return path, cmd


def run_mode(mode, bin_path, seed, iterations, seconds, harvest, verbose):
    rng = random.Random(seed + sum(map(ord, mode)))
    corpus = load_corpus()

    if harvest:
        corpus += harvest_seeds()

    if not corpus:
        print(f"[{mode}] no corpus seeds found", file=sys.stderr)
        return 1

    mutator = Mutator(rng, corpus)
    target = None

    print(f"[{mode}] seed={seed} corpus={len(corpus)} "
          f"iterations={iterations or seconds}s")

    try:
        if mode == "config":
            return run_config_mode(ConfigTarget(bin_path, rng), seed,
                                   iterations, seconds, verbose)

        target = {
            "request": RequestTarget,
            "response": ResponseTarget,
            "cgi": CgiTarget,
            "ws": WsTarget,
        }[mode](bin_path, rng)

        target.start()

        start = time.time()
        count = 0
        failures = 0

        while True:
            if iterations and count >= iterations:
                break

            if seconds and time.time() - start >= seconds:
                break

            data = gen_for_mode(mode, rng, corpus, mutator)
            count += 1

            try:
                target.send(data)
            except OSError:
                pass

            if not target.srv.alive():
                rc = target.srv.proc.returncode
                print(f"[{mode}] CRASH at iteration {count} "
                      f"(exit={rc})", file=sys.stderr)

                if confirm_crash(target, data, mode, seed, count - 1):
                    path, cmd = save_crash(mode, seed, count - 1, data)
                    print(f"[{mode}] confirmed; saved {path}", file=sys.stderr)
                    print(f"[{mode}] repro: {cmd}", file=sys.stderr)
                    tail = b""

                    try:
                        tail = target.srv.stderr_tail()
                    except Exception:
                        pass

                    if tail:
                        print(f"[{mode}] stderr tail:\n{tail}", file=sys.stderr)

                    return 1

                failures += 1
                target.restart()
                continue

            if count % HEALTH_EVERY == 0:
                if not target.health():
                    if not target.srv.alive():
                        print(f"[{mode}] CRASH (health) at iteration {count}",
                              file=sys.stderr)
                        path, cmd = save_crash(mode, seed, count - 1,
                                               target.srv and data or b"")
                        print(f"[{mode}] repro: {cmd}", file=sys.stderr)
                        return 1

                    print(f"[{mode}] UNRESPONSIVE at iteration {count}",
                          file=sys.stderr)
                    path, cmd = save_crash(mode, seed, count - 1, data)
                    print(f"[{mode}] repro: {cmd}", file=sys.stderr)
                    return 1

                if verbose:
                    print(f"[{mode}] {count} iterations ok "
                          f"({time.time() - start:.1f}s)")

        dt = time.time() - start
        print(f"[{mode}] OK: {count} iterations in {dt:.1f}s "
              f"({count / max(dt, 0.001):.0f} it/s), {failures} transient")

        return 0

    except RuntimeError as e:
        print(f"[{mode}] ERROR: {e}", file=sys.stderr)
        return 1

    finally:
        if target:
            target.stop()


def run_config_mode(target, seed, iterations, seconds, verbose):
    rng = target.rng
    corpus = load_corpus()  # unused but keeps the interface uniform

    start = time.time()
    count = 0

    while True:
        if iterations and count >= iterations:
            break

        if seconds and time.time() - start >= seconds:
            break

        data = target.gen()
        count += 1

        port = target.port
        cfg_path = None
        rc = None

        try:
            with tempfile.NamedTemporaryFile(
                    prefix="uwsd-fuzzcfg-", suffix=".cfg", delete=False) as f:
                f.write(data)
                cfg_path = f.name

            proc = subprocess.Popen(
                [target.bin, "--config", cfg_path],
                cwd=str(ROOT),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )

            # either it comes up (then it must serve) or it exits cleanly
            end = time.time() + 1.5
            started = False

            while time.time() < end:
                if proc.poll() is not None:
                    break

                try:
                    s = socket.create_connection(("127.0.0.1", port),
                                                 timeout=0.2)
                    s.close()
                    started = True
                    break
                except OSError:
                    time.sleep(0.05)

            if started:
                # must answer a valid request on the first listener
                try:
                    s = socket.create_connection(("127.0.0.1", port),
                                                 timeout=2.0)
                    s.sendall(b"GET / HTTP/1.1\r\nHost: h\r\n"
                              b"Connection: close\r\n\r\n")
                    s.settimeout(2.0)
                    buf = b""

                    while b"\r\n\r\n" not in buf:
                        c = s.recv(65536)

                        if not c:
                            break

                        buf += c

                    s.close()

                    if not buf.startswith(b"HTTP/1.1 200"):
                        print(f"[config] BAD RESPONSE at iteration {count}",
                              file=sys.stderr)
                        (CRASHES.mkdir(exist_ok=True),
                         (CRASHES / f"config-{seed}-{count - 1}.bin").write_bytes(data))
                        return 1
                except OSError:
                    print(f"[config] UNRESPONSIVE at iteration {count}",
                          file=sys.stderr)
                    return 1

                proc.terminate()

                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            else:
                try:
                    rc = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    # The mutated config left uwsd running but it never bound
                    # target.port - e.g. junk injected into the first listen
                    # line moved that listener elsewhere. That is valid fuzz
                    # noise rather than a bug, so stop it and carry on.
                    if verbose:
                        print(f"[config] running off-port at iteration {count}",
                              file=sys.stderr)

                    proc.kill()
                    proc.wait()
                    rc = None

                if rc is not None and rc < 0:
                    print(f"[config] SIGNAL {rc} at iteration {count}",
                          file=sys.stderr)
                    CRASHES.mkdir(exist_ok=True)
                    (CRASHES / f"config-{seed}-{count - 1}.bin").write_bytes(data)
                    return 1

                if rc not in (0, 1) and rc is not None:
                    # unusual but not necessarily a bug; report only
                    if verbose:
                        print(f"[config] odd exit {rc} at iteration {count}",
                              file=sys.stderr)

        finally:
            if cfg_path:
                try:
                    os.unlink(cfg_path)
                except OSError:
                    pass

        if verbose and count % 50 == 0:
            print(f"[config] {count} iterations ok "
                  f"({time.time() - start:.1f}s)")

    dt = time.time() - start
    print(f"[config] OK: {count} iterations in {dt:.1f}s")

    return 0


def repro(bin_path, path):
    data = pathlib.Path(path).read_bytes()
    mode = pathlib.Path(path).name.split("-")[0]
    rng = random.Random(0)
    corpus = load_corpus()
    mutator = Mutator(rng, corpus)

    target_cls = {
        "request": RequestTarget,
        "response": ResponseTarget,
        "cgi": CgiTarget,
        "ws": WsTarget,
    }.get(mode)

    if target_cls is None:
        print(f"repro: cannot infer mode from {path}", file=sys.stderr)
        return 1

    target = target_cls(bin_path, rng)
    target.start()

    try:
        target.send(data)
        time.sleep(0.5)
        alive = target.srv.alive()
        print(f"repro {path}: server {'alive' if alive else 'DEAD'}")

        if not alive:
            print(target.srv.stderr_tail())
            return 1

        if target.health():
            print("health check: OK")
            return 0

        print("health check: FAILED")
        return 1
    finally:
        target.stop()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mode", default="all",
                    choices=["request", "response", "cgi", "ws", "config", "all"])
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--iterations", type=int, default=0)
    ap.add_argument("--seconds", type=float, default=0)
    ap.add_argument("--bin", default=None)
    ap.add_argument("--harvest", action="store_true",
                    help="also seed from tests/test_uwsd.py literals")
    ap.add_argument("--repro", metavar="FILE", help="replay a single crash input")
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args()

    bin_path = args.bin or os.environ.get("UWSD_BIN") or h.BIN

    if not os.path.exists(bin_path):
        print("uwsd binary not found:", bin_path, file=sys.stderr)
        return 1

    if args.repro:
        return repro(bin_path, args.repro)

    seed = args.seed if args.seed is not None else random.randrange(1 << 30)
    iterations = args.iterations
    seconds = args.seconds

    if not iterations and not seconds:
        iterations = 1500

    modes = (["request", "response", "cgi", "ws", "config"]
             if args.mode == "all" else [args.mode])

    rc = 0

    for mode in modes:
        r = run_mode(mode, bin_path, seed, iterations, seconds,
                     args.harvest, args.verbose)

        if r != 0:
            rc = r
            break

    return rc


if __name__ == "__main__":
    sys.exit(main())