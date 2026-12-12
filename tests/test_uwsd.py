#!/usr/bin/env python3
"""Raw-HTTP test suite for uwsd.

Run all tests:
    python3 tests/test_uwsd.py [UWSD_BIN]

Run one test:
    python3 tests/test_uwsd.py --test "empty chunk size" [UWSD_BIN]
"""

import argparse
import os
import socket
import struct
import sys
import threading
import time

import uwsd_harness as h

free_port = h.free_port
wait_port = h.wait_port
Server = h.Server
read_response = h.read_response
raw_request = h.raw_request
file_server = h.file_server
proxy_server = h.proxy_server
MockUpstream = h.MockUpstream

# ------------------------- tests -------------------------

def _mock_respond_200(c):
    c.recv(4096)
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    c.close()


def test_empty_chunk_size():
    upstream = MockUpstream(_mock_respond_200)
    port = free_port()
    with Server(proxy_server(port, upstream.port), port):
        payload = (
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n"
        )
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        # Secure: reject the empty chunk size; do not forward it upstream
        # and do not produce a successful response.
        ok = closed and b"200" not in data and b"405" not in data
        upstream.close()
        return ok, data[:160], closed, timedout


def test_extension_only_chunk_size():
    upstream = MockUpstream(_mock_respond_200)
    port = free_port()
    with Server(proxy_server(port, upstream.port), port):
        payload = (
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
            b";foo\r\n"
        )
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = closed and b"200" not in data and b"405" not in data
        upstream.close()
        return ok, data[:160], closed, timedout


def test_bare_lf_request():
    port = free_port()
    with Server(file_server(port), port):
        payload = b"GET / HTTP/1.1\nHost: x\n\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = (b"400" in data or closed) and b"200" not in data
        return ok, data[:160], closed, timedout


def test_te_and_content_length():
    port = free_port()
    with Server(file_server(port), port):
        payload = (
            b"POST / HTTP/1.1\r\nHost: x\r\n"
            b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"
        )
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = b"400" in data and b"405" not in data
        return ok, data[:160], closed, timedout


def test_huge_chunk_size_pins():
    upstream = MockUpstream(lambda c: (time.sleep(5), c.close()))
    port = free_port()
    with Server(proxy_server(port, upstream.port), port):
        payload = (
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"FFFFFFFFFFFFFFFF\r\n"
        )
        data, closed, timedout = raw_request(port, payload, timeout=1.0)
        # Secure: reject/cap the chunk size promptly.
        ok = closed and b"405" not in data
        upstream.close()
        return ok, data[:160], closed, timedout


def test_negative_content_length():
    port = free_port()
    with Server(file_server(port), port):
        payload = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = b"400" in data and b"405" not in data
        return ok, data[:160], closed, timedout


def test_plus_content_length():
    port = free_port()
    with Server(file_server(port), port):
        payload = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: +0\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = b"400" in data and b"405" not in data
        return ok, data[:160], closed, timedout


def test_nul_header_name():
    port = free_port()
    with Server(file_server(port), port):
        payload = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length\x00X: 0\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = b"400" in data and b"405" not in data
        return ok, data[:160], closed, timedout


def test_space_header_name():
    port = free_port()
    with Server(file_server(port), port):
        payload = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length : 0\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = b"400" in data and b"405" not in data
        return ok, data[:160], closed, timedout


def test_nul_header_value():
    port = free_port()
    with Server(file_server(port), port):
        payload = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\x00evil\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = b"400" in data and b"405" not in data
        return ok, data[:160], closed, timedout


def test_header_count_cap():
    port = free_port()
    headers = b"".join(b"X-%d: a\r\n" % i for i in range(101))
    with Server(file_server(port), port):
        payload = b"GET / HTTP/1.1\r\nHost: x\r\n" + headers + b"\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = b"431" in data and b"200" not in data
        return ok, data[:160], closed, timedout


def test_header_bytes_cap():
    port = free_port()
    # > 16 KiB of headers but < 64 KiB total request head.
    headers = b"".join(b"X-%d: %s\r\n" % (i, b"a" * 200) for i in range(90))
    with Server(file_server(port), port):
        payload = b"GET / HTTP/1.1\r\nHost: x\r\n" + headers + b"\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.5)
        ok = b"431" in data and b"200" not in data
        return ok, data[:160], closed, timedout


def test_incomplete_body_released():
    upstream = MockUpstream(lambda c: (time.sleep(5), c.close()))
    port = free_port()
    with Server(proxy_server(port, upstream.port), port):
        payload = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=1.0, half_close=True)
        # Secure: peer EOF with outstanding body closes promptly.
        ok = closed and not timedout
        upstream.close()
        return ok, data[:160], closed, timedout


def test_zero_chunk_before_body():
    def handler(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
        time.sleep(1.0)
        c.sendall(b"hello")
        time.sleep(0.5)
        c.close()

    upstream = MockUpstream(handler)
    port = free_port()
    with Server(proxy_server(port, upstream.port), port):
        payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=3.0)
        # Secure: no terminal chunk before the body.
        body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
        first = body.split(b"\r\n", 1)[0] if body else b""
        ok = first != b"0" and body.count(b"0\r\n\r\n") == 1
        upstream.close()
        return ok, data[:400], closed, timedout


def test_1xx_interim_response():
    def handler(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        time.sleep(0.2)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello")
        c.close()

    upstream = MockUpstream(handler)
    port = free_port()
    with Server(proxy_server(port, upstream.port), port):
        payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=2.0)
        # Secure: skip 1xx and forward the final 200 response.
        ok = data.startswith(b"HTTP/1.1 200") and b"hello" in data
        upstream.close()
        return ok, data[:400], closed, timedout


def test_invalid_upstream_header():
    def handler(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n")
        c.close()

    upstream = MockUpstream(handler)
    port = free_port()
    with Server(proxy_server(port, upstream.port), port):
        payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        data, closed, timedout = raw_request(port, payload, timeout=2.0)
        # Secure: malformed upstream header -> 502.
        ok = b"502" in data
        upstream.close()
        return ok, data[:400], closed, timedout


def test_duplicate_cgi_headers():
    # Issue #16: a CGI emits duplicate hop-by-hop and custom headers plus a
    # chunked body. The duplicate-header append path in http_header_parse()
    # must merge the values correctly without overflowing the heap, the
    # hop-by-hop headers must be filtered, the chunked response must carry
    # exactly one terminal chunk, and the server must stay healthy.
    port = free_port()
    cfg = (
        f"listen :{port} {{\n"
        f"  run-script {h.ROOT}/tests/dup_headers.uc;\n"
        f"}}\n"
    )
    payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"

    with Server(cfg, port):
        data, closed, timedout = raw_request(port, payload, timeout=2.0)
        head = data.split(b"\r\n\r\n", 1)[0] if b"\r\n\r\n" in data else b""
        body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""

        ok = (
            data.startswith(b"HTTP/1.1 200")
            and data.count(b"X-Test: alpha, beta, gamma\r\n") == 1
            and b"Keep-Alive" not in head
            and body.count(b"0\r\n\r\n") == 1
            and b"hello from docker daemon" in body
            and b"more" in body
        )

        # The server must survive the corrupted-heap scenario and keep serving.
        if ok:
            data2, _, _ = raw_request(port, payload, timeout=2.0)
            ok = data2.startswith(b"HTTP/1.1 200")

        return ok, data[:400], closed, timedout


def test_connection_close_forwarding():
    # RFC 9112 9.6: a server that closes the connection must announce it with
    # "Connection: close". uwsd reconstructs upstream responses, so when the
    # upstream response is terminated by connection close (an explicit
    # "Connection: close"), an HTTP/1.1 client must be informed instead of the
    # connection just being dropped. A keep-alive upstream response must not
    # gain a spurious "Connection: close".
    payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"

    # (1) upstream sends an explicit "Connection: close"
    def close_handler(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        c.close()

    up1 = MockUpstream(close_handler)
    port1 = free_port()
    with Server(proxy_server(port1, up1.port), port1):
        data, closed, timedout = raw_request(port1, payload, timeout=2.0)
        head = data.split(b"\r\n\r\n", 1)[0] if b"\r\n\r\n" in data else b""
        ok = (
            data.startswith(b"HTTP/1.1 200")
            and b"Connection: close" in head
            and data.endswith(b"hello")
            and closed
        )
        up1.close()

    # (2) keep-alive upstream response must not gain "Connection: close"
    def keepalive_handler(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello")
        time.sleep(1.5)
        c.close()

    up2 = MockUpstream(keepalive_handler)
    port2 = free_port()
    with Server(proxy_server(port2, up2.port), port2):
        data2, closed2, timedout2 = raw_request(port2, payload, timeout=1.0)
        head2 = data2.split(b"\r\n\r\n", 1)[0] if b"\r\n\r\n" in data2 else b""
        ok = ok and (
            data2.startswith(b"HTTP/1.1 200")
            and b"Connection: close" not in head2
            and data2.endswith(b"hello")
        )
        up2.close()

    return ok, data[:400], closed, timedout


def test_pipelined_file_requests():
    # Several requests may be in flight on one connection at once. The bytes
    # of the follow-up requests must survive the buffer resets that happen
    # while the previous response is assembled and sent.
    port = free_port()
    n = 4
    payload = b"".join(
        b"GET /%d HTTP/1.1\r\nHost: x\r\n\r\n" % i if i < n - 1
        else b"GET /%d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % i
        for i in range(n)
    )

    body = h.TEXT_FILE.read_bytes()

    with Server(file_server(port), port):
        data, closed, timedout = raw_request(port, payload, timeout=3.0)
        ok = (
            data.count(b"HTTP/1.1 200") == n
            and data.count(body) == n
            and closed
        )
        return ok, data[:400], closed, timedout


def test_pipelined_proxy_requests():
    # Same as above for the proxy-tcp path, where the follow-up request is
    # stashed while the first response is still being forwarded.
    def handler(c):
        buf = b""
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
            c.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                b"Content-Type: text/plain\r\n\r\nhello"
            )

    upstream = MockUpstream(handler)
    port = free_port()
    payload = (
        b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nab"
        b"POST /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )

    with Server(proxy_server(port, upstream.port), port):
        data, closed, timedout = raw_request(port, payload, timeout=3.0)
        ok = (
            data.count(b"HTTP/1.1 200") == 2
            and data.count(b"hello") == 2
            and closed
        )
        upstream.close()
        return ok, data[:400], closed, timedout


def test_proxy_trailing_bytes_no_spin():
    # The upstream completes a response but leaves trailing bytes pending on
    # the connection. The downstream send loop must break out once the
    # response reaches BODY_CLOSE instead of spinning on the leftover bytes,
    # otherwise the busy loop starves the event loop and no further request
    # is ever served.
    def handler(c):
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = c.recv(4096)
            if not chunk:
                return
            buf += chunk

        head, _, rest = buf.partition(b"\r\n\r\n")
        clen = 0
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                clen = int(line.split(b":", 1)[1])

        while len(rest) < clen:
            chunk = c.recv(4096)
            if not chunk:
                return
            rest += chunk

        # a complete response, then trailing bytes beyond the message body
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOKXXXXX")

        try:
            while c.recv(4096):
                pass
        except OSError:
            pass

    upstream = MockUpstream(handler)
    port = free_port()

    with Server(proxy_server(port, upstream.port), port):
        # first request: uwsd forwards the response, then (without the fix)
        # wedges on the trailing bytes still pending upstream
        a = socket.create_connection(("127.0.0.1", port), timeout=3)
        a.sendall(b"GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        a.settimeout(2.0)
        d1 = b""
        try:
            while b"\r\n\r\nOK" not in d1:
                chunk = a.recv(4096)
                if not chunk:
                    break
                d1 += chunk
        except socket.timeout:
            pass

        # give uwsd a moment to (mis)process the trailing bytes
        time.sleep(0.3)

        # follow-up request: only served if uwsd is not stuck in the send loop
        b = socket.create_connection(("127.0.0.1", port), timeout=3)
        b.sendall(b"GET /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        b.settimeout(3.0)
        d2 = b""
        timedout = False
        try:
            while b"\r\n\r\n" not in d2:
                chunk = b.recv(4096)
                if not chunk:
                    break
                d2 += chunk
        except socket.timeout:
            timedout = True

        a.close()
        b.close()
        upstream.close()

        ok = (d1.startswith(b"HTTP/1.1 200") and b"OK" in d1
              and d2.startswith(b"HTTP/1.1 200") and not timedout)
        return ok, (d1[:60], d2[:60]), False, timedout


def test_pipelined_cgi_requests():
    # And for the CGI path, where the follow-up request is stashed while the
    # script worker produces the first response.
    port = free_port()
    cfg = (
        f"listen :{port} {{\n"
        f"  run-script {h.ROOT}/tests/dup_headers.uc;\n"
        f"}}\n"
    )
    payload = (
        b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
        b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n"
        b"GET /c HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )

    with Server(cfg, port):
        data, closed, timedout = raw_request(port, payload, timeout=5.0)
        ok = (
            data.count(b"HTTP/1.1 200") == 3
            and data.count(b"hello from docker daemon") == 3
            and closed
        )
        return ok, data[:400], closed, timedout


def test_reset_during_body():
    # A hard reset while uwsd waits for the remainder of a request body
    # must not double-free the client context: the recv error frees it
    # inside uwsd_io_recv(), and the caller must not touch it again.
    port = free_port()
    cfg = (
        f"listen :{port} {{\n"
        f"  run-script {h.ROOT}/tests/stress_echo.uc;\n"
        f"}}\n"
    )

    with Server(cfg, port):
        for _ in range(8):
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(
                b"POST /echo HTTP/1.1\r\nHost: x\r\n"
                b"Content-Length: 100\r\n\r\nshort")
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()

        # the server must survive and keep serving
        body = b"still alive"
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            s.sendall(echo_payload(body))
            data, closed, timedout = read_response(s, 3.0)
            ok = data.startswith(b"HTTP/1.1 200") and body in data
        finally:
            s.close()

        return ok, data[:160], closed, timedout


def echo_payload(body, close=False):
    head = (b"POST /echo HTTP/1.1\r\nHost: x\r\n"
            b"Content-Length: %d\r\n" % len(body))
    if close:
        head += b"Connection: close\r\n"
    return head + b"\r\n" + body


def test_connection_limit_delays_accept():
    port = free_port()
    cfg = (
        f"listen :{port} {{\n"
        f"  max-connections 1;\n"
        f"  serve-file ./tests/test.txt;\n"
        f"}}\n"
    )
    with Server(cfg, port):
        first = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        first.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        d1, c1, t1 = read_response(first, timeout=1.0)
        assert b"200" in d1, d1

        second = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        second.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        d2, c2, t2 = read_response(second, timeout=1.0)
        # At the limit the listener is paused; the second connection is not
        # accepted and therefore not immediately closed.
        delayed = (not c2) and (b"200" not in d2)

        first.close()
        time.sleep(0.2)
        d2b, c2b, t2b = read_response(second, timeout=2.0)
        promoted = b"200" in d2b

        second.close()
        return (delayed and promoted), (d2[:80], d2b[:80]), c2, t2


def test_source_active_cap_does_not_affect_plain_files():
    def handler(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        time.sleep(3.0)
        c.close()

    upstream = MockUpstream(handler)
    port = free_port()
    cfg = (
        f"listen :{port} {{\n"
        f"  max-source-active-connections 1;\n"
        f"  match-path /proxy {{\n"
        f"    proxy-tcp 127.0.0.1:{upstream.port};\n"
        f"  }}\n"
        f"  match-path /file {{\n"
        f"    serve-file ./tests/test.txt;\n"
        f"  }}\n"
        f"}}\n"
    )
    with Server(cfg, port):
        first = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        first.sendall(b"GET /proxy HTTP/1.1\r\nHost: x\r\n\r\n")
        d1, c1, t1 = read_response(first, timeout=1.0)
        assert b"200" in d1, d1

        second = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        second.sendall(b"GET /proxy HTTP/1.1\r\nHost: x\r\n\r\n")
        d2, c2, t2 = read_response(second, timeout=1.0)
        capped = b"429" in d2

        third = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        third.sendall(b"GET /file HTTP/1.1\r\nHost: x\r\n\r\n")
        d3, c3, t3 = read_response(third, timeout=1.0)
        plain_ok = b"200" in d3

        first.close()
        second.close()
        third.close()
        upstream.close()
        return (capped and plain_ok), (d2[:120], d3[:120]), c2, t2


def ws_open(port, timeout):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(
        b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
        b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )

    # byte wise, to not consume any frame following the reply headers
    reply = b""
    while not reply.endswith(b"\r\n\r\n"):
        c = s.recv(1)
        if not c:
            break
        reply += c

    if not reply.startswith(b"HTTP/1.1 101"):
        s.close()
        raise OSError("no upgrade: %r" % reply)

    return s


def ws_frame(payload):
    # text frame with an all zero mask, so the payload stays as it is
    if len(payload) < 126:
        head = bytes([0x81, 0x80 | len(payload)])
    else:
        head = bytes([0x81, 0xFE]) + len(payload).to_bytes(2, "big")

    return head + bytes(4) + payload


def ws_ping(port, timeout):
    try:
        with ws_open(port, timeout) as s:
            s.sendall(ws_frame(b"ping"))
            return s.recv(6, socket.MSG_WAITALL) == b"\x81\x04pong"
    except OSError:
        return False


def test_ws_script_write_stall():
    # Pipelined messages which draw large replies fill the socket between uwsd
    # and the script worker in both directions. All replies have to arrive and
    # the worker has to remain usable.
    port = free_port()
    cfg = (
        f"listen :{port} {{\n"
        f"  transfer-timeout 1000;\n"
        f"  run-script {h.ROOT}/tests/large_reply.uc;\n"
        f"}}\n"
    )
    flood = ws_frame(b"x" * 1000) * 256
    expect = 256 * (65536 + 10)

    def send(s):
        try:
            s.sendall(flood)
        except OSError:
            pass

    with Server(cfg, port):
        deadline = time.time() + 5
        while not ws_ping(port, 1.0):
            if time.time() > deadline:
                return False, "script worker did not start", False, True
            time.sleep(0.1)

        # whether the two sides collide depends on timing, so try a few times
        for attempt in range(3):
            with ws_open(port, 3.0) as s:
                sender = threading.Thread(target=send, args=(s,), daemon=True)
                sender.start()

                # read only once replies and further messages have backed up
                time.sleep(0.3)

                received = 0
                try:
                    while received < expect:
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        received += len(chunk)
                except OSError:
                    pass

                if received != expect:
                    detail = "flood %d: %d of %d bytes" % (attempt, received, expect)
                    return False, detail, False, True

                if not ws_ping(port, 4.0):
                    detail = "worker stuck after flood %d, %d bytes" % (attempt, received)
                    return False, detail, False, True

        return True, None, False, False


def test_ws_backlog_delivery():
    # A burst of messages which blocks the send to the worker must be delivered
    # completely, also when the client has nothing more to send. Where the send
    # blocks depends on socket buffer sizes, so try a range of burst lengths.
    port = free_port()
    cfg = f"listen :{port} {{\n  run-script {h.ROOT}/tests/slow_start.uc;\n}}\n"
    reply = b"\x81\x02ok"

    with Server(cfg, port):
        deadline = time.time() + 5
        while True:
            try:
                ws_open(port, 1.0).close()
                break
            except OSError:
                if time.time() > deadline:
                    return False, "script worker did not start", False, True
                time.sleep(0.1)

        for count in range(80, 161, 8):
            data = b""
            with ws_open(port, 2.0) as s:
                s.sendall(ws_frame(b"x" * 1000) * count)

                try:
                    while len(data) < len(reply) * count:
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    pass

            if data != reply * count:
                detail = "%d of %d messages answered" % (data.count(reply), count)
                return False, detail, False, True

        return True, None, False, False


def test_ws_large_messages():
    # Messages larger than the receive buffer are read in several steps, which
    # must continue even if the worker has nothing to answer in between.
    port = free_port()
    cfg = f"listen :{port} {{\n  run-script {h.ROOT}/tests/slow_start.uc;\n}}\n"
    reply = b"\x81\x02ok"

    with Server(cfg, port):
        deadline = time.time() + 5
        while True:
            try:
                ws_open(port, 1.0).close()
                break
            except OSError:
                if time.time() > deadline:
                    return False, "script worker did not start", False, True
                time.sleep(0.1)

        data = b""
        with ws_open(port, 2.0) as s:
            s.sendall(ws_frame(b"x" * 60000) * 5)

            try:
                while len(data) < len(reply) * 5:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass

        detail = "%d of 5 messages answered" % data.count(reply)
        return data == reply * 5, detail, False, True


def test_ws_script_hangup():
    # A hangup which arrives while more than one buffer of messages is unread
    # must still close the connection in the script worker.
    port = free_port()
    cfg = f"listen :{port} {{\n  run-script {h.ROOT}/tests/count_close.uc;\n}}\n"

    with Server(cfg, port):
        deadline = time.time() + 5
        while True:
            try:
                ws_open(port, 1.0).close()
                break
            except OSError:
                if time.time() > deadline:
                    return False, "script worker did not start", False, True
                time.sleep(0.1)

        with ws_open(port, 2.0) as s:
            s.sendall(ws_frame(b"x" * 1000) * 60)

        time.sleep(1.5)

        with ws_open(port, 2.0) as s:
            s.sendall(ws_frame(b"closed"))
            reply = s.recv(3, socket.MSG_WAITALL)

        return reply == b"\x81\x011", "reply %r" % reply, False, False


TESTS = {
    "empty chunk size": test_empty_chunk_size,
    "extension-only chunk size": test_extension_only_chunk_size,
    "bare LF request": test_bare_lf_request,
    "TE + Content-Length": test_te_and_content_length,
    "huge chunk size pins": test_huge_chunk_size_pins,
    "negative Content-Length": test_negative_content_length,
    "plus Content-Length": test_plus_content_length,
    "NUL header name": test_nul_header_name,
    "space header name": test_space_header_name,
    "NUL header value": test_nul_header_value,
    "header count cap": test_header_count_cap,
    "header bytes cap": test_header_bytes_cap,
    "incomplete body release": test_incomplete_body_released,
    "zero chunk before body": test_zero_chunk_before_body,
    "1xx interim response": test_1xx_interim_response,
    "invalid upstream header": test_invalid_upstream_header,
    "duplicate CGI headers": test_duplicate_cgi_headers,
    "connection close forwarding": test_connection_close_forwarding,
    "pipelined file requests": test_pipelined_file_requests,
    "pipelined proxy requests": test_pipelined_proxy_requests,
    "proxy trailing bytes": test_proxy_trailing_bytes_no_spin,
    "pipelined CGI requests": test_pipelined_cgi_requests,
    "reset during body": test_reset_during_body,
    "connection limit delays accept": test_connection_limit_delays_accept,
    "source active cap + plain files": test_source_active_cap_does_not_affect_plain_files,
    "ws script write stall": test_ws_script_write_stall,
    "ws backlog delivery": test_ws_backlog_delivery,
    "ws large messages": test_ws_large_messages,
    "ws script hangup": test_ws_script_hangup,
}


def run_test(name, fn):
    try:
        ok, detail, closed, timedout = fn()
    except Exception as e:
        print(f"FAIL {name}: exception: {e}")
        return False

    if ok:
        print(f"PASS {name}")
        return True

    print(f"FAIL {name}: {detail!r} closed={closed} timedout={timedout}")
    return False


def main():
    parser = argparse.ArgumentParser(description="Run uwsd raw-HTTP tests")
    parser.add_argument("--test", choices=sorted(TESTS))
    parser.add_argument("bin", nargs="?")
    args = parser.parse_args()

    if args.bin:
        h.BIN = args.bin

    if not os.path.exists(h.BIN):
        print("uwsd binary not found:", h.BIN)
        return 1

    if args.test:
        return 0 if run_test(args.test, TESTS[args.test]) else 1

    failed = 0
    for name, fn in TESTS.items():
        if not run_test(name, fn):
            failed += 1
    print(f"\n{failed} failed, {len(TESTS) - failed} passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
