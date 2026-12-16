"""Crafted HTTP/1.x lab traces for rules 249 and 250 (issue 102).

Usage: python3 gen_issue102_http.py OUTDIR

Every capture is deterministic synthetic traffic on TEST-NET addresses with a
fixed T0; no bytes come from a real capture. Each case is commented with what
the rule must do.

Rule 249 (auth brute force, defaults: burst 20 failures/60 s, low-and-slow
30/600 s, paths /api/session,/login):
- 249.http_auth_brute_force.burst.attack.pcap: 22 login attempts answered 401
  in about 22 s: the burst threshold fires once.
- 249.http_auth_brute_force.slow.attack.pcap: 32 attempts answered 403, one
  every 20 s: the 60 s burst window never sees more than 4, the 600 s window
  collects 31 and fires once.
- 249.http_auth_brute_force.benign.pcap: 15 failures on an auth path, plus 401s
  on a non-auth path and normal 200s: below every threshold, silent.
- 249.http_auth_brute_force.pipelined.attack.pcap: one connection pipelining 22
  auth-path and 22 non-auth requests, all answered 401; the in-order join
  counts only the 22 matched ones and fires once.
- 249.http_auth_brute_force.overlap.benign.pcap: three real 401 responses with
  an overlap-extending retransmission and a retransmitted tail, four requests
  outstanding, burst limit lowered to 4: correct sequence tracking stays silent
  where the old double-count reached the limit.
- 249.http_auth_brute_force.interim.attack.pcap: three pipelined auth requests
  answered 100 Continue then 401/204/401, burst limit lowered to 2: the 1xx is
  non-final and the 204 bodyless, so exactly two failures count and it fires once.
- 249.http_auth_brute_force.direction.attack.pcap: a POST body segment beginning
  with "HTTP/" followed by another auth request, burst limit lowered to 2:
  direction by the established 4-tuple queues both requests and two 401s fire once.

Rule 250 (large download, defaults: single API body > 262144, cumulative >
1048576 bytes/60 s, API prefix /api/):
- 250.http_large_download.single.attack.pcap: one /api/export response of
  263000 bytes in ~188 segments, one of them retransmitted: the single-response
  threshold fires once; the retransmission does not count twice.
- 250.http_large_download.cumulative.attack.pcap: five responses (one
  close-delimited without Content-Length, one with a retransmitted segment)
  totaling 9500 body bytes; runs with MMT_SEC_HTTP_DL_CUM_LIMIT=8192 so the
  capture stays small while exercising the configurable limit. The body limit
  stays at its default, so only the cumulative signal fires.
- 250.http_large_download.benign.pcap: four small downloads totaling about
  2400 bytes: silent.
- 250.http_large_download.overlap.benign.pcap: one close-delimited /api/
  response of 110 bytes with an overlap-extending retransmission and a
  retransmitted tail, body limit lowered to 120: correct sequence tracking
  stays silent where the old double-count reached 130.
- 250.http_large_download.interim.attack.pcap: pipelined non-API then /api/
  requests, the first answered 100 Continue before its small final response,
  body limit lowered to 100: the later 120-byte API response is still matched
  and fires once.
- 250.http_large_download.direction.attack.pcap: a POST body segment beginning
  with "HTTP/" followed by an /api/ request, body limit lowered to 100:
  direction by the established 4-tuple queues both requests and the 120-byte
  response fires once.
- 249.http_auth_brute_force.chunked.attack.pcap: two auth requests answered 401
  with Transfer-Encoding: chunked, the chunking split across TCP segments,
  burst limit lowered to 2: the decoder keeps the second response aligned and
  the rule fires once. Without chunked decoding the first response would be
  close-delimited and swallow the second.
- 249.http_auth_brute_force.head.attack.pcap: HEAD then POST on an auth path,
  the HEAD response carrying Content-Length but no body, both answered 401 with
  the burst limit lowered to 2: staying aligned through the bodyless HEAD
  response lets exactly two failures count and the rule fires once.
- 250.http_large_download.head.benign.pcap: HEAD on an API path answered 200
  with Content-Length above the (lowered) single-response limit but no body,
  then a small GET response: silent, and still aligned for the next message.
- 250.http_large_download.chunked.benign.pcap: a chunked /api/ response whose
  decoded body stays under the lowered limit while its raw chunk framing would
  cross it: only decoded body bytes count, silent.
- 250.http_large_download.chunked.attack.pcap: a chunked /api/ response whose
  decoded body crosses the lowered limit, split across TCP segments and
  followed by another response: the rule fires once and the terminal chunk
  leaves the stream aligned for the next message.

Combined regressions of both rules (expectations are empty):
- 249_250.http_malformed_cl.benign.pcap: three queued /api/session requests; a
  valid small 401 (one counted failure), then a 200 carrying the conflicting
  Content-Length "5, 7" followed by bytes shaped like a further large 401
  response to the third request. Strict Content-Length validation fails
  closed so neither rule alerts; the old numeric-prefix parser skipped 5
  bytes, parsed the forged response and reached both lowered thresholds.
- 249_250.http_upgrade.benign.pcap: an /api/session Upgrade request answered
  101 Switching Protocols, then upgraded-protocol bytes shaped like a large
  401 response. The 101 is final for HTTP framing and the tunnel keeps the
  forged bytes opaque, so neither rule alerts; the old interim-1xx handling
  parsed the forged response and alerted on both rules.
"""
import sys
from tcplib import Capture, CLIENT_MAC, SERVER_MAC
from scapy.all import Ether, IP, TCP, Raw

CLI, SRV = "192.0.2.20", "198.51.100.10"


def req(path="/", host="lab.example", method=b"GET"):
    return (method + b" " + path.encode() + b" HTTP/1.1\r\nHost: " + host.encode() +
            b"\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n")


def resp(body=b"hello", status=b"HTTP/1.1 200 OK", headers=b"Content-Length: %d\r\n"):
    out = status + b"\r\nServer: nginx\r\n"
    if headers:
        out += headers % len(body) if b"%d" in headers else headers
    return out + b"\r\n" + body


def offset_session(c, cli, srv, sport, dport, events):
    """A session whose payload events are (direction, sequence offset, bytes).

    Direction is 'c' or 's'; offsets are relative to the initial data sequence
    numbers 1000 (client) and 5000 (server). Unlike Capture.session(), events
    may overlap or go backwards, which is what a captured overlap-extending
    retransmission looks like. ACK numbers use the highest end seen so far.
    """
    cseq, sseq = 1000, 5000
    cend, send = cseq, sseq
    e_c = Ether(src=CLIENT_MAC, dst=SERVER_MAC)
    e_s = Ether(src=SERVER_MAC, dst=CLIENT_MAC)
    ip_c = IP(src=cli, dst=srv, ttl=64)
    ip_s = IP(src=srv, dst=cli, ttl=64)
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="S", seq=cseq - 1))
    c._add(e_s / ip_s / TCP(sport=dport, dport=sport, flags="SA", seq=sseq - 1, ack=cseq))
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="A", seq=cseq, ack=sseq))
    for direction, off, data in events:
        if direction == "c":
            seq = cseq + off
            c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=send) / Raw(data))
            cend = max(cend, seq + len(data))
            c._add(e_s / ip_s / TCP(sport=dport, dport=sport, flags="A", seq=send, ack=cend))
        else:
            seq = sseq + off
            c._add(e_s / ip_s / TCP(sport=dport, dport=sport, flags="PA", seq=seq, ack=cend) / Raw(data))
            send = max(send, seq + len(data))
            c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="A", seq=cseq, ack=send))
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="FA", seq=cend, ack=send))
    c._add(e_s / ip_s / TCP(sport=dport, dport=sport, flags="FA", seq=send, ack=cend + 1))
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="A", seq=cend + 1, ack=send + 1))
    c.t += 0.1


def post_without_body(path, body_len, host="lab.example"):
    return (b"POST " + path.encode() + b" HTTP/1.1\r\nHost: " + host.encode() +
            b"\r\nUser-Agent: curl/8.5.0\r\nContent-Length: %d\r\n\r\n" % body_len)


def big_session(c, cli, srv, sport, dport, request, status, cl, body, mss=1400, dup_chunk=None):
    """A session whose server sends `body` in mss-sized segments; the chunk at
    zero-based index `dup_chunk` is sent twice (retransmission)."""
    cseq, sseq = 1000, 5000
    e_c = Ether(src=CLIENT_MAC, dst=SERVER_MAC)
    e_s = Ether(src=SERVER_MAC, dst=CLIENT_MAC)
    ip_c = IP(src=cli, dst=srv, ttl=64)
    ip_s = IP(src=srv, dst=cli, ttl=64)
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="S", seq=cseq - 1))
    c._add(e_s / ip_s / TCP(sport=dport, dport=sport, flags="SA", seq=sseq - 1, ack=cseq))
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="A", seq=cseq, ack=sseq))
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="PA", seq=cseq, ack=sseq) / Raw(request))
    cseq += len(request)
    c._add(e_s / ip_s / TCP(sport=dport, dport=sport, flags="A", seq=sseq, ack=cseq))
    head = status + b"\r\nServer: nginx\r\n"
    if cl is not None:
        head += b"Content-Length: %d\r\n" % len(body)
    head += b"\r\n"
    data = head + body
    chunks = [data[i:i + mss] for i in range(0, len(data), mss)]
    for i, ch in enumerate(chunks):
        for _ in range(2 if i == dup_chunk else 1):
            c._add(e_s / ip_s / TCP(sport=dport, dport=sport, flags="PA", seq=sseq, ack=cseq) / Raw(ch))
        sseq += len(ch)
        c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="A", seq=cseq, ack=sseq))
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="FA", seq=cseq, ack=sseq))
    c._add(e_s / ip_s / TCP(sport=dport, dport=sport, flags="FA", seq=sseq, ack=cseq + 1))
    c._add(e_c / ip_c / TCP(sport=sport, dport=dport, flags="A", seq=cseq + 1, ack=sseq + 1))
    c.t += 0.1


# ------------------------------------------------------------- 249 burst
c = Capture(1701000000.0)
for i in range(22):
    c.session(CLI, SRV, 44000 + i, 80,
              [("c", req("/api/session")), ("s", resp(status=b"HTTP/1.1 401 Unauthorized"))])
c.write(sys.argv[1] + "/249.http_auth_brute_force.burst.attack.pcap")

# ------------------------------------------------------------- 249 slow
c = Capture(1701100000.0)
for i in range(32):
    c.session(CLI, SRV, 45000 + i, 80,
              [("c", req("/login")), ("s", resp(status=b"HTTP/1.1 403 Forbidden"))])
    c.t += 19.9  # one attempt every ~20 s: 31 inside the first 600 s window
c.write(sys.argv[1] + "/249.http_auth_brute_force.slow.attack.pcap")

# ------------------------------------------------------------- 249 benign
c = Capture(1701200000.0)
for i in range(15):
    c.session(CLI, SRV, 46000 + i, 80,
              [("c", req("/api/session")), ("s", resp(status=b"HTTP/1.1 401 Unauthorized"))])
# 401s on a path that is not configured, and normal traffic: never counted
for i in range(8):
    c.session(CLI, SRV, 46020 + i, 80,
              [("c", req("/internal/private")), ("s", resp(status=b"HTTP/1.1 401 Unauthorized"))])
for i in range(4):
    c.session(CLI, SRV, 46030 + i, 80,
              [("c", req("/index.html")), ("s", resp())])
c.write(sys.argv[1] + "/249.http_auth_brute_force.benign.pcap")

# ------------------------------------------------------------- 249 pipelined
# 44 pipelined requests alternating auth and non-auth paths (8 messages per
# segment, at the rule's per-segment bound); every response is a 401, so only
# the 22 responses matched to auth paths may count.
c = Capture(1701300000.0)
exchanges = []
requests, responses = [], []
for i in range(44):
    auth = i % 2 == 0
    requests.append(req("/api/session" if auth else "/assets/site.css"))
    responses.append(resp(status=b"HTTP/1.1 401 Unauthorized"))
# groups of 8 pipelined messages per segment, requests then their responses,
# so at most 8 requests are outstanding at once (the rule's FIFO holds 16)
for off in range(0, 44, 8):
    exchanges.append(("c", b"".join(requests[off:off + 8])))
    exchanges.append(("s", b"".join(responses[off:off + 8])))
c.session(CLI, SRV, 47000, 80, exchanges)
c.write(sys.argv[1] + "/249.http_auth_brute_force.pipelined.attack.pcap")

# ------------------------------------------------------------- 249 overlap retransmission
# Runs with MMT_SEC_HTTP_AUTH_BURST_LIMIT=4. Four pipelined auth requests are
# outstanding while the server stream carries three 401 responses. The second
# server segment overlaps one response and extends with the next one; the last
# segment retransmits that tail. Correct sequence tracking counts 3 failures
# (silent); the old post-skip end update parsed the tail again, matched the
# fourth queued request, counted a fourth failure and alerted.
c = Capture(1701301000.0)
rs = [resp(status=b"HTTP/1.1 401 Unauthorized") for _ in range(3)]
rlen = len(rs[0])
if len(rs[1]) != rlen or len(rs[2]) != rlen:
    raise ValueError("overlap regression needs equal-length responses")
offset_session(c, CLI, SRV, 47010, 80, [
    ("c", 0, b"".join(req("/login") for _ in range(4))),
    ("s", 0, rs[0] + rs[1]),
    ("s", rlen, rs[1] + rs[2]),
    ("s", 2 * rlen, rs[2]),
])
c.write(sys.argv[1] + "/249.http_auth_brute_force.overlap.benign.pcap")

# ------------------------------------------------------------- 249 interim/no-body responses
# Runs with MMT_SEC_HTTP_AUTH_BURST_LIMIT=2. Three pipelined auth requests get
# 100 Continue, then their final 401/204/401 responses. The 100 is neither a
# final response nor close-delimited, and the 204 has no body, so exactly two
# failures count and the rule fires once.
c = Capture(1701302000.0)
r100 = b"HTTP/1.1 100 Continue\r\nServer: nginx\r\n\r\n"
r401 = resp(status=b"HTTP/1.1 401 Unauthorized")
r204 = resp(body=b"", status=b"HTTP/1.1 204 No Content", headers=b"")
c.session(CLI, SRV, 47020, 80, [
    ("c", b"".join(req("/login") for _ in range(3))),
    ("s", r100 + r401 + r204 + r401),
])
c.write(sys.argv[1] + "/249.http_auth_brute_force.interim.attack.pcap")

# ------------------------------------------------------------- 249 direction by 4-tuple
# Runs with MMT_SEC_HTTP_AUTH_BURST_LIMIT=2. A POST body segment starts with
# the bytes "HTTP/". It is nevertheless client data: the fixed parser consumes
# it, parses the following GET and joins both 401s. Choosing direction by the
# payload prefix dropped the body segment and swallowed the GET as leftover
# POST body, so only one request was queued and no alert fired.
c = Capture(1701303000.0)
dir_body = b"HTTP/1.1 body bytes"
c.session(CLI, SRV, 47030, 80, [
    ("c", post_without_body("/login", len(dir_body))),
    ("c", dir_body),
    ("c", req("/login")),
    ("s", r401 + r401),
])
c.write(sys.argv[1] + "/249.http_auth_brute_force.direction.attack.pcap")

# ------------------------------------------------------------- 250 single
# 263000 bytes, above the default 262144, in ~188 segments; chunk 20 is sent
# twice so the retransmission is captured.
c = Capture(1701400000.0)
big_session(c, CLI, SRV, 48000, 80, req("/api/export?table=users"),
            b"HTTP/1.1 200 OK", True, b"A" * 263000, mss=1400, dup_chunk=20)
c.write(sys.argv[1] + "/250.http_large_download.single.attack.pcap")

# ------------------------------------------------------------- 250 cumulative
# Needs MMT_SEC_HTTP_DL_CUM_LIMIT=8192 (check/pcap/*.env): 4 x 2000 bytes with
# Content-Length, one retransmitted segment, then one 1500-byte response
# without Content-Length (delimited by the close): 9500 counted bytes.
c = Capture(1701500000.0)
for i in range(4):
    big_session(c, CLI, SRV, 49000 + i, 80, req("/dl/file%d.bin" % i),
                b"HTTP/1.1 200 OK", True, b"B" * 2000, mss=1400, dup_chunk=1 if i == 1 else None)
    c.t += 8.0  # ~8 s between downloads: all five inside one 60 s window
big_session(c, CLI, SRV, 49010, 80, req("/dl/stream"),
            b"HTTP/1.1 200 OK", None, b"C" * 1500, mss=1400)
c.write(sys.argv[1] + "/250.http_large_download.cumulative.attack.pcap")

# ------------------------------------------------------------- 250 benign
c = Capture(1701600000.0)
for i in range(4):
    c.session(CLI, SRV, 49100 + i, 80,
              [("c", req("/dl/readme%d.txt" % i)), ("s", resp(b"x" * (300 + i * 100)))])
c.write(sys.argv[1] + "/250.http_large_download.benign.pcap")

# ------------------------------------------------------------- 250 overlap retransmission
# Runs with MMT_SEC_HTTP_DL_BODY_LIMIT=120. One close-delimited /api/ response
# really carries 110 body bytes: 40, then 30 new bytes in an overlap-extending
# retransmission (20 bytes overlap), then 40. The extra segment retransmits
# the 20-byte tail. Correct tracking counts 110 bytes (silent); the old
# post-skip end update counted that tail again and reached 130, a false alert.
c = Capture(1701601000.0)
head = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"
stream = head + b"O" * 110
h = len(head)
offset_session(c, CLI, SRV, 49110, 80, [
    ("c", 0, req("/api/export-small")),
    ("s", 0, stream[:h + 40]),
    ("s", h + 20, stream[h + 20:h + 70]),
    ("s", h + 50, stream[h + 50:h + 70]),
    ("s", h + 70, stream[h + 70:]),
])
c.write(sys.argv[1] + "/250.http_large_download.overlap.benign.pcap")

# ------------------------------------------------------------- 250 interim response
# Runs with MMT_SEC_HTTP_DL_BODY_LIMIT=100. Two pipelined requests are first
# non-API then /api/. The first response starts with a bodyless 100 Continue
# without Content-Length. Its final small response must still pop the non-API
# request, leaving the /api/ request for the 120-byte final response, which
# alerts once. Treating the 100 as a close-delimited final response swallowed
# the rest of the connection and hid the large response.
c = Capture(1701602000.0)
r100 = b"HTTP/1.1 100 Continue\r\nServer: nginx\r\n\r\n"
c.session(CLI, SRV, 49120, 80, [
    ("c", req("/dl/file.bin") + req("/api/export")),
    ("s", r100 + resp(b"ok")),
    ("s", resp(b"I" * 120)),
])
c.write(sys.argv[1] + "/250.http_large_download.interim.attack.pcap")

# ------------------------------------------------------------- 250 direction by 4-tuple
# Runs with MMT_SEC_HTTP_DL_BODY_LIMIT=100. The POST body starts with the
# bytes "HTTP/" but is client data. The fixed parser consumes it, queues the
# following /api/ GET and alerts on its 120-byte response. Payload-prefix
# direction dropped the body segment, swallowed the GET as leftover POST body
# and left only the non-API POST in the FIFO, so the large response did not
# match the API-path rule.
c = Capture(1701603000.0)
dir_body = b"HTTP/1.1 body bytes"
c.session(CLI, SRV, 49130, 80, [
    ("c", post_without_body("/dl/upload", len(dir_body))),
    ("c", dir_body),
    ("c", req("/api/export")),
    ("s", resp(b"ok") + resp(b"D" * 120)),
])
c.write(sys.argv[1] + "/250.http_large_download.direction.attack.pcap")

# ------------------------------------------------------------- 249 chunked keep-alive
# Runs with MMT_SEC_HTTP_AUTH_BURST_LIMIT=2. Two /login requests each get a
# 401 whose body is chunked; the chunks are segmented mid-size-line and
# mid-data. Treating a chunked response as close-delimited swallows the second
# response as body; the chunked decoder joins both and fires once.
c = Capture(1701304000.0)
r401c_head = (b"HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\n"
              b"Transfer-Encoding: chunked\r\n\r\n")
r401c_body = b"5\r\nhello\r\n3;ext=x\r\nabc\r\n0\r\n\r\n"
r401c = r401c_head + r401c_body
c.session(CLI, SRV, 47040, 80, [
    ("c", req("/login")),
    ("s", r401c[:len(r401c_head) + 1]),  # stops inside the first size line
    ("s", r401c[len(r401c_head) + 1:-7]),  # ends inside the last chunk data
    ("s", r401c[-7:]),                   # chunk CRLF, zero chunk, blank line
    ("c", req("/login")),
    ("s", r401c),
])
c.write(sys.argv[1] + "/249.http_auth_brute_force.chunked.attack.pcap")

# ------------------------------------------------------------- 249 HEAD response
# Runs with MMT_SEC_HTTP_AUTH_BURST_LIMIT=2. A HEAD on /login gets a 401 with
# Content-Length: 512 but, per RFC, no body; a POST /login gets a small 401.
# Counting the HEAD Content-Length as body desynchronizes the stream and hides
# the second failure; bodyless HEAD framing counts both and fires once.
c = Capture(1701305000.0)
r401_head = (b"HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\n"
             b"Content-Length: 512\r\n\r\n")
c.session(CLI, SRV, 47050, 80, [
    ("c", req("/login", method=b"HEAD")),
    ("s", r401_head),
    ("c", post_without_body("/login", 5) + b"old=1"),
    ("s", r401),
])
c.write(sys.argv[1] + "/249.http_auth_brute_force.head.attack.pcap")

# ------------------------------------------------------------- 250 HEAD on API path
# Runs with MMT_SEC_HTTP_DL_BODY_LIMIT=100. A HEAD on /api/meta answers 200
# with Content-Length: 4096 and no body; a following GET on /api/name answers
# with 20 body bytes. A HEAD response never carries a body, so nothing may be
# counted; consuming 4096 bytes would count the GET exchange as body and
# falsely alert.
c = Capture(1701604000.0)
r200_head = (b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
             b"Content-Length: 4096\r\n\r\n")
c.session(CLI, SRV, 49140, 80, [
    ("c", req("/api/meta", method=b"HEAD")),
    ("s", r200_head),
    ("c", req("/api/name")),
    ("s", resp(b"n" * 20)),
])
c.write(sys.argv[1] + "/250.http_large_download.head.benign.pcap")

# ------------------------------------------------------------- 250 chunked under the limit
# Runs with MMT_SEC_HTTP_DL_BODY_LIMIT=100. Three 30-byte chunks (90 decoded
# body bytes) plus framing and a trailer, about 120 wire bytes after the
# headers: counting the raw chunked stream would cross the limit, counting
# only decoded body bytes must not.
c = Capture(1701605000.0)
ck_body = (b"1e\r\n" + b"a" * 30 + b"\r\n"
           b"1e;lab=1\r\n" + b"b" * 30 + b"\r\n"
           b"1E\r\n" + b"c" * 30 + b"\r\n"
           b"0\r\nX-Lab: ok\r\n\r\n")
r200_ck = (b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
           b"Transfer-Encoding: CHUNKED\r\n\r\n" + ck_body)
assert len(ck_body) > 100
c.session(CLI, SRV, 49150, 80, [
    ("c", req("/api/report")),
    ("s", r200_ck),
])
c.write(sys.argv[1] + "/250.http_large_download.chunked.benign.pcap")

# ------------------------------------------------------------- 250 chunked over the limit
# Runs with MMT_SEC_HTTP_DL_BODY_LIMIT=100. Four 30-byte chunks (120 decoded
# body bytes) segmented mid-size-line and mid-data, followed by a second small
# exchange: the rule fires once on the decoded total, and the terminal chunk
# resynchronizes the stream so the last response is parsed, not swallowed.
c = Capture(1701606000.0)
ck_big = (b"1e\r\n" + b"a" * 30 + b"\r\n"
          b"1e\r\n" + b"b" * 30 + b"\r\n"
          b"1e\r\n" + b"c" * 30 + b"\r\n"
          b"1e\r\n" + b"d" * 30 + b"\r\n"
          b"0\r\n\r\n")
r200_ck_big = (b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
               b"Transfer-Encoding: chunked\r\n\r\n" + ck_big)
hdr_len = len(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nTransfer-Encoding: chunked\r\n\r\n")
c.session(CLI, SRV, 49160, 80, [
    ("c", req("/api/dump") + req("/api/name")),
    ("s", r200_ck_big[:hdr_len + 2]),          # inside the first size line
    ("s", r200_ck_big[hdr_len + 2:hdr_len + 60]),  # inside the first chunk data
    ("s", r200_ck_big[hdr_len + 60:]),
    ("s", resp(b"n" * 20)),
])
c.write(sys.argv[1] + "/250.http_large_download.chunked.attack.pcap")

# ------------------------------------------------------------- 249+250 malformed Content-Length
# Runs with MMT_SEC_HTTP_AUTH_BURST_LIMIT=2 and MMT_SEC_HTTP_DL_BODY_LIMIT=100
# (check/pcap/249_250.http_malformed_cl.benign.env: both variables on one line so
# each is exported to the standalone).
# Three /api/session requests are queued (the path matches both default
# lists). The first valid 401 counts one failure, below the burst limit.
# The second response is a 200 whose "Content-Length: 5, 7" carries two
# conflicting decimals, followed by 5 junk bytes and bytes shaped like a
# further large 401 response to the third queued request. Strict validation
# of every Content-Length token fails the direction closed, so the forged
# response is never parsed and neither rule alerts; the old numeric-prefix
# parser read CL=5, skipped the 5 junk bytes, then parsed the forged 401,
# reaching both lowered thresholds. Expected CSV: empty.
c = Capture(1701306000.0)
mal_head = (b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
            b"Content-Length: 5, 7\r\n\r\n")
forged401 = resp(b"F" * 200, status=b"HTTP/1.1 401 Unauthorized")
c.session(CLI, SRV, 47060, 80, [
    ("c", req("/api/session") + req("/api/session") + req("/api/session")),
    ("s", resp(b"tiny!", status=b"HTTP/1.1 401 Unauthorized")
     + mal_head + b"JUNK!" + forged401),
])
c.write(sys.argv[1] + "/249_250.http_malformed_cl.benign.pcap")

# ------------------------------------------------------------- 249+250 upgrade tunnel
# Runs with MMT_SEC_HTTP_AUTH_BURST_LIMIT=1 and MMT_SEC_HTTP_DL_BODY_LIMIT=100
# (check/pcap/249_250.http_upgrade.benign.env). An /api/session Upgrade
# request is answered 101 Switching Protocols, then the connection carries
# upgraded-protocol bytes deliberately shaped like a large 401 response.
# The 101 is final for HTTP framing: it pops the queued request and turns
# both directions into an opaque tunnel, so the forged bytes are never
# parsed as HTTP and neither rule alerts; the old interim-1xx handling left
# the request queued and parsed the forged 401, reaching both lowered
# thresholds. Expected CSV: empty.
c = Capture(1701307000.0)
up_req = (b"GET /api/session HTTP/1.1\r\nHost: lab.example\r\n"
          b"User-Agent: curl/8.5.0\r\nAccept: */*\r\n"
          b"Connection: upgrade\r\nUpgrade: labtunnel\r\n\r\n")
r101 = (b"HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\n"
        b"Connection: Upgrade\r\nUpgrade: labtunnel\r\n\r\n")
c.session(CLI, SRV, 47070, 80, [
    ("c", up_req),
    ("s", r101 + forged401),
])
c.write(sys.argv[1] + "/249_250.http_upgrade.benign.pcap")

print("ok")
