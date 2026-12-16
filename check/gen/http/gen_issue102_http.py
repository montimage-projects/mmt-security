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

print("ok")
