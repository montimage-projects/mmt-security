#!/usr/bin/env python3
"""Generate the deterministic synthetic lab pcaps of issue 102, rule 248
(slow TCP port scan of one host).

Usage: python3 check/gen/issue102_scan_pcaps.py OUTPUT_DIR   (needs scapy)

The captures are small protocol-shape fixtures, not frames copied from a
capture dataset. TEST-NET addresses only.

- 248.tcp_slow_port_scan.syn.attack.pcap: one IPv4 source sends SYN-only probes
  to 14 distinct ports of one host in about 36 s (above the default 10
  ports/60 s), with one retransmitted SYN that must not count twice.
- 248.tcp_slow_port_scan.connect.attack.pcap: the same 14 ports reached by full
  connections (handshake, then close).
- 248.tcp_slow_port_scan.benign.pcap: 8 distinct ports of one host in 60 s,
  plus a normal session with payload and a retransmitted SYN.
"""
import sys
from pathlib import Path

from scapy.all import Ether, IP, Raw, TCP, wrpcap

T0 = 1798400000.0
ATT_MAC = "02:00:00:00:00:a1"
VIC_MAC = "02:00:00:00:00:b1"

SCAN = "198.51.100.60"
VICTIM = "192.0.2.100"
PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 3306]


def stamp(pkt, t):
    pkt.time = round(T0 + t, 6)
    return pkt


def tcp_pkt(t, src, dst, sport, dport, flags, seq=1000, ack=0, payload=None):
    p = Ether(src=ATT_MAC, dst=VIC_MAC) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    if payload is not None:
        p = p / Raw(payload)
    return stamp(p, t)


def write(out, name, packets):
    packets.sort(key=lambda p: p.time)
    wrpcap(str(out / name), packets)
    print(name, len(packets))


def syn_only_rows(out):
    packets = []
    for i, port in enumerate(PORTS):
        packets.append(tcp_pkt(i * 2.77, SCAN, VICTIM, 50000 + i, port, "S"))
    # retransmission of the first probe: same port, must not count twice
    packets.append(tcp_pkt(0.5, SCAN, VICTIM, 50000, 21, "S"))
    write(out, "248.tcp_slow_port_scan.syn.attack.pcap", packets)


def full_connect_rows(out):
    packets = []
    for i, port in enumerate(PORTS):
        base = i * 2.77
        sport = 51000 + i
        packets.append(tcp_pkt(base, SCAN, VICTIM, sport, port, "S", seq=1000, ack=0))
        packets.append(tcp_pkt(base + 0.01, VICTIM, SCAN, port, sport, "SA", seq=5000, ack=1001))
        packets.append(tcp_pkt(base + 0.02, SCAN, VICTIM, sport, port, "A", seq=1001, ack=5001))
        if i % 2 == 0:
            # some connections carry a little payload before the close
            packets.append(tcp_pkt(base + 0.03, SCAN, VICTIM, sport, port, "PA", seq=1001, ack=5001, payload=b"hi\n"))
            packets.append(tcp_pkt(base + 0.04, VICTIM, SCAN, port, sport, "FA", seq=5001, ack=1005))
        else:
            packets.append(tcp_pkt(base + 0.03, SCAN, VICTIM, sport, port, "FA", seq=1001, ack=5001))
            packets.append(tcp_pkt(base + 0.04, VICTIM, SCAN, port, sport, "FA", seq=5001, ack=1002))
    write(out, "248.tcp_slow_port_scan.connect.attack.pcap", packets)


def benign_rows(out):
    packets = []
    # 8 distinct ports over 60 s, under the default 10
    for i, port in enumerate([22, 53, 80, 123, 443, 465, 993, 8080]):
        base = i * 7.0
        sport = 52000 + i
        packets.append(tcp_pkt(base, SCAN, VICTIM, sport, port, "S", seq=2000, ack=0))
        packets.append(tcp_pkt(base + 0.01, VICTIM, SCAN, port, sport, "SA", seq=6000, ack=2001))
        packets.append(tcp_pkt(base + 0.02, SCAN, VICTIM, sport, port, "A", seq=2001, ack=6001))
        packets.append(tcp_pkt(base + 0.03, SCAN, VICTIM, sport, port, "FA", seq=2001, ack=6001))
        packets.append(tcp_pkt(base + 0.04, VICTIM, SCAN, port, sport, "FA", seq=6001, ack=2002))
    # a normal session with payload, then a retransmitted SYN (same port)
    packets.append(tcp_pkt(59.0, SCAN, VICTIM, 53000, 443, "S", seq=3000, ack=0))
    packets.append(tcp_pkt(59.01, VICTIM, SCAN, 443, 53000, "SA", seq=7000, ack=3001))
    packets.append(tcp_pkt(59.02, SCAN, VICTIM, 53000, 443, "A", seq=3001, ack=7001))
    packets.append(tcp_pkt(59.03, SCAN, VICTIM, 53000, 443, "PA", seq=3001, ack=7001, payload=b"GET / HTTP/1.0\r\n\r\n"))
    packets.append(tcp_pkt(59.04, VICTIM, SCAN, 443, 53000, "PA", seq=7001, ack=3019, payload=b"HTTP/1.0 200 OK\r\n\r\nok"))
    packets.append(tcp_pkt(59.05, SCAN, VICTIM, 53000, 443, "S", seq=3000, ack=0))
    write(out, "248.tcp_slow_port_scan.benign.pcap", packets)


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "check/pcap")
    out.mkdir(parents=True, exist_ok=True)
    syn_only_rows(out)
    full_connect_rows(out)
    benign_rows(out)


if __name__ == "__main__":
    main()
