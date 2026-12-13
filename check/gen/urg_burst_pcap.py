#!/usr/bin/env python3
"""Generate the alert-aggregation check capture.

Usage: python3 check/gen/urg_burst_pcap.py OUTPUT_PCAP   (needs scapy)

The output is deterministic. check/aggregation/66.urg_burst.pcap contains six
minimal Ethernet + IPv4 + TCP packets with the URG flag set, from distinct
source ports to one destination:

- t=0.0, t=0.1 and t=0.2: three verdicts of rule 66 inside one 1 s aggregation
  window (the first is emitted, the next two are suppressed);
- t=1.2: the first verdict after that window (emitted with a suppressed count
  of 2);
- t=1.3 and t=1.4: two tail verdicts. The shutdown flush represents the last
  one and carries a count of 1 for the other suppressed occurrence.

The capture is not in check/pcap because it exercises an opt-in engine output
mode rather than the default expectations of `make check`.
"""
import sys

from scapy.all import Ether, IP, TCP, wrpcap

T0 = 1798201000.0
SRC_MAC = "02:00:00:00:00:20"
DST_MAC = "02:00:00:00:00:10"
SRC_IP = "198.51.100.20"
DST_IP = "203.0.113.90"


def urgent_packet(t, sport):
    pkt = (Ether(src=SRC_MAC, dst=DST_MAC)
           / IP(src=SRC_IP, dst=DST_IP, ttl=64, id=sport)
           / TCP(sport=sport, dport=80, flags="U", seq=1000 + sport, ack=0, window=1024, urgptr=1))
    pkt.time = T0 + t
    return pkt


def write(path):
    times_sports = [(0.0, 41000), (0.1, 41001), (0.2, 41002), (1.2, 41003), (1.3, 41004), (1.4, 41005)]
    wrpcap(path, [urgent_packet(t, sport) for t, sport in times_sports])


if __name__ == "__main__":
    write(sys.argv[1] if len(sys.argv) > 1 else "check/aggregation/66.urg_burst.pcap")
