#!/usr/bin/env python3
"""Generate the deterministic rule-234 high-rate polling-burst check capture.

Usage: python3 check/gen/modbus_polling_burst_pcap.py OUTPUT_DIR
       (needs scapy)

The capture is synthetic (fixed timestamps, sequence numbers, locally administered
MAC addresses and TEST-NET-1 IPv4 addresses); no frame is copied from a public
dataset. It reproduces the normal shape that rule 234 must not report: one poller
opens one long-lived Modbus/TCP connection to each of three servers, then starts
polling at a nominal 40 requests/s per server in ten-request bursts. Each request is a
well-formed Read Holding Registers request and receives a well-formed response.
The per-pair rate crosses the rule's request-count default, but every pair uses
one TCP source port.
"""
import struct
import sys
from pathlib import Path

from scapy.all import Ether, IP, TCP, Raw, wrpcap

T0 = 1798300000.0
CLIENT = "192.0.2.10"
SERVERS = ["192.0.2.11", "192.0.2.12", "192.0.2.13"]
CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MACS = ["02:00:00:00:00:11", "02:00:00:00:00:12", "02:00:00:00:00:13"]


def read_request(tid):
    # MBAP: transaction, protocol 0, length 6 (unit + PDU); PDU: function 3,
    # start address 0, quantity 1.
    return struct.pack("!HHHBBHH", tid, 0, 6, 1, 3, 0, 1)


def read_response(tid, value):
    # Function 3 response: byte count 2 followed by one register. The MBAP
    # length is unit (1) + function (1) + byte-count (1) + data (2) = 5.
    pdu = struct.pack("!BBH", 3, 2, value & 0xFFFF)
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, 1) + pdu


class Flow:
    def __init__(self, packets, server, server_mac, sport, index):
        self.packets = packets
        self.server = server
        self.server_mac = server_mac
        self.sport = sport
        self.cseq = 10000 + index * 1000
        self.sseq = 30000 + index * 1000

    def add(self, t, src, dst, sport, dport, flags, seq, ack, src_mac, dst_mac, payload=b""):
        pkt = (Ether(src=src_mac, dst=dst_mac)
               / IP(src=src, dst=dst)
               / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=64240))
        if payload:
            pkt = pkt / Raw(payload)
        pkt.time = round(T0 + t, 6)
        self.packets.append(pkt)

    def csend(self, t, payload):
        self.add(t, CLIENT, self.server, self.sport, 502, "PA", self.cseq, self.sseq,
                 CLIENT_MAC, self.server_mac, payload)
        self.cseq += len(payload)

    def ssend(self, t, payload):
        self.add(t, self.server, CLIENT, 502, self.sport, "PA", self.sseq, self.cseq,
                 self.server_mac, CLIENT_MAC, payload)
        self.sseq += len(payload)

    def open(self, t):
        self.add(t, CLIENT, self.server, self.sport, 502, "S", self.cseq, 0,
                 CLIENT_MAC, self.server_mac)
        self.add(t + 0.0002, self.server, CLIENT, 502, self.sport, "SA", self.sseq, self.cseq + 1,
                 self.server_mac, CLIENT_MAC)
        self.cseq += 1
        self.sseq += 1
        self.add(t + 0.0004, CLIENT, self.server, self.sport, 502, "A", self.cseq, self.sseq,
                 CLIENT_MAC, self.server_mac)

    def exchange(self, t, tid, value):
        self.csend(t, read_request(tid))
        self.ssend(t + 0.0005, read_response(tid, value))

    def close(self, t):
        self.add(t, CLIENT, self.server, self.sport, 502, "FA", self.cseq, self.sseq,
                 CLIENT_MAC, self.server_mac)
        self.add(t + 0.0002, self.server, CLIENT, 502, self.sport, "FA", self.sseq, self.cseq + 1,
                 self.server_mac, CLIENT_MAC)
        self.add(t + 0.0004, CLIENT, self.server, self.sport, 502, "A", self.cseq + 1, self.sseq + 1,
                 CLIENT_MAC, self.server_mac)


def polling_burst(path):
    packets = []
    flows = [Flow(packets, server, mac, 41000 + i, i)
             for i, (server, mac) in enumerate(zip(SERVERS, SERVER_MACS))]
    for i, flow in enumerate(flows):
        flow.open(i * 0.0005)

    tid = 1
    # Twelve 250 ms cycles, ten polls per server per cycle: 40 requests/s per
    # client/server pair. The first cycle starts immediately after the connect
    # burst; each server's requests inside one cycle are 10 ms apart.
    for cycle in range(12):
        base = 0.100 + cycle * 0.250
        for step in range(10):
            for index, flow in enumerate(flows):
                flow.exchange(base + step * 0.010 + index * 0.001, tid, tid)
                tid += 1

    end = 0.100 + 11 * 0.250 + 9 * 0.010 + 0.004
    for i, flow in enumerate(flows):
        flow.close(end + i * 0.0005)
    wrpcap(str(path), sorted(packets, key=lambda p: float(p.time)))
    print(path.name, len(packets), "frames")


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "check/pcap")
    out.mkdir(parents=True, exist_ok=True)
    polling_burst(out / "plugin.234.modbus-polling-burst.benign.pcap")


if __name__ == "__main__":
    main()
