#!/usr/bin/env python3
"""Generate deterministic non-502 Modbus/TCP check captures for rules 233-239.

Usage: python3 check/gen/modbus_non502_pcap.py OUTPUT_DIR
       (needs scapy)

The captures are synthetic (fixed timestamps, sequence numbers, locally administered
MAC addresses and TEST-NET-1 IPv4 addresses); no frame is copied from a public
dataset. The server listens on TCP 5020. The attack capture contains one write,
one multi-connection request flood and one exception burst. The benign capture
contains high-rate polling on one connection, one allowlisted write and three
isolated exceptions.
"""
import struct
import sys
from pathlib import Path

from scapy.all import Ether, IP, TCP, Raw, wrpcap

T0 = 1798300000.0
CLIENT = "192.0.2.20"
SERVER = "192.0.2.21"
SERVER_PORT = 5020
CLIENT_MAC = "02:00:00:00:00:20"
SERVER_MAC = "02:00:00:00:00:21"


def read_request(tid):
    return struct.pack("!HHHBBHH", tid, 0, 6, 1, 3, 0, 1)


def read_response(tid, value):
    pdu = struct.pack("!BBH", 3, 2, value & 0xFFFF)
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, 1) + pdu


def exception_response(tid):
    # Function 3 with the exception bit, exception code 2 (illegal data address).
    pdu = struct.pack("!BB", 0x83, 2)
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, 1) + pdu


def write_single_register(tid, address, value):
    return struct.pack("!HHHBBHH", tid, 0, 6, 1, 6, address, value)


class Flow:
    def __init__(self, packets, sport, index):
        self.packets = packets
        self.sport = sport
        self.cseq = 10000 + index * 1000
        self.sseq = 50000 + index * 1000

    def add(self, t, src, dst, sport, dport, flags, seq, ack, src_mac, dst_mac, payload=b""):
        pkt = (Ether(src=src_mac, dst=dst_mac)
               / IP(src=src, dst=dst)
               / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=64240))
        if payload:
            pkt = pkt / Raw(payload)
        pkt.time = round(T0 + t, 6)
        self.packets.append(pkt)

    def csend(self, t, payload):
        self.add(t, CLIENT, SERVER, self.sport, SERVER_PORT, "PA", self.cseq, self.sseq,
                 CLIENT_MAC, SERVER_MAC, payload)
        self.cseq += len(payload)

    def ssend(self, t, payload):
        self.add(t, SERVER, CLIENT, SERVER_PORT, self.sport, "PA", self.sseq, self.cseq,
                 SERVER_MAC, CLIENT_MAC, payload)
        self.sseq += len(payload)

    def open(self, t):
        self.add(t, CLIENT, SERVER, self.sport, SERVER_PORT, "S", self.cseq, 0,
                 CLIENT_MAC, SERVER_MAC)
        self.add(t + 0.0002, SERVER, CLIENT, SERVER_PORT, self.sport, "SA", self.sseq, self.cseq + 1,
                 SERVER_MAC, CLIENT_MAC)
        self.cseq += 1
        self.sseq += 1
        self.add(t + 0.0004, CLIENT, SERVER, self.sport, SERVER_PORT, "A", self.cseq, self.sseq,
                 CLIENT_MAC, SERVER_MAC)

    def read_exchange(self, t, tid, value=0, exception=False):
        self.csend(t, read_request(tid))
        self.ssend(t + 0.0005, exception_response(tid) if exception else read_response(tid, value))

    def write_exchange(self, t, tid, address=0, value=1):
        payload = write_single_register(tid, address, value)
        self.csend(t, payload)
        self.ssend(t + 0.0005, payload)


def attack(path):
    packets = []
    tid = 1

    write_flow = Flow(packets, 42000, 0)
    write_flow.open(0.000)
    write_flow.write_exchange(0.050, tid, 10, 1)
    tid += 1

    # Twenty-four read requests from twelve source ports in well under one
    # second: both rule-234 default legs are crossed once.
    flood_flows = [Flow(packets, 43000 + i, i + 1) for i in range(12)]
    for i, flow in enumerate(flood_flows):
        flow.open(0.100 + i * 0.0005)
    for i, flow in enumerate(flood_flows):
        for step in range(2):
            flow.read_exchange(0.200 + i * 0.001 + step * 0.0003, tid, tid)
            tid += 1

    exception_flow = Flow(packets, 45000, 20)
    exception_flow.open(1.500)
    for j in range(6):
        exception_flow.read_exchange(1.600 + j * 0.010, tid, exception=True)
        tid += 1

    wrpcap(str(path), sorted(packets, key=lambda p: float(p.time)))
    print(path.name, len(packets), "frames")


def benign(path):
    packets = []
    tid = 101

    polling = Flow(packets, 46000, 30)
    polling.open(0.000)
    # Twenty-five requests in half a second cross the request-count leg but use
    # one source port, so the fan-out leg stays below its default.
    for j in range(25):
        polling.read_exchange(0.100 + j * 0.020, tid, tid)
        tid += 1

    write_flow = Flow(packets, 46100, 31)
    write_flow.open(0.900)
    # The row's .env allowlists CLIENT, so this non-502 write is legitimate.
    write_flow.write_exchange(1.000, tid, 10, 1)
    tid += 1

    exceptions = Flow(packets, 46200, 32)
    exceptions.open(1.300)
    # Three isolated exceptions stay below the default burst limit of five.
    for j in range(3):
        exceptions.read_exchange(1.400 + j * 0.010, tid, exception=True)
        tid += 1

    wrpcap(str(path), sorted(packets, key=lambda p: float(p.time)))
    print(path.name, len(packets), "frames")


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "check/pcap")
    out.mkdir(parents=True, exist_ok=True)
    attack(out / "plugin.233-234-239.modbus-non502.attack.pcap")
    benign(out / "plugin.233-234-239.modbus-non502.benign.pcap")


if __name__ == "__main__":
    main()
