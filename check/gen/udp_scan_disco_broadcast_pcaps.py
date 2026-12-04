#!/usr/bin/env python3
"""Generate the check pcap of rule 27 for the #69 cases.

Usage: python3 check/gen/udp_scan_disco_broadcast_pcaps.py OUTPUT_DIR

Pure Python (struct only): each packet is minimal Ethernet + IPv4 + UDP;
the IPv4 header checksum is computed, the UDP checksum is 0 (legal in
IPv4). Timestamps are fixed, so the output is deterministic.

- 27.udp_scan_disco_broadcast.pcap: six bursts from 10.0.0.0/24 sources.
  * a real UDP scan of 10.0.0.9: 6 probes to distinct ports, payload without
    the disco magic — must alert;
  * a Tailscale-disco-shaped burst: one source port probes 8 ports of
    10.0.0.9, every payload starting with the 6-byte disco magic
    "TS" + U+1F4AC (54 53 F0 9F 92 AC) — must not alert;
  * discovery broadcasts to 255.255.255.255 on 4 ports — must not alert;
  * multicast probes of 224.0.0.251 on 4 ports — must not alert;
  * a mixed burst: one ordinary probe to 10.0.0.10:9000 then 3 disco
    datagrams to ports 9001-9003 of the same host — must not alert, as a
    datagram counts as a probe only when it passes the test itself (the
    #em27_probe conjunct must stay in all four events);
  * a scan of the subnet-directed broadcast address 10.0.0.255 — must
    alert: only the limited broadcast and multicast are excluded, the rule
    cannot know the prefix length (declared limit of #69).
"""
import os
import struct
import sys

T0 = 1795190000.0
SRC_MAC = bytes.fromhex("020000000020")
DST_MAC = bytes.fromhex("020000000010")
BCAST_MAC = b"\xff" * 6
DISCO = b"\x54\x53\xf0\x9f\x92\xac"  # "TS" + U+1F4AC, Tailscale disco magic


def _ip_checksum(hdr):
    s = sum(struct.unpack("!10H", hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def udp(t, src, dst, sport, dport, payload, bcast=False):
    src_b = bytes(map(int, src.split(".")))
    dst_b = bytes(map(int, dst.split(".")))
    udp_hdr = struct.pack("!4H", sport, dport, 8 + len(payload), 0)
    tot = 20 + len(udp_hdr) + len(payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, 0, 0, 64, 17, 0, src_b, dst_b)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", _ip_checksum(ip_hdr)) + ip_hdr[12:]
    frame = ((BCAST_MAC if bcast else DST_MAC) + SRC_MAC + b"\x08\x00"
             + ip_hdr + udp_hdr + payload)
    return t, frame


def probes(t0, src, dst, sport, dports, payload, step=0.001, bcast=False):
    return [udp(t0 + i * step, src, dst, sport, d, payload, bcast)
            for i, d in enumerate(dports)]


def main(out_dir):
    pkts = []
    # control scan: alerts (6 distinct ports within 3 ms)
    pkts += probes(T0, "10.0.0.5", "10.0.0.9", 54321,
                   [10053, 10123, 10161, 10500, 10808, 10999], b"\xe5" * 20, 0.0005)
    # Tailscale disco burst: no alert (payload starts with the disco magic)
    pkts += probes(T0 + 0.1, "10.0.0.7", "10.0.0.9", 41641,
                   list(range(41641, 41649)), DISCO + b"\x00" * 30)
    # discovery broadcasts: no alert (255.255.255.255 is not one host)
    pkts += probes(T0 + 0.2, "10.0.0.7", "255.255.255.255", 49641,
                   [137, 138, 5353, 6464], b"LLMNR" + b"\x00" * 16, bcast=True)
    # multicast probes: no alert (224.0.0.0/4 is not one host)
    pkts += probes(T0 + 0.3, "10.0.0.7", "224.0.0.251", 49777,
                   [5353, 5354, 5355, 5356], b"\x00" * 12)
    # mixed burst: no alert (each counted datagram must pass the probe itself)
    pkts.append(udp(T0 + 0.4, "10.0.0.8", "10.0.0.10", 61111, 9000, b"\x00" * 10))
    pkts += probes(T0 + 0.401, "10.0.0.8", "10.0.0.10", 61111,
                   [9001, 9002, 9003], DISCO + b"\x00" * 30)
    # subnet-directed broadcast still counts (declared limit)
    pkts += probes(T0 + 0.5, "10.0.0.8", "10.0.0.255", 62222,
                   [17777, 17778, 17779, 17780], b"\xe5" * 20, bcast=True)

    pkts.sort(key=lambda p: p[0])
    out = os.path.join(out_dir, "27.udp_scan_disco_broadcast.pcap")
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, frame in pkts:
            sec = int(t)
            f.write(struct.pack("<IIII", sec, round((t - sec) * 1e6),
                                len(frame), len(frame)))
            f.write(frame)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "check/pcap")
