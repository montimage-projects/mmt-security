#!/usr/bin/env python3
"""Generate the deterministic synthetic regression pcaps of fork issue 89.

Usage: python3 check/gen/issue89_pcaps.py OUTPUT_DIR   (needs scapy)

The captures are small protocol-shape fixtures, not frames copied from a public
dataset. They pin both sides of the new thresholds and the Tor/NULL-flag split.
"""
import sys
from pathlib import Path

from scapy.all import ARP, Ether, ICMP, IP, Raw, TCP, UDP, wrpcap

T0 = 1798200000.0
ATT_MAC = "02:00:00:00:00:a1"
VIC_MAC = "02:00:00:00:00:b1"
SRV_MAC = "02:00:00:00:00:c1"


def stamp(pkt, t):
    pkt.time = round(T0 + t, 6)
    return pkt


def eth(src=ATT_MAC, dst=VIC_MAC):
    return Ether(src=src, dst=dst)


def write(out, name, packets):
    packets.sort(key=lambda p: p.time)
    wrpcap(str(out / name), packets)
    print(name, len(packets))


def arp_request(t, src_ip, dst_ip, src_mac=ATT_MAC, eth_dst="ff:ff:ff:ff:ff:ff"):
    return stamp(eth(src_mac, eth_dst) / ARP(op=1, hwsrc=src_mac, psrc=src_ip, hwdst="00:00:00:00:00:00", pdst=dst_ip), t)


def tcp_pkt(t, src, dst, sport, dport, flags, src_mac=ATT_MAC, dst_mac=VIC_MAC, seq=1000, ack=0):
    return stamp(eth(src_mac, dst_mac) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack), t)


def arp_rows(out):
    scan = "192.0.2.10"
    attack = [arp_request(i * 0.01, scan, f"192.0.2.{i + 1}") for i in range(16)]
    write(out, "242.arp_host_scan.attack.pcap", attack)

    benign = [arp_request(i * 0.01, scan, f"192.0.2.{i + 1}") for i in range(15)]
    benign += [arp_request(1.0 + i * 0.1, scan, "192.0.2.1") for i in range(5)]
    write(out, "242.arp_host_scan.benign.pcap", benign)

    refresh = [arp_request(i * 0.01, scan, f"192.0.2.{i + 1}", eth_dst=VIC_MAC) for i in range(20)]
    write(out, "242.arp_host_scan.unicast-refresh.benign.pcap", refresh)


def horizontal_rows(out):
    scan = "198.51.100.10"
    attack = []
    for host in range(1, 9):
        for port in (80, 443):
            attack.append(tcp_pkt(len(attack) * 0.01, scan, f"192.0.2.{host}", 40000 + len(attack), port, "S"))
    write(out, "243.tcp_horizontal_scan.attack.pcap", attack)

    benign = []
    for host in range(1, 8):
        for port in (80, 443):
            benign.append(tcp_pkt(len(benign) * 0.01, scan, f"192.0.2.{host}", 41000 + len(benign), port, "S"))
    benign.append(tcp_pkt(1.0, scan, "192.0.2.1", 42000, 80, "S"))
    write(out, "243.tcp_horizontal_scan.benign.pcap", benign)


def tcp_payload(t, src, dst, sport, dport, payload, src_mac=ATT_MAC, dst_mac=SRV_MAC, seq=1001, ack=0):
    return stamp(eth(src_mac, dst_mac) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=ack) / Raw(payload), t)


def service_connection_rows(count, client_payloads, close=True):
    client = "198.51.100.20"
    server = "203.0.113.20"
    packets = []
    for i in range(count):
        base = i * 1.0
        sport = 43000 + i
        client_seq = 1000
        server_seq = 1000
        packets.append(tcp_pkt(base, client, server, sport, 8080, "S", ATT_MAC, SRV_MAC, client_seq, 0))
        packets.append(tcp_pkt(base + 0.001, server, client, 8080, sport, "SA", SRV_MAC, ATT_MAC, server_seq, client_seq + 1))
        client_seq += 1
        server_seq += 1
        packets.append(tcp_pkt(base + 0.002, client, server, sport, 8080, "A", ATT_MAC, SRV_MAC, client_seq, server_seq))
        at = base + 0.003
        for _ in range(client_payloads):
            request = b"probe\n"
            response = b"ok\n"
            packets.append(tcp_payload(at, client, server, sport, 8080, request, ATT_MAC, SRV_MAC, client_seq, server_seq))
            client_seq += len(request)
            packets.append(tcp_payload(at + 0.001, server, client, 8080, sport, response, SRV_MAC, ATT_MAC, server_seq, client_seq))
            server_seq += len(response)
            at += 0.002
        if close == "rst":
            packets.append(tcp_pkt(at, server, client, 8080, sport, "RA", SRV_MAC, ATT_MAC, server_seq, client_seq))
        elif close:
            packets.append(tcp_pkt(at, client, server, sport, 8080, "FA", ATT_MAC, SRV_MAC, client_seq, server_seq))
            client_seq += 1
            packets.append(tcp_pkt(at + 0.001, server, client, 8080, sport, "FA", SRV_MAC, ATT_MAC, server_seq, client_seq))
            server_seq += 1
            packets.append(tcp_pkt(at + 0.002, client, server, sport, 8080, "A", ATT_MAC, SRV_MAC, client_seq, server_seq))
    return packets


def handshake_rows(out, count, name):
    write(out, name, service_connection_rows(count, 1, close=True))


def service_pattern_rows(out):
    write(out, "244.tcp_service_scan.cyclic-plant.benign.pcap", service_connection_rows(30, 2, close=True))
    write(out, "244.tcp_service_scan.one-packet-open.benign.pcap", service_connection_rows(30, 1, close=False))
    write(out, "244.tcp_service_scan.one-packet-rst.benign.pcap", service_connection_rows(30, 1, close="rst"))


def redirect_rows(out):
    victim = "192.0.2.50"
    inner = IP(src=victim, dst="192.0.2.255") / UDP(sport=12345, dport=53)
    attack = [
        stamp(eth() / IP(src=victim, dst=victim) / ICMP(type=5, code=1, gw="198.51.100.1") / inner, 0.0),
        stamp(eth() / IP(src=victim, dst=victim) / ICMP(type=5, code=1, gw="198.51.100.1") / inner, 1.0),
    ]
    write(out, "245.icmp_redirect_anomaly.attack.pcap", attack)

    benign = [stamp(eth() / IP(src="192.0.2.1", dst=victim) / ICMP(type=5, code=1, gw="198.51.100.1") / inner, 0.0)]
    write(out, "245.icmp_redirect_anomaly.benign.pcap", benign)


def icmp_large_rows(out):
    victim = "203.0.113.60"
    attack = []
    for i in range(5):
        attack.append(stamp(eth() / IP(src=f"198.51.100.{i + 1}", dst=victim) / ICMP(type=8, code=0, id=100, seq=i) / Raw(b"A" * 1200), i * 0.1))
    write(out, "246.icmp_large_echo_flood.attack.pcap", attack)

    benign = []
    for i in range(5):
        benign.append(stamp(eth() / IP(src="198.51.100.20", dst=victim) / ICMP(type=8, code=0, id=200, seq=i) / Raw(b"B" * 56), i * 0.1))
    for i in range(4):
        benign.append(stamp(eth() / IP(src=f"198.51.100.{30 + i}", dst=victim) / ICMP(type=8, code=0, id=300, seq=i) / Raw(b"C" * 1200), 1.0 + i * 0.2))
    write(out, "246.icmp_large_echo_flood.benign.pcap", benign)


def null_rows(out):
    victim = "203.0.113.70"
    attack = [
        tcp_pkt(0.0, "198.51.100.40", victim, 44000, 0, 0),
        tcp_pkt(0.5, "198.51.100.41", victim, 44001, 0, 0),
    ]
    write(out, "247.tcp_null_flags.attack.pcap", attack)
    benign = [
        tcp_pkt(0.0, "198.51.100.40", victim, 44000, 80, "S"),
        tcp_pkt(0.1, victim, "198.51.100.40", 80, 44000, "SA", VIC_MAC, ATT_MAC),
        tcp_pkt(0.2, "198.51.100.40", victim, 44000, 80, "A"),
    ]
    write(out, "247.tcp_null_flags.benign.pcap", benign)


def tor_null_rows(out):
    tor = "103.234.220.197"
    victim = "203.0.113.80"
    packets = [
        tcp_pkt(0.0, tor, victim, 45000, 0, 0),
        tcp_pkt(1.0, tor, victim, 45001, 80, "A"),
    ]
    write(out, "39.247.tor_null_flags.pcap", packets)


def tor_positive_rows(out):
    tor = "103.234.220.197"
    victim = "203.0.113.85"
    packets = [
        tcp_pkt(0.0, tor, victim, 45010, 443, "S"),
        stamp(eth() / IP(src=tor, dst=victim) / UDP(sport=45011, dport=443) / Raw(b"x"), 0.1),
        stamp(eth() / IP(src=tor, dst=victim) / ICMP(type=8, code=0) / Raw(b"x"), 0.2),
        tcp_pkt(0.3, "198.51.100.90", victim, 45012, 443, "S"),
    ]
    write(out, "39.tor_positive.pcap", packets)


def syn_reserved_port_rows(out):
    victim = "203.0.113.90"
    attack = []
    for i in range(100):
        attack.append(tcp_pkt(i * 0.1, f"10.{i // 256}.{(i // 2) % 256}.{(i % 254) + 1}", victim, 46000 + i, 0, 0x22))
    write(out, "57.syn_urg_reserved_port.attack.pcap", attack)

    benign = []
    for i in range(49):
        benign.append(tcp_pkt(i * 0.1, f"10.20.{i // 256}.{(i % 254) + 1}", victim, 47000 + i, 0, "S"))
    write(out, "57.syn_reserved_port.benign.pcap", benign)


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "check/pcap")
    out.mkdir(parents=True, exist_ok=True)
    arp_rows(out)
    horizontal_rows(out)
    handshake_rows(out, 30, "244.tcp_service_scan.attack.pcap")
    handshake_rows(out, 29, "244.tcp_service_scan.benign.pcap")
    service_pattern_rows(out)
    redirect_rows(out)
    icmp_large_rows(out)
    null_rows(out)
    tor_null_rows(out)
    tor_positive_rows(out)
    syn_reserved_port_rows(out)


if __name__ == "__main__":
    main()
