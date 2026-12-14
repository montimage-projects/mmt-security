#!/usr/bin/env python3
"""Generate the rule-241 unsolicited-ARP-reply check captures.

Usage: python3 check/gen/arp_unsolicited_replies_pcaps.py OUTPUT_DIR
       (needs scapy)

The output is deterministic (fixed timestamps, TEST-NET IPv4 addresses and
locally administered MACs) and contains only Ethernet/ARP frames.

- 241.arp_unsolicited_replies.attack.pcap: five victim-directed unicast ARP
  replies claim one gateway IPv4 address with the same sender MAC, 1 s apart,
  with no matching request. Rule 241 must alert exactly once, on the third
  reply. Rules 4/5 must not alert because the binding does not alternate.
- 241.arp_unsolicited_replies.benign.pcap: five request/reply pairs at the
  same cadence have replies 0.1 s after their requests, so rule 241 treats
  them as solicited. A later request is followed by broadcast replies for one
  IPv4 address alternating two MACs; narrowed rules 4/5 ignore those broadcast
  frames, while the same frames recreate their legacy noise if the unicast
  filter is removed.
"""
import sys
from scapy.all import ARP, Ether, wrpcap

T0 = 1798000000.0
GATEWAY = "203.0.113.1"
VICTIM = "203.0.113.20"
NOISE_IP = "203.0.113.30"

GATEWAY_MAC = "02:00:00:00:00:01"
VICTIM_MAC = "02:00:00:00:00:20"
ATTACKER_MAC = "02:00:00:00:00:a1"
NOISE_MAC_A = "02:00:00:00:00:31"
NOISE_MAC_B = "02:00:00:00:00:32"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"


def stamp(pkt, t):
    pkt.time = T0 + t
    return pkt


def request(pkts, t, requester_ip, requester_mac, target_ip):
    pkt = Ether(src=requester_mac, dst=BROADCAST_MAC) / ARP(
        op=1,
        hwsrc=requester_mac,
        psrc=requester_ip,
        hwdst=ZERO_MAC,
        pdst=target_ip,
    )
    pkts.append(stamp(pkt, t))


def reply(pkts, t, eth_src, eth_dst, arp_sha, arp_sip, arp_tha, arp_tip):
    pkt = Ether(src=eth_src, dst=eth_dst) / ARP(
        op=2,
        hwsrc=arp_sha,
        psrc=arp_sip,
        hwdst=arp_tha,
        pdst=arp_tip,
    )
    pkts.append(stamp(pkt, t))


def write(path, pkts):
    wrpcap(path, sorted(pkts, key=lambda p: float(p.time)))


def attack(path):
    pkts = []
    for i in range(5):
        reply(
            pkts,
            float(i),
            ATTACKER_MAC,
            VICTIM_MAC,
            ATTACKER_MAC,
            GATEWAY,
            VICTIM_MAC,
            VICTIM,
        )
    write(path, pkts)


def relayed_benign(path):
    pkts = []
    relay_mac = "02:00:00:00:00:99"
    for i in range(5):
        reply(
            pkts,
            float(i),
            relay_mac,
            VICTIM_MAC,
            ATTACKER_MAC,
            GATEWAY,
            VICTIM_MAC,
            VICTIM,
        )
    write(path, pkts)


def benign(path):
    pkts = []
    for i in range(5):
        request(pkts, float(i), VICTIM, VICTIM_MAC, GATEWAY)
        reply(
            pkts,
            float(i) + 0.1,
            GATEWAY_MAC,
            VICTIM_MAC,
            GATEWAY_MAC,
            GATEWAY,
            VICTIM_MAC,
            VICTIM,
        )

    # Broadcast replies are network-wide announcements, not a victim-directed
    # cache update. Alternating their sender MACs reproduces the legacy rules'
    # noisy shape without being in scope after narrowing.
    request(pkts, 7.0, VICTIM, VICTIM_MAC, NOISE_IP)
    for t, mac in ((7.2, NOISE_MAC_A), (7.6, NOISE_MAC_B), (8.2, NOISE_MAC_A)):
        reply(pkts, t, mac, BROADCAST_MAC, mac, NOISE_IP, BROADCAST_MAC, NOISE_IP)
    write(path, pkts)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    attack(f"{out}/241.arp_unsolicited_replies.attack.pcap")
    benign(f"{out}/241.arp_unsolicited_replies.benign.pcap")
    relayed_benign(f"{out}/241.arp_unsolicited_replies.relayed.benign.pcap")
