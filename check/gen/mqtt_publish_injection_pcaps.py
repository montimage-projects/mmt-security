#!/usr/bin/env python3
"""Generate the rule-240 MQTT publish-injection check captures.

Usage: python3 check/gen/mqtt_publish_injection_pcaps.py OUTPUT_DIR
       (needs scapy)

The output is deterministic (fixed timestamps, sequence numbers and TEST-NET
addresses). Each MQTT control packet is in its own TCP segment because the
mqtt_ext plugin parses the first control packet visible at a segment's layer
offset.

- plugin.240.mqtt-publish-injection.attack.pcap: a legitimate publisher and a
  second publisher connect to the broker. The second publisher first overlaps
  the legitimate one on sites/0/emeter/0/power, then publishes that topic once
  per second. The collision reaches the rule's default 30 s duration and must
  produce one alert.
- plugin.240.mqtt-publish-injection.benign.pcap: one publisher uses the same
  topic at 1 Hz without a collision, then a short redundant-publisher overlap
  ends well before 30 s. Neither behavior may alert.
"""
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

T0 = 1797000000.0
BROKER = "203.0.113.2"
LEGIT = "203.0.113.20"
NEW = "203.0.113.21"
BROKER_MAC = "02:00:00:00:00:02"
LEGIT_MAC = "02:00:00:00:00:14"
NEW_MAC = "02:00:00:00:00:15"
TOPIC = b"sites/0/emeter/0/power"
OTHER_TOPIC = b"sites/0/emeter/0/voltage"


def mqtt_len(n):
    out = bytearray()
    while True:
        digit = n % 128
        n //= 128
        if n:
            out.append(digit | 0x80)
        else:
            out.append(digit)
            return bytes(out)


def mqtt_connect(client_id):
    cid = client_id.encode()
    var = len(b"MQTT").to_bytes(2, "big") + b"MQTT" + bytes([4, 0x02]) + (60).to_bytes(2, "big")
    payload = len(cid).to_bytes(2, "big") + cid
    body = var + payload
    return bytes([0x10]) + mqtt_len(len(body)) + body


def mqtt_connack():
    return b"\x20\x02\x00\x00"


def mqtt_publish(topic, payload=b"0"):
    body = len(topic).to_bytes(2, "big") + topic + payload
    return bytes([0x30]) + mqtt_len(len(body)) + body


class Flow:
    def __init__(self, pkts, client, mac, sport):
        self.pkts = pkts
        self.client = client
        self.mac = mac
        self.sport = sport
        self.cseq = 1000
        self.sseq = 2000

    def add(self, t, src, sport, dst, dport, flags, seq, ack, payload=b"", mac=None):
        ether = Ether(src=mac if src == self.client else BROKER_MAC,
                      dst=BROKER_MAC if src == self.client else self.mac)
        p = ether / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags,
                                               seq=seq, ack=ack, window=64240)
        if payload:
            p = p / Raw(payload)
        p.time = T0 + t
        self.pkts.append(p)

    def csend(self, t, payload, ack=True):
        self.add(t, self.client, self.sport, BROKER, 1883, "PA", self.cseq, self.sseq, payload, self.mac)
        self.cseq += len(payload)
        if ack:
            self.add(t + 0.001, BROKER, 1883, self.client, self.sport, "A", self.sseq, self.cseq)

    def ssend(self, t, payload, ack=True):
        self.add(t, BROKER, 1883, self.client, self.sport, "PA", self.sseq, self.cseq, payload)
        self.sseq += len(payload)
        if ack:
            self.add(t + 0.001, self.client, self.sport, BROKER, 1883, "A", self.cseq, self.sseq, mac=self.mac)

    def open(self, t, client_id):
        self.add(t, self.client, self.sport, BROKER, 1883, "S", self.cseq, 0, mac=self.mac)
        self.add(t + 0.001, BROKER, 1883, self.client, self.sport, "SA", self.sseq, self.cseq + 1)
        self.cseq += 1
        self.add(t + 0.002, self.client, self.sport, BROKER, 1883, "A", self.cseq, self.sseq + 1, mac=self.mac)
        self.sseq += 1
        self.csend(t + 0.003, mqtt_connect(client_id))
        self.ssend(t + 0.004, mqtt_connack())

    def publish(self, t, topic=TOPIC):
        self.csend(t, mqtt_publish(topic))


def attack(path):
    pkts = []
    a = Flow(pkts, LEGIT, LEGIT_MAC, 41000)
    b = Flow(pkts, NEW, NEW_MAC, 42000)
    a.open(0.000, "legitimate-gateway")
    b.open(0.100, "maintenance-gateway")
    a.publish(1.000)
    # The second publisher overlaps the first inside the 2 s window. Its 1 Hz
    # publishing keeps the collision active until it crosses the 30 s duration.
    for i in range(34):
        b.publish(1.400 + i)
    for i in range(1, 7):
        a.publish(1.000 + i * 5.0)
    wrpcap(path, sorted(pkts, key=lambda p: float(p.time)))


def benign(path):
    pkts = []
    a = Flow(pkts, LEGIT, LEGIT_MAC, 41000)
    b = Flow(pkts, NEW, NEW_MAC, 42000)
    a.open(0.000, "legitimate-gateway")
    b.open(0.100, "maintenance-gateway")
    # A single publisher may publish the same topic at 1 Hz indefinitely.
    for i in range(36):
        a.publish(1.000 + i)
    # A brief redundant-gateway overlap ends well before the 30 s duration.
    b.publish(40.000)
    for i in range(10):
        a.publish(40.400 + i)
        b.publish(40.400 + i, OTHER_TOPIC)
    wrpcap(path, sorted(pkts, key=lambda p: float(p.time)))


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    attack(f"{out}/plugin.240.mqtt-publish-injection.attack.pcap")
    benign(f"{out}/plugin.240.mqtt-publish-injection.benign.pcap")
