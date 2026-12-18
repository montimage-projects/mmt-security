#!/usr/bin/env python3
"""Generate deterministic PostgreSQL check captures for rules 251-257.

Usage: python3 check/gen/postgresql_pcaps.py OUTPUT_DIR
       (needs scapy)

The captures are synthetic (fixed timestamps, sequence numbers, locally administered
MAC addresses and TEST-NET-1 IPv4 addresses); no frame is copied from a real or
public dataset. The server listens on TCP 5432. Each PostgreSQL message travels in
its own TCP segment because the plugin's attribute views are per packet: the first
complete message that ends in a segment is reported.
"""
import struct
import sys
from pathlib import Path

from scapy.all import Ether, IP, TCP, Raw, wrpcap

T0 = 1800100000.0
SERVER = "192.0.2.10"
SERVER_PORT = 5432
CLIENT_A = "192.0.2.20"   # ordinary application client
CLIENT_B = "192.0.2.30"   # second source, below any threshold
CLIENT_C = "192.0.2.99"   # source outside the allow-lists
ADMIN = "192.0.2.40"      # admin-allow-listed source
SERVER_MAC = "02:00:00:00:00:0a"
MAC = {SERVER: SERVER_MAC, CLIENT_A: "02:00:00:00:00:14", CLIENT_B: "02:00:00:00:00:1e",
       CLIENT_C: "02:00:00:00:00:63", ADMIN: "02:00:00:00:00:28"}

PROTO_30 = 196608  # PostgreSQL protocol 3.0


def startup(user, database="db"):
    body = struct.pack("!I", PROTO_30)
    body += b"user\x00" + user.encode() + b"\x00"
    body += b"database\x00" + database.encode() + b"\x00\x00"
    return struct.pack("!I", len(body) + 4) + body


def typed(t, body=b""):
    return t + struct.pack("!I", len(body) + 4) + body


def auth_ok():
    return typed(b"R", struct.pack("!I", 0))


def error_response(sqlstate="28P01", message="password authentication failed"):
    body = (b"S" + b"FATAL\x00" + b"V" + b"FATAL\x00" + b"C" + sqlstate.encode() + b"\x00"
            + b"M" + message.encode() + b"\x00\x00")
    return typed(b"E", body)


def query(sql):
    return typed(b"Q", sql.encode() + b"\x00")


def command_complete(tag):
    return typed(b"C", tag.encode() + b"\x00")


def ready():
    return typed(b"Z", b"I")


def copy_out_response():
    # format 0 (text), 2 columns, formats 0,0
    return typed(b"H", struct.pack("!BHh", 0, 2, 0))


def copy_data(payload):
    return typed(b"d", payload)


def copy_done():
    return typed(b"c")


class Flow:
    def __init__(self, packets, client, sport, index):
        self.packets = packets
        self.client = client
        self.sport = sport
        self.cseq = 10000 + index * 1000
        self.sseq = 50000 + index * 1000

    def add(self, t, src, dst, sport, dport, flags, seq, ack, payload=b""):
        pkt = (Ether(src=MAC[src], dst=MAC[dst])
               / IP(src=src, dst=dst)
               / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=64240))
        if payload:
            pkt = pkt / Raw(payload)
        pkt.time = round(T0 + t, 6)
        self.packets.append(pkt)

    def csend(self, t, payload):
        self.add(t, self.client, SERVER, self.sport, SERVER_PORT, "PA", self.cseq, self.sseq, payload)
        self.cseq += len(payload)

    def ssend(self, t, payload):
        self.add(t, SERVER, self.client, SERVER_PORT, self.sport, "PA", self.sseq, self.cseq, payload)
        self.sseq += len(payload)

    def open(self, t):
        self.add(t, self.client, SERVER, self.sport, SERVER_PORT, "S", self.cseq, 0)
        self.add(t + 0.0002, SERVER, self.client, SERVER_PORT, self.sport, "SA", self.sseq, self.cseq + 1)
        self.cseq += 1
        self.sseq += 1
        self.add(t + 0.0004, self.client, SERVER, self.sport, SERVER_PORT, "A", self.cseq, self.sseq)

    def failed_login(self, t, user="appuser"):
        """One connection, one failed authentication (PostgreSQL closes after it)."""
        self.open(t)
        self.csend(t + 0.001, startup(user))
        self.ssend(t + 0.002, error_response())

    def login(self, t, user="appuser"):
        self.open(t)
        self.csend(t + 0.001, startup(user))
        self.ssend(t + 0.002, auth_ok())
        self.ssend(t + 0.003, ready())

    def select(self, t, sql="SELECT 1", tag="SELECT 1"):
        self.csend(t, query(sql))
        self.ssend(t + 0.001, command_complete(tag))
        self.ssend(t + 0.002, ready())


def emit(path, packets):
    wrpcap(str(path), sorted(packets, key=lambda p: float(p.time)))
    print(path.name, len(packets), "frames")


def attack_251(path):
    """Three failed authentications from CLIENT_A inside the configured 10 s
    window (env threshold 3) plus two from CLIENT_B, below threshold: exactly
    one rule-251 alert."""
    packets = []
    for i in range(3):
        Flow(packets, CLIENT_A, 44000 + i, i).failed_login(0.100 + i * 0.500)
    for i in range(2):
        Flow(packets, CLIENT_B, 45000 + i, 10 + i).failed_login(0.200 + i * 0.500)
    emit(path, packets)


def attack_251_straddle(path):
    """Four failures from CLIENT_A paced so that a window anchored at the
    first failure (0.1 s) resets mid-burst: 0.1, 9.9, 10.2 and 10.8 s with the
    env window 10 s. A tumbling window counts 2+2 and never alerts; the
    sliding window holds three failures (9.9, 10.2, 10.8) at 10.8 s: exactly
    one rule-251 alert."""
    packets = []
    for i, t in enumerate([0.100, 9.900, 10.200, 10.800]):
        Flow(packets, CLIENT_A, 44000 + i, i).failed_login(t)
    emit(path, packets)


def benign_251(path):
    """Two failures from CLIENT_A (below threshold 3), then one failure far
    outside the 10 s window: no alert."""
    packets = []
    for i in range(2):
        Flow(packets, CLIENT_A, 44000 + i, i).failed_login(0.100 + i * 0.500)
    Flow(packets, CLIENT_A, 44100, 5).failed_login(30.000)
    emit(path, packets)


def attack_252_forbidden(path):
    """Successful login as the default forbidden user postgres from an
    allow-listed client: one rule-252 alert."""
    packets = []
    f = Flow(packets, CLIENT_A, 46000, 0)
    f.login(0.100, user="postgres")
    f.select(0.200)
    emit(path, packets)


def attack_252_nonallowlisted(path):
    """Successful login of an ordinary user from CLIENT_C, outside
    MMT_SEC_PG_CLIENT_ALLOWLIST: one rule-252 alert."""
    packets = []
    f = Flow(packets, CLIENT_C, 46100, 0)
    f.login(0.100, user="appuser")
    emit(path, packets)


def benign_252(path):
    """Successful login of an allow-listed application user plus a SELECT:
    no alert."""
    packets = []
    f = Flow(packets, CLIENT_A, 46200, 0)
    f.login(0.100, user="appuser")
    f.select(0.200)
    emit(path, packets)


def copy_to(flow, t, rows, row_bytes=12):
    """A COPY ... TO STDOUT exchange: query, CopyOutResponse, `rows` CopyData
    payloads of row_bytes each, CopyDone, CommandComplete 'COPY rows', Ready."""
    flow.csend(t, query("COPY t TO STDOUT"))
    flow.ssend(t + 0.001, copy_out_response())
    for i in range(rows):
        flow.ssend(t + 0.002 + i * 0.0005, copy_data(b"x" * row_bytes))
    flow.ssend(t + 0.002 + rows * 0.0005, copy_done())
    flow.ssend(t + 0.003 + rows * 0.0005, command_complete("COPY %d" % rows))
    flow.ssend(t + 0.004 + rows * 0.0005, ready())


def attack_253_rows(path):
    """COPY TO with 150 rows, exactly the env row threshold 150, in small
    CopyData payloads far below the byte threshold: the inclusive >=
    comparison makes exactly-threshold alert - one rule-253 alert."""
    packets = []
    f = Flow(packets, CLIENT_A, 47000, 0)
    f.login(0.100)
    copy_to(f, 0.300, 150)
    emit(path, packets)


def attack_253_bytes(path):
    """COPY TO whose server-to-client CopyData reaches exactly the env byte
    threshold 3200 (8 payloads of 400 bytes) while its 8 rows stay below the
    env row threshold 10000: the inclusive >= comparison makes
    exactly-threshold alert - one rule-253 alert."""
    packets = []
    f = Flow(packets, CLIENT_A, 47100, 0)
    f.login(0.100)
    f.csend(0.300, query("COPY t TO STDOUT"))
    f.ssend(0.301, copy_out_response())
    for i in range(8):
        f.ssend(0.302 + i * 0.0005, copy_data(b"y" * 400))
    f.ssend(0.310, copy_done())
    f.ssend(0.311, command_complete("COPY 8"))
    f.ssend(0.312, ready())
    emit(path, packets)


def benign_253(path):
    """A small COPY TO (3 rows, ~36 bytes, below both env thresholds) plus an
    ordinary SELECT: no alert."""
    packets = []
    f = Flow(packets, CLIENT_A, 47200, 0)
    f.login(0.100)
    f.select(0.200, "SELECT * FROM t", "SELECT 3")
    copy_to(f, 0.300, 3)
    f.select(0.500)
    emit(path, packets)


def attack_254(path):
    """CREATE ROLE, ALTER ROLE and GRANT from CLIENT_A, which is not in the env
    admin allow-list: three rule-254 alerts (one per query)."""
    packets = []
    f = Flow(packets, CLIENT_A, 48000, 0)
    f.login(0.100)
    for i, sql in enumerate(["CREATE ROLE u1 LOGIN", "ALTER ROLE u1 SUPERUSER",
                             "GRANT admins TO u1"]):
        f.csend(0.300 + i * 0.010, query(sql))
        f.ssend(0.301 + i * 0.010, command_complete(sql.rsplit(" ", 2)[0]))
        f.ssend(0.302 + i * 0.010, ready())
    emit(path, packets)


def attack_254_coalesced(path):
    """CLIENT_A, not in the env admin allow-list, sends a benign SELECT and a
    CREATE ROLE as two complete Q messages coalesced in one TCP segment. The
    plugin exposes only the first query_keyword of the packet (SELECT), so
    only rule 254's payload scan sees the CREATE ROLE: one rule-254 alert."""
    packets = []
    f = Flow(packets, CLIENT_A, 48300, 0)
    f.login(0.100)
    f.csend(0.300, query("SELECT 1") + query("CREATE ROLE u2 LOGIN"))
    f.ssend(0.301, command_complete("SELECT 1"))
    f.ssend(0.302, command_complete("CREATE ROLE"))
    f.ssend(0.303, ready())
    emit(path, packets)


def attack_254_comment(path):
    """Like attack_254_coalesced but the role-admin query's leading keyword and
    object keyword are separated by SQL whitespace and comments: a tab, a CRLF,
    a `--` line comment and a nested `/* ... */` block comment. Only rule 254's
    payload scan with comment-aware keyword skipping sees it: one alert."""
    packets = []
    f = Flow(packets, CLIENT_A, 48400, 0)
    f.login(0.100)
    sql = ("-- lead\r\n /* outer /* inner */ done */ CREATE\t-- mid\nROLE "
           "/* tail */ u3 LOGIN")
    f.csend(0.300, query("SELECT 1") + query(sql))
    f.ssend(0.301, command_complete("SELECT 1"))
    f.ssend(0.302, command_complete("CREATE ROLE"))
    f.ssend(0.303, ready())
    emit(path, packets)


def benign_254(path):
    """The same role administration from the admin-allow-listed ADMIN source,
    plus CREATE TABLE/SELECT from CLIENT_A: no alert."""
    packets = []
    f = Flow(packets, ADMIN, 48100, 0)
    f.login(0.100)
    for i, sql in enumerate(["CREATE ROLE u1 LOGIN", "GRANT admins TO u1"]):
        f.csend(0.300 + i * 0.010, query(sql))
        f.ssend(0.301 + i * 0.010, command_complete(sql.rsplit(" ", 2)[0]))
        f.ssend(0.302 + i * 0.010, ready())
    g = Flow(packets, CLIENT_A, 48200, 1)
    g.login(0.500)
    g.select(0.600, "CREATE TABLE t (id int)", "CREATE TABLE")
    g.select(0.700)
    emit(path, packets)


def attack_255(path):
    """Two failed logins from CLIENT_A then a successful appuser login, all
    inside the configured 10 s window (env minimum 2 failures): exactly one
    rule-255 alert. The two failures stay below rule 251's default
    threshold."""
    packets = []
    for i in range(2):
        Flow(packets, CLIENT_A, 44000 + i, i).failed_login(0.100 + i * 0.500)
    f = Flow(packets, CLIENT_A, 44200, 5)
    f.login(1.300, user="appuser")
    emit(path, packets)


def attack_255_single(path):
    """One failed login from CLIENT_A then a successful appuser login inside
    the window, with the env minimum lowered to 1 failure: exactly one
    rule-255 alert."""
    packets = []
    Flow(packets, CLIENT_A, 44100, 0).failed_login(0.100)
    f = Flow(packets, CLIENT_A, 44200, 5)
    f.login(0.800, user="appuser")
    emit(path, packets)


def benign_255(path):
    """Sequences that never reach the configured minimum 2 inside the 10 s
    window: a single failure then a success (one failure below the minimum),
    and two failures spaced 20 s apart - outside the window of each other -
    before a later success: no rule-255 alert."""
    packets = []
    Flow(packets, CLIENT_A, 44000, 0).failed_login(0.100)
    f = Flow(packets, CLIENT_A, 44200, 5)
    f.login(0.800, user="appuser")
    for i, t in enumerate([5.000, 25.000]):
        Flow(packets, CLIENT_B, 45000 + i, 10 + i).failed_login(t)
    g = Flow(packets, CLIENT_B, 45200, 15)
    g.login(25.800, user="appuser")
    emit(path, packets)


def attack_256(path):
    """CLIENT_C - outside the env writer allow-list - writes the configured
    sensitive tables with INSERT, UPDATE and DELETE in three simple-query
    messages: three rule-256 alerts (one per query)."""
    packets = []
    f = Flow(packets, CLIENT_C, 49000, 0)
    f.login(0.100, user="appuser")
    for i, (sql, tag) in enumerate([
            ("INSERT INTO app_users (name) VALUES ('x')", "INSERT 0 1"),
            ("UPDATE app_roles SET r = 1", "UPDATE 1"),
            ("DELETE FROM app_users WHERE id = 7", "DELETE 1")]):
        f.csend(0.300 + i * 0.010, query(sql))
        f.ssend(0.301 + i * 0.010, command_complete(tag))
        f.ssend(0.302 + i * 0.010, ready())
    emit(path, packets)


def attack_256_evasion(path):
    """CLIENT_C - outside the env writer allow-list - writes the configured
    sensitive tables in shapes that are valid PostgreSQL yet evade a naive
    qualified-name parse or the plugin's keyword extraction: whitespace and
    comments around the dot of a schema-qualified name (PostgreSQL treats
    comments as whitespace), and a leading block comment nested 18 deep -
    past the plugin keyword extractor's nesting cap, so the packet proves
    no query_keyword at all while the message type is still reported:
    four rule-256 alerts (one per query)."""
    packets = []
    f = Flow(packets, CLIENT_C, 49500, 0)
    f.login(0.100, user="appuser")
    nested = "/*" * 18 + "*/" * 18  # one empty block comment nested 18 deep
    for i, (sql, tag) in enumerate([
            ("INSERT INTO public . app_users (name) VALUES ('x')", "INSERT 0 1"),
            ("UPDATE public/*x*/./*y*/app_roles SET r = 1", "UPDATE 1"),
            (nested + " INSERT INTO app_users (name) VALUES ('x')", "INSERT 0 1"),
            ("DELETE FROM public . app_users WHERE id = 7", "DELETE 1")]):
        f.csend(0.300 + i * 0.010, query(sql))
        f.ssend(0.301 + i * 0.010, command_complete(tag))
        f.ssend(0.302 + i * 0.010, ready())
    emit(path, packets)


def benign_256(path):
    """The same sensitive-table writes from the allow-listed writer CLIENT_A,
    plus a write to a non-sensitive table from the non-writer CLIENT_C: no
    rule-256 alert."""
    packets = []
    f = Flow(packets, CLIENT_A, 49100, 0)
    f.login(0.100, user="appuser")
    for i, (sql, tag) in enumerate([
            ("INSERT INTO app_users (name) VALUES ('x')", "INSERT 0 1"),
            ("UPDATE app_roles SET r = 1", "UPDATE 1")]):
        f.csend(0.300 + i * 0.010, query(sql))
        f.ssend(0.301 + i * 0.010, command_complete(tag))
        f.ssend(0.302 + i * 0.010, ready())
    g = Flow(packets, CLIENT_C, 49200, 1)
    g.login(0.500, user="appuser")
    g.csend(0.600, query("DELETE FROM other_table WHERE id = 1"))
    g.ssend(0.601, command_complete("DELETE 1"))
    g.ssend(0.602, ready())
    emit(path, packets)


def truncation_256(path):
    """Regression capture for the over-long qualified-name truncation (the
    env file configures a sensitive table name of three 63-byte components,
    191 normalized bytes - over the 127-byte documented total, so it is
    ignored): CLIENT_C, outside the writer allow-list, writes the table
    named by only the first two components (a63.b63, 127 bytes). That is a
    different, non-configured table; an implementation that truncates the
    configured name into its two-part prefix would alert here - no alert."""
    a = "a" * 63
    b = "b" * 63
    packets = []
    f = Flow(packets, CLIENT_C, 49600, 0)
    f.login(0.100, user="appuser")
    f.csend(0.300, query("INSERT INTO %s.%s (name) VALUES ('x')" % (a, b)))
    f.ssend(0.301, command_complete("INSERT 0 1"))
    f.ssend(0.302, ready())
    emit(path, packets)


def attack_257(path):
    """CLIENT_C - outside the env copy allow-list - logs in and runs a small
    COPY TO (3 rows, far below rule 253's defaults): exactly one rule-257
    alert and no incidental rule-252/253 alert."""
    packets = []
    f = Flow(packets, CLIENT_C, 49300, 0)
    f.login(0.100, user="appuser")
    copy_to(f, 0.300, 3)
    emit(path, packets)


def benign_257(path):
    """The same small COPY TO toward the copy-allow-listed CLIENT_A: no
    rule-257 alert (and below rule 253's thresholds)."""
    packets = []
    f = Flow(packets, CLIENT_A, 49400, 0)
    f.login(0.100, user="appuser")
    copy_to(f, 0.300, 3)
    emit(path, packets)


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "check/pcap")
    out.mkdir(parents=True, exist_ok=True)
    attack_251(out / "plugin.251.auth-fail-burst.attack.pcap")
    attack_251_straddle(out / "plugin.251.auth-fail-straddle.attack.pcap")
    benign_251(out / "plugin.251.auth-fail-burst.benign.pcap")
    attack_252_forbidden(out / "plugin.252.forbidden-user.attack.pcap")
    attack_252_nonallowlisted(out / "plugin.252.non-allowlisted.attack.pcap")
    benign_252(out / "plugin.252.login.benign.pcap")
    attack_253_rows(out / "plugin.253.bulk-copy-rows.attack.pcap")
    attack_253_bytes(out / "plugin.253.bulk-copy-bytes.attack.pcap")
    benign_253(out / "plugin.253.bulk-copy.benign.pcap")
    attack_254(out / "plugin.254.role-admin.attack.pcap")
    attack_254_coalesced(out / "plugin.254.role-admin-coalesced.attack.pcap")
    attack_254_comment(out / "plugin.254.role-admin-comment.attack.pcap")
    benign_254(out / "plugin.254.role-admin.benign.pcap")
    attack_255(out / "plugin.255.auth-seq.attack.pcap")
    attack_255_single(out / "plugin.255.auth-seq-single.attack.pcap")
    benign_255(out / "plugin.255.auth-seq.benign.pcap")
    attack_256(out / "plugin.256.sensitive-write.attack.pcap")
    attack_256_evasion(out / "plugin.256.sensitive-write-evasion.attack.pcap")
    benign_256(out / "plugin.256.sensitive-write.benign.pcap")
    truncation_256(out / "plugin.256.truncation.pcap")
    attack_257(out / "plugin.257.unexpected-copy.attack.pcap")
    benign_257(out / "plugin.257.unexpected-copy.benign.pcap")


if __name__ == "__main__":
    main()
