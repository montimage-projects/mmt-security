# HTTP and HTTP/2 check captures

Generators of the captures of the HTTP rules 33, 38, 69, 70, 71, 77 and the
HTTP/2 rules 97, 98. Every capture is crafted with scapy, without randomness
(the 5Greplay-like tails of `98.http2_fuzzing.pcap` use a fixed seed), so a run
rebuilds the committed files byte for byte:

    python3 gen_http1.py ../../pcap    # 33.38.trojan_wannacry, 69.70.http_double_encoding,
                                       # 71.http_version, 77.log4shell_variants
    python3 gen_h2.py ../../pcap       # 97.http2_hpack_bomb, 98.http2_fuzzing
    python3 gen_review.py ../../pcap   # 33.trojan_generic_uris_benign, 71.http_body_continuation,
                                       # 97.http2_state_evasion, 97.http2_hpack_table_size_zero,
                                       # 98.http2_state_evasion, 98.http2_fuzzing_benign_json,
                                       # 97.98.http2_conn_table, 97.98.http2_tcp_flags
    python3 gen_issue102_http.py ../../pcap  # 249.http_auth_brute_force: burst/slow/pipelined/interim/
                                           # direction/chunked/head attacks, benign and overlap.benign;
                                           # 250.http_large_download: single/cumulative/interim/
                                           # direction/chunked attacks, benign, overlap.benign,
                                           # head.benign and chunked.benign;
                                           # 249_250: malformed_cl.benign and upgrade.benign

`gen_http1.py` and `gen_h2.py` come from fork PR #12, `gen_review.py` from the
fixes of its two reviews. `gen_issue102_http.py` covers rules 249 and 250
(issue #102): bursts and low-and-slow auth failures, an in-order pipelined
request/response join over mixed auth and non-auth paths, a segmented API
response over the single-body limit, repeated bulk downloads over the
cumulative limit, and focused regressions for overlap-extending
retransmissions, interim/no-body responses, direction chosen by the
established 4-tuple, bodyless HEAD responses carrying Content-Length, and
chunked keep-alive responses split across TCP segments (only decoded chunk
data counts as rule-250 body bytes, and the terminal chunk resynchronizes the
stream). Two combined `249_250.*` benign captures cover both rules at once:
`249_250.http_malformed_cl.benign` exercises strict Content-Length validation
(a `200` with the conflicting `Content-Length: 5, 7` must fail the direction
closed so the forged large `401` behind it is never parsed; the old
numeric-prefix parser reached both lowered thresholds) and
`249_250.http_upgrade.benign` exercises the 101 upgrade (the forged `401`
bytes behind the `101` header block are opaque tunnel bytes; the old
interim-1xx handling alerted on both rules). Both expect no alert.
`250.http_large_download.cumulative.attack` runs with
`MMT_SEC_HTTP_DL_CUM_LIMIT=8192` from its `check/pcap/*.env` file so the
capture stays small while exercising the configurable limit; the small
regression captures likewise lower the rule-249 failure or rule-250 body limit
through their `check/pcap/*.env` files. `big_session()` segments a response
body at a fixed MSS and can send one chunk twice, while `offset_session()`
gives every payload segment an explicit sequence offset for the overlap cases.
Each script comments every case: what it tests, and whether the rule must alert.

The expected files list only the alerts of the rules a capture tests, so
`make check` ignores the alerts of the other rules on it.

`97.98.http2_conn_table` runs with `MMT_SEC_HTTP2_SEED=1`, from
`check/pcap/97.98.http2_conn_table.env` (`make check` reads the environment
variables of a capture from `check/pcap/X.env`): with this seed, the
connections of each of its cases fall in one set of the connection table of
rules 97 and 98, so the capture tests the ways and the LRU replacement.
`h2_set()` in `gen_review.py` computes the set of a connection.

`97.98.http2_tcp_flags` tests when rules 97 and 98 take a segment that
starts with the connection preface for a new connection on the same 4-tuple:
after a FIN (with ACK, without SYN, acknowledging only data that the server
sent) or an RST of the client at its next sequence number, or a SYN-ACK
of the server, but not after a SYN alone, an RST or a FIN at another sequence
number, a FIN of the server, a SYN-ACK for another sequence number, or a FIN
that the server drops (without ACK, with SYN, or acknowledging data that the
server never sent).

`check/check-csv-env.sh` (run by `make check`) checks that `make _csv.X`
rewrites `check/expect/X.csv` with the variables of `check/pcap/X.env`, as
`make _check.X` reads it.

`check/h2_thread_leak.sh` runs rules 97 and 98 with 2 verification threads
(`-c`) under valgrind and fails if their per-thread state leaks at exit. It is
outside `make check`, as it needs valgrind: `make check-valgrind` runs it, and
so does the CI after `make check`.
