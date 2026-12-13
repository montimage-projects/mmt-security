#!/usr/bin/env bash
# Verify the opt-in alert aggregation mode on the deterministic rule-66 burst
# capture. The default mode must emit all six alerts; a 1 s window must emit
# three: the first alert, one alert after the window carrying suppressed=2,
# and the shutdown flush of the tail carrying suppressed=1.
set -u

cd "$(dirname "$0")/.."
root=$PWD
bin=${1:-$root/mmt_sec_standalone}
case $bin in
	/*) ;;
	*) bin=$root/${bin#./} ;;
esac
pcap=$root/check/aggregation/66.urg_burst.pcap

if [ ! -x "$bin" ]; then
	echo "  => not found executable: $bin"
	exit 1
fi
if [ ! -f "$pcap" ]; then
	echo "  => not found aggregation capture: $pcap"
	exit 1
fi

run_case() {
	window=$1
	dir=$(mktemp -d /tmp/mmt-sec-aggregation.XXXXXX)
	ln -s "$root/rules" "$dir/rules"
	cat > "$dir/mmt-security.conf" <<-EOF
	input.max_message_size 32824
	output.aggregate_window_ms $window
	EOF
	(
		cd "$dir" || exit 1
		"$bin" -t "$pcap" -f "$dir/" >stdout.log 2>stderr.log
	)
	rc=$?
	if [ $rc -ne 0 ]; then
		echo "  => mmt_sec_standalone failed with window $window (exit $rc)" >&2
		cat "$dir/stdout.log" "$dir/stderr.log" >&2
		rm -rf "$dir"
		exit 1
	fi
	for f in "$dir"/mmt-security-*.csv; do
		if [ -f "$f" ]; then
			printf '%s\n' "$f"
			return 0
		fi
	done
	echo "  => no CSV output with window $window" >&2
	cat "$dir/stdout.log" "$dir/stderr.log" >&2
	rm -rf "$dir"
	exit 1
}

off_csv=$(run_case 0)
on_csv=$(run_case 1000)
neg_csv=$(run_case -1)
bad_csv=$(run_case 1000junk)

OFF_CSV=$off_csv ON_CSV=$on_csv NEG_CSV=$neg_csv BAD_CSV=$bad_csv python3 - <<'PY'
import os
import re
import sys


def rows66(path):
    # The execution trace JSON is intentionally not CSV-quoted, so csv.reader
    # would treat some JSON strings as CSV fields and strip their quotes. The
    # first eight commas are nevertheless structural: split only there and keep
    # the rest of the line byte-for-byte.
    rows = []
    with open(path) as f:
        for line in f:
            row = line.rstrip("\n").split(",", 8)
            if len(row) == 9 and row[4] == "66":
                rows.append(row)
    return rows


def trace_text(row):
    return row[8]


def event_time(row):
    match = re.search(r'"timestamp":([0-9]+(?:\.[0-9]+)?)', trace_text(row))
    return match.group(1) if match else None


off = rows66(os.environ["OFF_CSV"])
on = rows66(os.environ["ON_CSV"])
neg = rows66(os.environ["NEG_CSV"])
bad = rows66(os.environ["BAD_CSV"])
errors = []
if len(off) != 6:
    errors.append(f"off: expected 6 rule-66 alerts, got {len(off)}")
if [row[4:] for row in neg] != [row[4:] for row in off]:
    errors.append("negative window: output differs from the disabled default")
if [row[4:] for row in bad] != [row[4:] for row in off]:
    errors.append("malformed window: output differs from the disabled default")
if any("mmt-sec aggregation" in row[7] or "alert_aggregation" in trace_text(row) for row in off):
    errors.append("off: aggregation metadata is present")
if len(on) != 3:
    errors.append(f"on: expected 3 emitted rule-66 alerts, got {len(on)}")
if len(off) == 6 and len(on) == 3:
    if on[0][4:] != off[0][4:]:
        errors.append("on: first alert differs from the unaggregated first alert")
    if event_time(on[0]) != "1798201000.000000":
        errors.append(f"on: first alert time is {event_time(on[0])}, not 1798201000.000000")
    if "2 suppressed since previous emitted alert" not in on[1][7]:
        errors.append("on: second alert does not carry suppressed count 2 in its description")
    if '"alert_aggregation":{"suppressed":2,"window_ms":1000}' not in trace_text(on[1]):
        errors.append("on: second alert does not carry suppressed count 2 in its trace metadata")
    if event_time(on[1]) != "1798201001.200000":
        errors.append(f"on: second alert time is {event_time(on[1])}, not 1798201001.200000")
    if "1 suppressed since previous emitted alert" not in on[2][7]:
        errors.append("on: shutdown flush does not carry suppressed count 1 in its description")
    if '"alert_aggregation":{"suppressed":1,"window_ms":1000}' not in trace_text(on[2]):
        errors.append("on: shutdown flush does not carry suppressed count 1 in its trace metadata")
    if event_time(on[2]) != "1798201001.400000":
        errors.append(f"on: shutdown flush time is {event_time(on[2])}, not 1798201001.400000")
    suppressed_total = 0
    for row in on:
        match = re.search(r'"alert_aggregation":\{"suppressed":(\d+),"window_ms":1000\}', trace_text(row))
        if match:
            suppressed_total += int(match.group(1))
    if len(on) + suppressed_total != len(off):
        errors.append(
            f"on: emitted alerts plus suppressed counts account for {len(on) + suppressed_total} verdicts, not {len(off)}"
        )

if errors:
    for error in errors:
        print("  => FAILED:", error)
    sys.exit(1)
print("  => alert aggregation off/on behavior OK")
PY
rc=$?

rm -rf "$(dirname "$off_csv")" "$(dirname "$on_csv")" "$(dirname "$neg_csv")" "$(dirname "$bad_csv")"
exit $rc
