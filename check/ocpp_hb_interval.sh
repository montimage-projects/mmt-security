#!/usr/bin/env bash
# Checks of rule 232's instructed-vs-observed Heartbeat interval logic that a
# pcap and its expected alerts cannot express alone (run by `make check`):
# the on_load settings and their invalid values, the interval learned from a
# BootNotification answer, jitter-compliant, persistently too-slow and
# persistently too-fast Heartbeats, an accepted vs rejected ChangeConfiguration,
# a changed interval starting over, the fail-open cases (no instructed
# interval, malformed payloads) and the independence of two connections - and
# that flood-rate Heartbeats stay silent, rule 230's domain (issues #117, #120).
#
# The rule's embedded C is extracted and compiled with check/ocpp_hb_interval.c,
# which drives on_load() and em_ocpp_hb_interval() directly, so this check runs
# with or without the OCPP plugin.
#
# Usage: check/ocpp_hb_interval.sh
set -u
cd "$(dirname "$0")/.."
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
status=0

fail(){ echo "  => FAILED: $*"; status=1; }

echo
echo "Testing rule 232's heartbeat interval deviation logic (issues #117, #120)"
RULE=rules/properties_all/232.ocpp_heartbeat_interval_deviation.xml
perl -0777 -ne 'print $1 if /<!\[CDATA\[(.*?)\]\]>/s' "$RULE" > "$TMP/rule232.c"
if gcc -O2 -Wall -DRULE_C="\"$TMP/rule232.c\"" -o "$TMP/rule232" check/ocpp_hb_interval.c; then
	"$TMP/rule232" || fail "rule 232's interval learning or deviation logic is broken"
else
	fail "cannot compile check/ocpp_hb_interval.c"
fi

exit $status
