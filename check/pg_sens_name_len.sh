#!/usr/bin/env bash
# Checks of rule 256's table-name length limits that a pcap and its expected
# alerts cannot express alone (run by `make check`):
#   a configured qualified name longer than the documented limits (a
#   normalized component of at most 63 bytes, at most 8 components, a dotted
#   normalized name of at most 127 bytes) must warn once and be ignored, and
#   neither a configured nor a parsed name may ever be truncated into a
#   shorter different name that then matches - the false positive of
#   issue #115 (a configured a63.b63.c63 used to truncate to a63.b63, so a
#   write to that other table alerted).
#
# The rule's embedded C is extracted and compiled with check/pg_sens_name_len.c,
# which drives on_load() and em_pg_sens_write_query() directly.
#
# Usage: check/pg_sens_name_len.sh
set -u
cd "$(dirname "$0")/.."
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
status=0

fail(){ echo "  => FAILED: $*"; status=1; }

echo
echo "Testing rule 256's sensitive-table name length limits (issue #115)"
RULE=rules/properties_all/256.postgresql_sensitive_table_write.xml
perl -0777 -ne 'print $1 if /<!\[CDATA\[(.*?)\]\]>/s' "$RULE" > "$TMP/rule256.c"
if gcc -O2 -DRULE_C="\"$TMP/rule256.c\"" -o "$TMP/rule256" check/pg_sens_name_len.c; then
	"$TMP/rule256" || fail "rule 256 truncates an over-long configured or parsed table name into a different name that matches"
else
	fail "cannot compile check/pg_sens_name_len.c"
fi

exit $status
