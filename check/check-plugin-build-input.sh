#!/usr/bin/env bash
# Plugin build-input invalidation check (fork #77 review), run by `make check`
# as check-plugin-build-input when the Modbus, S7comm and MQTT plugins are
# installed.
#
# In a scratch copy of the tree (the checked build outputs are untouched), with
# MMT_DPI_PLUGINS_DIR pointing at a scratch plugin directory:
#   - build compile_rule without the three protocol plugins;
#   - copy the three plugins into the same directory without cleaning: the next
#     make must regenerate src/dpi/mmt_dpi.h, rebuild compile_rule's objects,
#     compile rules/233.modbus_unauthorized_write.so, and the plugin check rows
#     must be part of `make check` and pass;
#   - remove the three plugins without cleaning: the next make must regenerate
#     the stock header, rebuild compile_rule and every shipped rule, remove
#     every generated rules/*.so of rules 233-240 (their .xml lives in
#     rules/properties_all/, so nothing else deletes them), and the plugin
#     rows must be absent from `make check` again.
# On a Makefile whose build signature does not observe the effective plugin
# directory, the first exposure leg reuses compile_rule objects embedding the
# stock protocol table and rule 233 fails with "Protocol MODBUS_EXAMPLE has not
# implemented yet".
#
# Usage: check/check-plugin-build-input.sh <effective-plugin-dir>
set -u
ORIG_PWD=$PWD
cd "$(dirname "$0")/.." || exit 1
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
status=0
fail(){ echo "  => FAILED: $*"; status=1; }

# a relative $(MMT_DPI_DIR) - on make's command line (it rides MAKEFLAGS)
# or in the environment - resolves only from the caller's directory; the
# makes run inside the scratch copy inherit it, so hand them the resolved
# absolute path (same MAKEFLAGS treatment as check-rule-deps.sh)
case ${MAKEFLAGS-} in
*MMT_DPI_DIR=*)
	d=${MAKEFLAGS##*MMT_DPI_DIR=} d=${d%% *}
	case $d in
	''|/*) ;;
	*) MAKEFLAGS=$(printf '%s' "$MAKEFLAGS" | sed "s|MMT_DPI_DIR=[^ ]*|MMT_DPI_DIR=$(readlink -f "$ORIG_PWD/$d")|g")
		export MAKEFLAGS ;;
	esac ;;
esac
case ${MMT_DPI_DIR-} in
''|/*) ;;
*) MMT_DPI_DIR=$(readlink -f "$ORIG_PWD/$MMT_DPI_DIR"); export MMT_DPI_DIR ;;
esac

PLUGIN_DIR=${1:-}
REQUIRED="libmmt_tcpip.so mmtp_modbus_example.so mmtp_s7comm_ext_example.so mmtp_mqtt_ext_example.so"
missing=0
for so in $REQUIRED; do
	[ -n "$PLUGIN_DIR" ] && [ -f "$PLUGIN_DIR/$so" ] || missing=1
done
if [ "$missing" -ne 0 ]; then
	echo "  => SKIPPED: the Modbus, S7comm and MQTT plugin libraries are not installed"
	exit 0
fi

echo
echo "Testing that changing the effective plugin set rebuilds the DPI-dependent objects"

JOBS=${PLUGIN_BUILD_INPUT_JOBS:-$(nproc 2>/dev/null || echo 4)}
B="$TMP/build"
P="$TMP/plugins"
mkdir "$B" "$P"
for d in Makefile src rules check mmt-security.conf; do
	cp -a "$d" "$B/" || exit 1
done
# stale outputs of the source dir must not leak into the scratch build
find "$B" -name "*.o" -delete
rm -f "$B"/mmt_sec_standalone "$B"/mmt_sec_server "$B"/compile_rule \
	"$B"/rule_info "$B"/rules/*.so "$B"/.build-flavor

# Start from the same plugin directory content minus the conditional protocol
# plugins (the three issue53 ones and the issue103 PostgreSQL one): SDK
# plugins such as libmmt_tcpip.so stay constant across both legs, so the
# signature change isolates the protocol-plugin exposure/removal. Keeping
# mmtp_postgresql_example.so out also keeps rules 251-257 unbuilt, so the
# reverse leg's `find -newer` count stays the shipped-rule total.
shopt -s nullglob
for f in "$PLUGIN_DIR"/*.so; do
	base=${f##*/}
	case $base in
	mmtp_modbus_example.so|mmtp_s7comm_ext_example.so|mmtp_mqtt_ext_example.so|mmtp_postgresql_example.so) ;;
	*) cp -a "$f" "$P/" || exit 1 ;;
	esac
done

run_make(){ # log-name make-args...
	local name=$1; shift
	( cd "$B" && env MMT_DPI_PLUGINS_DIR="$P" make MMT_DPI_PLUGINS_DIR="$P" "$@" ) > "$TMP/make.$name.log" 2>&1 || {
		cat "$TMP/make.$name.log"; fail "$name build failed"; exit 1; }
}

object_compiles(){ # log-name
	grep -c '^\[COMPILE\] .*\.o$' "$TMP/make.$1.log"
}

make_var(){ # variable-name - read one simple variable of the scratch makefile
	( cd "$B" && env MMT_DPI_PLUGINS_DIR="$P" make MMT_DPI_PLUGINS_DIR="$P" -pn check 2>/dev/null ) | \
		awk -v v="$1" '$0 ~ "^" v " := " {sub("^" v " := ", ""); print; exit} \
			$0 ~ "^" v " = " {sub("^" v " = ", ""); print; exit}'
}

row_listed(){ # row names-string
	case " $2 " in
	*" $1 "*) return 0 ;;
	*) return 1 ;;
	esac
}

expected_objects=$(( $(find "$B"/src/lib -name '*.c' | wc -l) + 1 ))  # LIB_OBJS + main_gen_plugin.o

# leg 1: settle a stock build. The generated header must not know the plugin
# protocol yet; this is the state the review finding reproduced.
run_make stock -j"$JOBS" compile_rule
if grep -q 'MODBUS_EXAMPLE' "$B/src/dpi/mmt_dpi.h"; then
	fail "stock leg: src/dpi/mmt_dpi.h already contains MODBUS_EXAMPLE"
fi

# leg 2: expose the plugins in the same effective directory without cleaning.
# The content signature must move .build-flavor, regenerate the header and
# rebuild exactly the compile_rule objects before the rule compile runs.
stamp_before=$(sha256sum "$B/.build-flavor" 2>/dev/null | cut -d' ' -f1)
for so in mmtp_modbus_example.so mmtp_s7comm_ext_example.so mmtp_mqtt_ext_example.so; do
	cp -a "$PLUGIN_DIR/$so" "$P/" || exit 1
done
run_make expose -j"$JOBS" rules/233.modbus_unauthorized_write.so
stamp_after=$(sha256sum "$B/.build-flavor" 2>/dev/null | cut -d' ' -f1)
[ "$stamp_before" != "$stamp_after" ] || \
	fail "exposing the plugins left .build-flavor unchanged"
n=$(object_compiles expose)
[ "$n" -eq "$expected_objects" ] || \
	fail "exposing the plugins rebuilt $n compile_rule objects, expected $expected_objects"
grep -q 'MODBUS_EXAMPLE' "$B/src/dpi/mmt_dpi.h" || \
	fail "exposing the plugins did not regenerate a MODBUS_EXAMPLE-aware header"
[ -f "$B/rules/233.modbus_unauthorized_write.so" ] || \
	fail "exposing the plugins did not build rules/233.modbus_unauthorized_write.so"

# The rows must now be part of make check (the same conditional as before),
# then build the engine and run every plugin row once, sequentially: the row
# recipes share /tmp/mmt-security*.csv. The expected row list is read from the
# makefile rather than the pcap glob because the plugin rows are conditional
# on the effective plugin directory.
names=$(make_var NAMES)
rows=()
for row in $(make_var ISSUE53_TEST_NAMES); do
	rows+=("$row")
	row_listed "$row" "$names" || fail "exposed plugins: $row is not part of make check"
done
[ "${#rows[@]}" -gt 0 ] || fail "exposed plugins: ISSUE53_TEST_NAMES is empty"
run_make plugin-prepare -j"$JOBS" _prepare
row_targets=()
for row in "${rows[@]}"; do
	row_targets+=("_check.$row")
done
run_make plugin-rows -j1 "${row_targets[@]}"

# leg 3: remove the plugins without cleaning. The reverse signature change
# must rebuild compile_rule and the shipped rules against the stock header,
# while the conditional plugin rows disappear from make check.
rm -f "$P"/mmtp_modbus_example.so "$P"/mmtp_s7comm_ext_example.so "$P"/mmtp_mqtt_ext_example.so
stamp_before=$(sha256sum "$B/.build-flavor" 2>/dev/null | cut -d' ' -f1)
touch "$TMP/reverse.marker"
# keep the reference strictly older than anything the rebuild writes, even on
# a filesystem with one-second timestamps
sleep 1
run_make reverse -j"$JOBS" compile_rule sample_rules
stamp_after=$(sha256sum "$B/.build-flavor" 2>/dev/null | cut -d' ' -f1)
[ "$stamp_before" != "$stamp_after" ] || \
	fail "removing the plugins left .build-flavor unchanged"
n=$(object_compiles reverse)
[ "$n" -eq "$expected_objects" ] || \
	fail "removing the plugins rebuilt $n compile_rule objects, expected $expected_objects"
if grep -q 'MODBUS_EXAMPLE' "$B/src/dpi/mmt_dpi.h"; then
	fail "removing the plugins did not regenerate the stock header"
fi
total=$(find "$B"/rules -maxdepth 1 -name '*.xml' | wc -l)
n=$(find "$B"/rules -maxdepth 1 -name '*.so' -newer "$TMP/reverse.marker" | wc -l)
[ "$n" -eq "$total" ] || \
	fail "removing the plugins regenerated $n shipped rules, expected all $total"
names=$(make_var NAMES)
for row in "${rows[@]}"; do
	row_listed "$row" "$names" && fail "removed plugins: $row is still part of make check"
done
# rules 233-240 cannot be rebuilt on stock - their .xml is under
# rules/properties_all/ - so the build must delete their generated .so:
# left behind they would still be loaded from rules/ and shipped by
# copy_files against a header that no longer knows their attribute ids.
for so in $(make_var ISSUE53_RULE_SO); do
	[ ! -e "$B/$so" ] || fail "removed plugins: stale artifact $so survived the stock rebuild"
done

if [ "$status" -eq 0 ]; then
	echo "  => OK: exposing and removing plugin .so files invalidates the DPI-dependent build"
fi
exit $status
