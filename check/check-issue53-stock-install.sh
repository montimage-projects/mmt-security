#!/usr/bin/env bash
# Stock build/install/package coverage of the conditional plugin rules
# 233-240 (fork issue #82), run by `make check` as
# check-issue53-stock-install.
#
# In a scratch copy of the tree, with MMT_DPI_PLUGINS_DIR pointing at a
# scratch plugin directory:
#   - without the conditional protocol plugins (Modbus/S7comm/MQTT and
#     PostgreSQL), `make` and `make install`
#     succeed, print the one-line skip notices once, install only the stock
#     rules, and a repeated `make` rebuilds nothing;
#   - when the three plugins are available, exposing them without cleaning
#     makes the next stock `make` compile rules 233-240, `make install`
#     installs the stock rules plus these eight conditional rules, a repeated
#     `make` rebuilds nothing, and the deb
#     (and rpm when rpmbuild is available) contains the plugin rules.
# The scratch INSTALL_DIR is private to the check; the dependency graph and
# the staging paths under test are the stock ones.
#
# Usage: check/check-issue53-stock-install.sh <effective-plugin-dir>
set -u
ORIG_PWD=$PWD
cd "$(dirname "$0")/.." || exit 1
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
status=0
fail(){ echo "  => FAILED: $*"; status=1; }

# As in check-plugin-build-input.sh: a relative MMT_DPI_DIR riding MAKEFLAGS
# or the environment resolves from the caller's directory, not the scratch copy.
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
if [ -z "$PLUGIN_DIR" ] || [ ! -f "$PLUGIN_DIR/libmmt_tcpip.so" ]; then
	echo "  => SKIPPED: libmmt_tcpip.so is not installed; stock install check skipped"
	exit 0
fi

echo
echo "Testing stock make/install/package behavior of the conditional plugin rules"

JOBS=${ISSUE53_STOCK_JOBS:-$(nproc 2>/dev/null || echo 4)}
B="$TMP/build"
P="$TMP/plugins"
I="$TMP/install"
mkdir "$B" "$P"
for d in Makefile src rules mmt-security.conf; do
	cp -a "$d" "$B/" || exit 1
done
# stale outputs of the source dir must not leak into the scratch build
find "$B" -name "*.o" -delete
rm -f "$B"/mmt_sec_standalone "$B"/mmt_sec_server "$B"/compile_rule \
	"$B"/rule_info "$B"/rules/*.so "$B"/.build-flavor

# Start from the effective plugin directory without the conditional protocol
# plugins (the three issue53 ones and the issue103 PostgreSQL one). SDK
# plugins, libmmt_tcpip.so first, stay constant across both legs.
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
	( cd "$B" && env MMT_DPI_PLUGINS_DIR="$P" \
		make MMT_DPI_PLUGINS_DIR="$P" INSTALL_DIR="$I" NEED_ROOT_PERMISSION= "$@" ) \
		> "$TMP/make.$name.log" 2>&1 || {
		cat "$TMP/make.$name.log"; fail "$name build failed"; exit 1; }
}

count_rules(){ # directory
	find "$1" -maxdepth 1 -type f -name '*.so' | wc -l
}

count_issue53(){ # directory
	find "$1" -maxdepth 1 -type f -name '*.so' -printf '%f\n' | \
		grep -c -E '^(233|234|235|236|237|238|239|240)\.' || true
}

# The stock rule count follows this checkout instead of hard-coding 94;
# the conditional rules are always the eight 233-240 outputs.
STOCK_RULE_COUNT=$(find "$B/rules" -maxdepth 1 -type f -name '*.xml' | wc -l)
ISSUE53_RULE_COUNT=8
EXPECTED_STOCK_COUNT=$STOCK_RULE_COUNT
EXPECTED_PLUGIN_COUNT=$((STOCK_RULE_COUNT + ISSUE53_RULE_COUNT))

skip_lines(){ # log-name
	grep -c -F '[SKIP] rules 233-240: required MMT-DPI plugin libraries are not installed' \
		"$TMP/make.$1.log" || true
}

skip_lines_pg(){ # log-name
	grep -c -F '[SKIP] rules 251-254: required MMT-DPI plugin libraries are not installed' \
		"$TMP/make.$1.log" || true
}

fail_on_rebuild(){ # log-name context
	if grep -q -E '^\[COMPILE\]|^\[RE-COMPILE\]|^\[ARCHIVE\]|^\[LIBRARY\]|^>>> Generate|INFO_SEC: Encoded' \
		"$TMP/make.$1.log"; then
		cat "$TMP/make.$1.log"
		fail "$2: a repeated make rebuilt something"
	fi
}

# Leg 1, stock plugins: both stock entry points succeed, the skip notice is
# exactly one line of each invocation, and the staged installation has no
# conditional rule. The first build compiles the engine; the second must not.
run_make stock-first -j"$JOBS"
[ "$(count_issue53 "$B/rules")" -eq 0 ] || \
	fail "stock make: conditional rules were built without their plugins"
[ "$(skip_lines stock-first)" -eq 1 ] || \
	fail "stock make: expected one skip line, got $(skip_lines stock-first)"
[ "$(skip_lines_pg stock-first)" -eq 1 ] || \
	fail "stock make: expected one postgresql skip line, got $(skip_lines_pg stock-first)"
run_make stock-second -j1
fail_on_rebuild stock-second "stock plugins"
[ "$(skip_lines stock-second)" -eq 1 ] || \
	fail "repeated stock make: expected one skip line, got $(skip_lines stock-second)"
[ "$(skip_lines_pg stock-second)" -eq 1 ] || \
	fail "repeated stock make: expected one postgresql skip line, got $(skip_lines_pg stock-second)"
run_make stock-install -j"$JOBS" install
[ "$(skip_lines stock-install)" -eq 1 ] || \
	fail "stock make install: expected one skip line, got $(skip_lines stock-install)"
[ "$(skip_lines_pg stock-install)" -eq 1 ] || \
	fail "stock make install: expected one postgresql skip line, got $(skip_lines_pg stock-install)"
[ -d "$I/rules" ] || fail "stock make install: $I/rules is missing"
if [ -d "$I/rules" ]; then
	[ "$(count_rules "$I/rules")" -eq "$EXPECTED_STOCK_COUNT" ] || \
		fail "stock make install: installed $(count_rules "$I/rules") rules, expected $EXPECTED_STOCK_COUNT"
	[ "$(count_issue53 "$I/rules")" -eq 0 ] || \
		fail "stock make install: conditional rules were installed without their plugins"
fi

# Leg 2, protocol plugins exposed in the same effective directory. When the
# caller's environment does not have them this leg is impossible and skipped;
# the stock leg above still ran.
missing=0
for so in mmtp_modbus_example.so mmtp_s7comm_ext_example.so mmtp_mqtt_ext_example.so; do
	[ -f "$PLUGIN_DIR/$so" ] || missing=1
done
if [ "$missing" -ne 0 ]; then
	echo "  => SKIPPED: the Modbus, S7comm and MQTT plugin libraries are not installed; plugin install leg skipped"
else
	for so in mmtp_modbus_example.so mmtp_s7comm_ext_example.so mmtp_mqtt_ext_example.so; do
		cp -a "$PLUGIN_DIR/$so" "$P/" || exit 1
	done

	run_make plugin-first -j"$JOBS"
	[ "$(count_issue53 "$B/rules")" -eq "$ISSUE53_RULE_COUNT" ] || \
		fail "plugin make: built $(count_issue53 "$B/rules") conditional rules, expected $ISSUE53_RULE_COUNT"
	[ "$(skip_lines plugin-first)" -eq 0 ] || \
		fail "plugin make: skip notice printed although the plugins are installed"
	run_make plugin-second -j1
	fail_on_rebuild plugin-second "plugins installed"
	run_make plugin-install -j"$JOBS" install
	[ -d "$I/rules" ] || fail "plugin make install: $I/rules is missing"
	if [ -d "$I/rules" ]; then
		[ "$(count_rules "$I/rules")" -eq "$EXPECTED_PLUGIN_COUNT" ] || \
			fail "plugin make install: installed $(count_rules "$I/rules") rules, expected $EXPECTED_PLUGIN_COUNT"
		[ "$(count_issue53 "$I/rules")" -eq "$ISSUE53_RULE_COUNT" ] || \
			fail "plugin make install: installed $(count_issue53 "$I/rules") conditional rules, expected $ISSUE53_RULE_COUNT"
	fi

	# deb uses the staging paths copy_files produced. It is checked when the
	# dpkg tooling is installed; its absence does not make the rest of make
	# check unusable on a non-dpkg system.
	if command -v dpkg-deb >/dev/null 2>&1 && command -v dpkg-shlibdeps >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then
		run_make plugin-deb -j"$JOBS" deb
		deb=$(find "$B" -maxdepth 1 -type f -name 'mmt-security_*.deb' -print -quit)
		[ -n "$deb" ] || fail "make deb produced no package"
		if [ -n "$deb" ]; then
			n=$(dpkg-deb -c "$deb" 2>/dev/null | grep -c -E '/rules/[^/]+\.so$' || true)
			[ "$n" -eq "$EXPECTED_PLUGIN_COUNT" ] || fail "make deb packaged $n rules, expected $EXPECTED_PLUGIN_COUNT"
			n=$(dpkg-deb -c "$deb" 2>/dev/null | grep -c -E '/rules/(233|234|235|236|237|238|239|240)\.[^/]+\.so$' || true)
			[ "$n" -eq "$ISSUE53_RULE_COUNT" ] || fail "make deb packaged $n conditional rules, expected $ISSUE53_RULE_COUNT"
		fi
	else
		echo "  => SKIPPED: dpkg tooling is not installed; deb package leg skipped"
	fi

	# rpm uses the same copy_files staging. It is checked when the tooling is
	# installed; its absence does not make the rest of make check unusable.
	if command -v rpmbuild >/dev/null 2>&1 && command -v rpm >/dev/null 2>&1; then
		run_make plugin-rpm -j"$JOBS" rpm
		rpmfile=$(find "$B" -maxdepth 1 -type f -name 'mmt-security_*.rpm' -print -quit)
		[ -n "$rpmfile" ] || fail "make rpm produced no package"
		if [ -n "$rpmfile" ]; then
			n=$(rpm -qlp "$rpmfile" 2>/dev/null | grep -c -E '/rules/[^/]+\.so$' || true)
			[ "$n" -eq "$EXPECTED_PLUGIN_COUNT" ] || fail "make rpm packaged $n rules, expected $EXPECTED_PLUGIN_COUNT"
			n=$(rpm -qlp "$rpmfile" 2>/dev/null | grep -c -E '/rules/(233|234|235|236|237|238|239|240)\.[^/]+\.so$' || true)
			[ "$n" -eq "$ISSUE53_RULE_COUNT" ] || fail "make rpm packaged $n conditional rules, expected $ISSUE53_RULE_COUNT"
		fi
	else
		echo "  => SKIPPED: rpmbuild is not installed; rpm package leg skipped"
	fi
fi

if [ "$status" -eq 0 ]; then
	echo "  => OK: stock make/install/package follows the conditional plugin rules"
fi
exit $status
