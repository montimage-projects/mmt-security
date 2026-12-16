#!/usr/bin/env bash
# Fails when excluding rules reorders the surviving ones.
#
# mmt_single_sec_process() (src/lib/mmt_single_security.c) verifies the rules
# in the order of the engine's rules array, so the alerts of several rules
# firing on the same packet are emitted in that order. _filter_rules()
# (src/lib/mmt_security.c) must remove the excluded rules without reordering
# the survivors: with the former swap-removal the survivors' order depended
# on the whole set of loaded rules, so loading an unrelated rule — even one
# that never alerts, e.g. rules 248-250 on the dicom_segmenting_attacks
# capture — could reorder simultaneous alerts and break `make check`
# differently with and without the optional plugins.
#
# The check pins the invariant: the rules surviving -x MASK are exactly the
# loaded rules minus the excluded ids, in the same relative order.
#
# Usage: check/check-rule-order.sh (run by `make check`)
set -u
cd "$(dirname "$0")/.." || exit 1

BIN=./mmt_sec_standalone
# the exclusion mask of check/pcap/dicom_segmenting_attacks.opt, whose
# simultaneous alerts of rules 208 and 226 exposed the reordering
MASK="1-199,203-207,210-212,214,215,217,218,222,225,229"

if [ ! -x "$BIN" ]; then
	echo "check-rule-order: $BIN not found or not executable"
	exit 1
fi

# ids of the rules printed by `-l`, in their execution order
rule_ids() {
	"$@" 2>/dev/null | sed -n 's/.*Rule id: \([0-9][0-9]*\).*/\1/p'
}

# expansion of the number ranges of MASK, one id per line
expand_mask() {
	local part a b i
	local IFS=','
	for part in $MASK; do
		case "$part" in
		*-*)
			a=${part%%-*}
			b=${part##*-}
			for (( i=a; i<=b; i++ )); do echo "$i"; done
			;;
		*)
			echo "$part"
			;;
		esac
	done
}

full=$(rule_ids "$BIN" -l)
if [ -z "$full" ]; then
	echo "check-rule-order: no rule loaded, cannot check the order"
	exit 1
fi

filtered=$(rule_ids "$BIN" -x "$MASK" -l)

# expected survivors: the loaded rules minus the excluded ids, same order
expected=$(printf '%s\n' "$full" | awk 'NR==FNR { excluded[$1]=1; next } !($1 in excluded)' \
	<(expand_mask) -)

if [ "$filtered" != "$expected" ]; then
	echo "check-rule-order: FAIL: excluding rules reordered the survivors"
	echo "--- expected survivors (load order) ---"
	printf '%s\n' "$expected"
	echo "--- actual survivors ---"
	printf '%s\n' "$filtered"
	exit 1
fi

echo "Excluding rules keeps the surviving rules in their loading order"
exit 0
