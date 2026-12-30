#!/bin/sh
# Checks the output of a REAL collection on Linux, macOS or FreeBSD: seals, contents and what
# failed. It collects nothing itself: run artifact-extract.sh as root first, on a machine you
# can afford to, and then, being able to read the result:
#
#     sh tests/test-real-run.sh <output folder> <exit code of the collector>

OUT=$1; RC=${2:-0}; FAILURES=0
check() { # <description> <command...>
    _d="$1"; shift
    if "$@"; then echo "  PASS  $_d"; else
        echo "  FAIL  $_d"; FAILURES=$((FAILURES+1))
        [ -n "$GITHUB_ACTIONS" ] && echo "::error::$_d"
    fi
}
# shellcheck disable=SC2329  # used by sealed
sum_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1
    elif command -v sha256 >/dev/null 2>&1; then sha256 -q < "$1"
    else shasum -a 256 < "$1" | cut -d' ' -f1; fi
}
# shellcheck disable=SC2329  # passed to check by name
sealed() { [ -s "$1" ] && [ "$(cut -d' ' -f1 "$1")" = "$(sum_of "$2")" ]; }
# shellcheck disable=SC2329
filled() { [ -s "$D/$1" ]; }

case "$(uname -s)" in Linux) OS=linux ;; Darwin) OS=macos ;; FreeBSD) OS=freebsd ;; *) OS=unknown ;; esac
check "exit code is 0 or 2 ($RC)" [ "$RC" = 0 -o "$RC" = 2 ]
set -- "$OUT"/*_"$OS"_*.tar.gz
check 'one archive, named after this system' [ $# = 1 -a -f "$1" ]
[ -f "$1" ] || exit 1
check 'archive seal' sealed "$1.sha256" "$1"
mkdir -p "$OUT/extracted" && tar xzf "$1" -C "$OUT/extracted"
for D in "$OUT"/extracted/*/; do :; done; D=${D%/}
M="$D/collection_manifest.ndjson"
check 'manifest seal' sealed "$D/manifest.sha256" "$M"
if command -v python3 >/dev/null 2>&1; then
    check 'manifest and metadata are valid JSON' python3 -c 'import json,sys
for l in open(sys.argv[1],"rb"): json.loads(l.decode("utf-8"))
json.load(open(sys.argv[2]))' "$M" "$D/metadata.json"
fi
check 'the run completed' grep -q '"outcome": "complete"' "$D/metadata.json"

grep '"status":"error"' "$M" | head -n 20 | sed 's/.*"action":"\([^"]*\)","command":"\(.*\)","target":.*"message":"\(.*\)"}$/        \1: \2: \3/'
check 'no step failed' [ "$(grep -c '"status":"error"' "$M")" = 0 ]
echo '        what was degraded or skipped:'
grep -v '"status":"\(ok\|error\)"' "$M" | sed 's/.*"action":"\([^"]*\)".*"status":"\([^"]*\)".*"message":"\(.*\)"}$/\1 \2: \3/' | sort | uniq -c | sort -rn | head -n 25

_slow=$(sed -n 's/.*"action":"\([^"]*\)".*"duration_ms":\([0-9]*\).*/\2 \1/p' "$M" | sort -rn | head -n 6 | awk '{printf "%s %.0fs, ", $2, $1/1000}')
echo "        slowest steps: $_slow"
[ -z "$GITHUB_ACTIONS" ] || echo "::notice::$OS, slowest steps: $_slow $(grep -v '"status":"ok"' "$M" | sed 's/.*"action":"\([^"]*\)".*"status":"\([^"]*\)".*/\1 \2/' | sort | uniq -c | sort -rn | head -n 12 | tr -s ' \n' ' ;')"

check 'live captures before the disk' [ "$(sed -n 's/.*"category":"\(volatile\|disk\)".*/\1/p' "$M" | head -n 1)" != disk ]
LR=live_response
for f in $LR/process/ps_-axo_pid_user_lstart_args.txt $LR/system/date.txt $LR/storage/mount.txt \
         bodyfile/bodyfile.txt '[root]/etc/passwd'; do check "$f" filled "$f"; done
case "$OS" in
    linux) set -- '[root]/etc/shadow' $LR/network/ss_-tanp.txt $LR/system/lsmod.txt ;;
    macos) set -- $LR/network/netstat_-anv_-p_tcp.txt $LR/system/launchctl_list.txt $LR/system/sw_vers.txt \
                  '[root]/System/Library/CoreServices/SystemVersion.plist' $LR/logs/unified_logs.sha256 ;;
    freebsd) set -- '[root]/etc/master.passwd' '[root]/etc/rc.conf' $LR/network/sockstat.txt $LR/system/kldstat_-v.txt ;;
esac
for f do check "$f" filled "$f"; done
check 'the bodyfile has the times of /etc/passwd' grep -q '^0|\(/private\)\{0,1\}/etc/passwd|[0-9]*|-[-rwx]*|0|0|[0-9]*|[0-9]*|[1-9][0-9]*|[1-9][0-9]*|' "$D/bodyfile/bodyfile.txt"
check '... and every line has eleven fields' [ "$(grep -vc '^0|.*|[0-9]*|[-a-zA-Z?]*|[0-9]*|[0-9]*|[0-9]*|-\{0,1\}[0-9]*|-\{0,1\}[0-9]*|-\{0,1\}[0-9]*|-\{0,1\}[0-9]*$' "$D/bodyfile/bodyfile.txt")" = 0 ]
echo "        $(wc -l < "$D/bodyfile/bodyfile.txt" | tr -d ' ') files listed, $(grep -c '"category":"disk"' "$M") disk actions, $(du -k "$OUT"/*.tar.gz | cut -f1) KB"
check 'copies carry the times of the original' grep -q '"command":"cp /etc/passwd".*"source_modified_utc":"20[-0-9]*T[:0-9]*\.[0-9]*Z"' "$M"

echo
[ "$FAILURES" = 0 ] && { echo 'All tests passed'; exit 0; }
echo "$FAILURES check(s) failed"; exit 1
