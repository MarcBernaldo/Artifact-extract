#!/bin/sh
# Tests for the parts of artifact-extract.sh that decide whether evidence survives.
# Nothing is collected from this machine: the collector runs with its collection modules
# replaced by one that copies a synthetic tree. No root needed. The argument is the shell
# to test with, e.g.:   sh tests/test-collector.sh dash
#                       sh tests/test-collector.sh "busybox sh"

SH_UNDER_TEST=${1:-sh}
HERE=$(cd "$(dirname "$0")" && pwd)
COLLECTOR="$HERE/../artifact-extract.sh"
T=$(mktemp -d) || exit 1
trap 'chmod -R u+rwx "$T" 2>/dev/null; rm -rf "$T"' EXIT
FAILURES=0

check() { # <description> <command...>
    _d="$1"; shift
    if "$@"; then echo "  PASS  $_d"; else
        echo "  FAIL  $_d"; FAILURES=$((FAILURES+1))
        [ -n "$GITHUB_ACTIONS" ] && echo "::error::$SH_UNDER_TEST: $_d"
    fi
}
# The helpers below are passed to check by name.
# shellcheck disable=SC2329
has() { grep -q -- "$2" "$1"; }
# shellcheck disable=SC2329
hasnt() { ! grep -q -- "$2" "$1"; }
# shellcheck disable=SC2329
eq() {
    [ "$1" = "$2" ] && return 0
    echo "        got '$1', expected '$2'"
    [ -n "$GITHUB_ACTIONS" ] && echo "::warning::got '$(echo "$1" | head -n 3 | tr '\n' ';')', expected '$(echo "$2" | head -n 3 | tr '\n' ';')'"
    return 1
}
# shellcheck disable=SC2329
json_ok() {
    command -v python3 >/dev/null 2>&1 || return 0
    python3 -c 'import json,sys
for line in open(sys.argv[1],"rb"): json.loads(line.decode("utf-8"))' "$1"
}

# The same three questions, asked the way each system wants them.
sum_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1
    elif command -v sha256 >/dev/null 2>&1; then sha256 -q < "$1"
    else shasum -a 256 < "$1" | cut -d' ' -f1; fi
}
# shellcheck disable=SC2329
sealed() { [ -s "$1" ] && [ "$(cut -d' ' -f1 "$1")" = "$(sum_of "$2")" ]; }     # <seal> <file>
if stat -c %Y / >/dev/null 2>&1; then mtime() { stat -c %Y "$1"; }; else mtime() { stat -f %m "$1"; }; fi

# The collector with $1 as its disk module, written to $2.
build() {
    awk -v body="$1" '/^#  Main$/ { print "#"; print "collect_disk() { " body "; }"; print "collect_volatile() { :; }"; print "collect_bodyfile() { :; }" } { print }' \
        "$COLLECTOR" > "$2"
}
# run <name> [args...] : sets RC, OUT (output folder), D (extracted collection), M (manifest)
run() {
    _n="$1"; shift
    OUT="$T/out-$_n"
    # shellcheck disable=SC2086  # "busybox sh" is two words
    $SH_UNDER_TEST "$T/$_n-artifact-extract.sh" --output "$OUT" "$@" > "$T/$_n.log" 2>&1; RC=$?
    D=''
    for a in "$OUT"/*.tar.gz; do
        [ -f "$a" ] && { mkdir -p "$T/x-$_n"; tar xzf "$a" -C "$T/x-$_n"; D=$(echo "$T/x-$_n"/*); ARCHIVE="$a"; }
    done
    [ -n "$D" ] || for d in "$OUT"/*/; do D="${d%/}"; done
    M="$D/collection_manifest.ndjson"
}

echo "Shell: $SH_UNDER_TEST"
# --- A tree with everything that can go wrong in it ---------------------------------
S="$T/src"; mkdir -p "$S/tree/denied" "$S/tree/sub"
echo content > "$S/regular"
: > "$S/empty"
mkfifo "$S/fifo"
ln -s /dev/null "$S/history"
ln -s "$S/regular" "$S/link"
ln -s /dev/zero "$S/endless"
echo a > "$S/tree/sub/a b.txt"
echo secret > "$S/tree/denied/x"
echo accent > "$S/tree/$(printf 'caf\303\251')"
# Some filesystems (APFS) refuse such a name, and then there is nothing to test.
BAD_NAME="$(printf 'bad\377name')"
{ echo bytes > "$S/tree/$BAD_NAME"; } 2>/dev/null; [ -f "$S/tree/$BAD_NAME" ] || BAD_NAME=''
echo quote > "$S/tree/q\"uo\\te"
echo newline > "$S/tree/$(printf 'two\nlines')"
chmod 000 "$S/tree/denied"
truncate -s 3G "$S/sparse" 2>/dev/null || dd if=/dev/null of="$S/sparse" bs=1 seek=3221225472 2>/dev/null

echo 'Copying'
build "for f in regular empty fifo history link endless sparse; do copy_artifact '$S'/\$f; done; copy_tree '$S/tree' 4" "$T/copy-artifact-extract.sh"
run copy
R="$D/[root]$S"
check 'finishes with one archive, folder removed' eq "$(find "$OUT" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" 2
_said=$(grep -A1 'could not be verified' "$T/copy.log"); [ -z "$_said" ] || { echo "        $_said"; [ -z "$GITHUB_ACTIONS" ] || echo "::error::$_said"; }
check 'manifest is valid JSON throughout' json_ok "$M"
check 'regular file copied' eq "$(cat "$R/regular" 2>/dev/null)" content
check 'FIFO recorded, not opened' has "$M" 'fifo.*not a regular file'
check 'link to /dev/null is recorded with its target' has "$M" 'history -> /dev/null'
check 'link to a device is not read' [ ! -e "$R/endless" ]
check 'link to a regular file is followed' eq "$(cat "$R/link" 2>/dev/null)" content
check 'an empty source is not ok' has "$M" '"bytes":0,"sha256":null.*"status":"degraded".*"message":"the source is empty"'
check 'a sparse giant is skipped and recorded' has "$M" 'sparse file: 3221225472 bytes'
check 'names with spaces' [ -f "$R/tree/sub/a b.txt" ]
check 'UTF-8 names are kept as they are' has "$M" "$(printf 'caf\303\251')"
[ -z "$BAD_NAME" ] || check 'an invalid UTF-8 name is still copied' [ -f "$R/tree/$BAD_NAME" ]
check 'a name with a line break is not lost silently' has "$M" 'line break'
if [ "$(id -u)" != 0 ]; then
    check 'an unreadable folder is recorded' has "$M" 'tree_unreadable'
fi
check 'exit code 2 when something is missing' eq "$RC" 2
check 'no scratch files in the collection' [ ! -e "$D/.work" ]

echo 'Seals and permissions'
check 'manifest seal' sealed "$D/manifest.sha256" "$M"
check 'archive seal' sealed "$ARCHIVE.sha256" "$ARCHIVE"
# shellcheck disable=SC2012  # the mode of a known file
check 'the archive is private' eq "$(ls -l "$ARCHIVE" | cut -c1-10)" '-rw-------'

check 'metadata says how the run ended' has "$D/metadata.json" '"outcome": "complete"'
check '... and is sealed by the last line of the manifest' sh -c "tail -n 1 '$M' | grep -q \"collection_end.*$(sum_of "$D/metadata.json")\""

echo 'Environment'
# shellcheck disable=SC2016  # expanded by the generated script
build 'copy_artifact /nonexistent; printf "%s" "$LD_LIBRARY_PATH$BASH_ENV" > "$OUT_ROOT/env.txt"' "$T/env-artifact-extract.sh"
LD_LIBRARY_PATH=/tmp/evil; export LD_LIBRARY_PATH
run env
unset LD_LIBRARY_PATH
check 'loader variables are dropped' [ ! -s "$D/env.txt" ]
check '... and recorded' has "$M" 'LD_LIBRARY_PATH=/tmp/evil'

echo 'Limits'
# shellcheck disable=SC2016  # expanded by the generated script
build 'STEP_TIMEOUT=1; run_step hang "sleep 60" "$OUT_ROOT/h.txt" disk sleep 60; run_step after echo "$OUT_ROOT/a.txt" disk echo after' "$T/slow-artifact-extract.sh"
_t0=$(date +%s); run slow; _t1=$(date +%s)
check 'a hung command is stopped' [ $((_t1 - _t0)) -lt 20 ]
check '... recorded as such' has "$M" 'stopped after 1s'
check '... and the run goes on' has "$M" '"action":"after".*"status":"ok"'
sed 's/^if timeout -k 1 5 true.*/if false; then :/; s/^elif timeout 5 true.*/elif false; then :/' "$T/slow-artifact-extract.sh" > "$T/notimeout-artifact-extract.sh"
_t0=$(date +%s); run notimeout; _t1=$(date +%s)
check 'also without timeout(1)' has "$M" 'stopped after 1s'
check '... in bounded time' [ $((_t1 - _t0)) -lt 20 ]
check '... and the run goes on' has "$M" '"action":"after".*"status":"ok"'
# A timeout(1) that refuses to start the command, as some do with undecodable names.
mkdir "$T/bin"; printf '#!/bin/sh\ncase "$*" in *regular*) exit 125 ;; esac\nshift 3; exec "$@"\n' > "$T/bin/timeout"; chmod +x "$T/bin/timeout"
build "timeout() { '$T/bin/timeout' \"\$@\"; }; TIMEOUT_KIND=kill; copy_artifact '$S/regular'" "$T/refuses-artifact-extract.sh"
run refuses
check 'a timeout(1) that will not start does not cost the file' has "$M" 'src/regular.*"status":"ok"'
build "RESERVE_KB=99999999999; copy_artifact '$S/regular'" "$T/full-artifact-extract.sh"
run full
check 'a full destination is refused, not filled' has "$M" 'not enough free space'
check '... and the folder is kept' [ -d "$OUT" ] && check '... unpacked' [ -z "$(find "$OUT" -name '*.tar.gz')" ]
DEAD="DEAD_MOUNTS='$S/tree
'; copy_tree '$S/tree' 3; copy_artifact '$S/tree/sub/a b.txt'; copy_artifact '$S/regular'"
printf '%s' "$DEAD" > "$T/dead.body"
awk -v f="$T/dead.body" '/^#  Main$/ { print "#"; print "collect_disk() {"; while ((getline l < f) > 0) print l; print "}"; print "collect_volatile() { :; }"; print "collect_bodyfile() { :; }" } { print }' "$COLLECTOR" > "$T/dead-artifact-extract.sh"
run dead
check 'nothing under a dead mount is touched' hasnt "$M" 'a b.txt'
check '... the rest is' has "$M" 'src/regular.*"status":"ok"'

echo 'Order and times'
mkdir "$S/body"
echo x > "$S/body/a|b"; ln -s nowhere "$S/body/dangling"
echo forged > "$S/body/$(printf 'x\n0|')forged"
mkdir "$S/body/hidden[1]"; echo no > "$S/body/hidden[1]/inside"
touch -t 202001020304.05 "$S/body/a|b"
{ echo "write_bodyfile '$S/body'"; echo "copy_artifact '$S/body/a|b'"; } > "$T/disk.body"
awk -v f="$T/disk.body" '
    /^#  Main$/ { print "#"; print "collect_bodyfile() { :; }"; print "collect_volatile() { run_step live live \"$OUT_ROOT/l.txt\" volatile echo live; }"
        print "collect_disk() {"; while ((getline l < f) > 0) print l; print "}" }
    { gsub(/\/proc\/mounts/, "\"$MOUNTS\""); print }' "$COLLECTOR" > "$T/order-artifact-extract.sh"
printf 'proc %s proc rw 0 0\n' "$S/body/hidden[1]" > "$T/mounts"
MOUNTS="$T/mounts"; export MOUNTS
TZ=UTC-5 run order
B="$D/bodyfile/bodyfile.txt"
check 'without flags, volatile and then disk' eq "$(sed -n 's/.*"action":"\([a-z_]*\)".*"category":"\([a-z]*\)".*/\1:\2/p' "$M" | head -n 3 | tr '\n' ' ')" 'live:volatile bodyfile:disk file_copy:disk '
check 'bodyfile has a line per file, eleven fields' eq "$(grep -c '^0|.*|[0-9]*|[-a-z]*|[0-9]*|[0-9]*|[0-9]*|[0-9]*|[0-9]*|[0-9]*|[0-9]*$' "$B")" "$(wc -l < "$B" | tr -d ' ')"
check '... with the right modification time' has "$B" "/a|b|.*|$(mtime "$S/body/a|b")|"
check '... links themselves, even dangling' has "$B" 'dangling.*|l'
check '... and nothing under an excluded mount' hasnt "$B" 'inside'
check 'a line break in a name cannot forge a line' has "$B" 'x?0|forged|'
# 'touch' took it as local time.
_when=$(python3 -c 'import sys,time; print(time.strftime("%Y-%m-%dT%H:%M", time.gmtime(int(sys.argv[1]))))' "$(mtime "$S/body/a|b")" 2>/dev/null) || _when='2020-01-0.T..:04'
check 'the manifest has the source times, in UTC' has "$M" "\"source_modified_utc\":\"$_when:05.*Z\""
check '... and when each step began' eq "$(grep -vc '"start_utc":"20' "$M")" 0
check 'the hash to write down is on the screen' has "$T/order.log" "SHA-256: $(cut -c1-64 "$ARCHIVE.sha256")"
unset MOUNTS

if [ -r /proc/uptime ]; then
# A clock set back an hour half-way, with a date command that lies.
mkdir "$T/clockbin"
cat > "$T/clockbin/date" <<'DATE'
#!/bin/sh
# Only the call that asks for the epoch and the time together.
case "$*" in *'%s '*) [ -f "$MOVED" ] && { echo "1000000000 2001-09-09T01:46:40Z"; exit; } ;; esac
PATH=/usr/bin:/bin exec date "$@"
DATE
chmod +x "$T/clockbin/date"
build ": > \"\$MOVED\"; copy_artifact '$S/regular'; copy_artifact '$S/link'" "$T/tmp-clock"
sed "s#^PATH=.*#PATH=\"$T/clockbin:\$PATH\"#" "$T/tmp-clock" > "$T/clock-artifact-extract.sh"
MOVED="$T/moved"; export MOVED
run clock
check 'a change of the clock is recorded, once' eq "$(grep -c '"action":"clock_change"' "$M")" 1
fi

echo 'Mounted filesystems'
# As macOS and FreeBSD write them, spaces and brackets included.
{
    sed -n '/^list_mounts() {/,/^}/p' "$COLLECTOR" | sed 's#/proc/mounts#/nonexistent#g'
    cat <<'MOUNT'
WORK=$1
mount() { cat <<'LINES'
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
//me@nas/Case Files on /Volumes/Case Files (2) (smbfs, nodev, nosuid, mounted by me)
zroot/usr/home on /usr/home (zfs, local, noatime, nfsv4acls)
fdescfs on /dev/fd (fdescfs)
LINES
}
list_mounts
MOUNT
} > "$T/mounts.sh"
# shellcheck disable=SC2086
$SH_UNDER_TEST "$T/mounts.sh" "$T"
check 'are read from mount where there is no /proc' eq "$(cut -f1,2 "$T/mounts" | tr '\t\n' '=;')" 'apfs=/;devfs=/dev;smbfs=/Volumes/Case Files (2);zfs=/usr/home;fdescfs=/dev/fd;'

echo 'Catalog'
# What the disk module asks for, with everything that touches a disk replaced, against what
# version 0.4 asked for before the list became a catalog. More is fine, less is not.
HOMES="$T/homes"; mkdir -p "$HOMES/one/.ssh" "$HOMES/t[w]o"; : > "$HOMES/one/.ssh/id.pub"; : > "$HOMES/t[w]o/.bashrc"
# shellcheck disable=SC2016  # expanded by the generated script
{
    sed -n '/^catalog() {/,/^}/p; /^passwd_homes() /p; /^collect_tree() /p; /^collect_entry() {/,/^}/p; /^collect_disk() {/,/^}/p' "$COLLECTOR"
    cat <<'REQUESTS'
log() { :; }
manifest() { :; }
reachable() { :; }
have() { false; }
copy_journal() { echo journal; }
check_disk_access() { :; }
copy_artifact() { echo "file $1"; cat >/dev/null; }     # as greedy as a command can be
copy_tree() { d=$1; n=$2; shift 2; echo "tree $d $n $*"; }
copy_limited() { d=$1; n=$2; shift 2; echo "up to $_max MB: tree $d $n $*"; }
OUT_ROOT=/nonexistent; PROFILE=quick; HOME_DIRS="$HOMES/*"; PASSWD_FILE=${2:-/nonexistent}; OS=$1
for IS_ROOT in 1 0; do collect_disk </dev/null | sed "s/^/root=$IS_ROOT | /; s/ *\$//"; done
REQUESTS
} > "$T/requests.sh"
export HOMES
# shellcheck disable=SC2086
$SH_UNDER_TEST "$T/requests.sh" linux | sed "s#$HOMES/one#HOME#" | sort > "$T/asked"
sort "$HERE/baseline/linux.txt" > "$T/wanted"
_lost=$(grep -vxF -f "$T/asked" "$T/wanted")
check 'nothing that version 0.4 collected is missing' eq "$_lost" ''
echo "        $(grep -v 'homes/t\[w\]o' "$T/asked" | grep -vcxF -f "$T/wanted") request(s) since then"
for _os in macos freebsd; do
    # shellcheck disable=SC2086
    $SH_UNDER_TEST "$T/requests.sh" "$_os" | sed "s#$HOMES/one#HOME#" > "$T/asked-$_os"
    check "$_os has its own list, and not that of Linux" hasnt "$T/asked-$_os" 'systemd'
    check '... with what every Unix has' has "$T/asked-$_os" 'root=1 | file HOME/.bash_history'
done
check 'paths with spaces stay whole' has "$T/asked-macos" 'root=1 | file HOME/Library/Application Support/Knowledge/knowledgeC.db$'
check 'and what macOS keeps is on its list only' eq "$(grep -c LaunchDaemons "$T/asked" "$T/asked-freebsd" "$T/asked-macos" | sed 's/.*://' | tr '\n' ' ')" '0 0 2 '
# A folder whose name ends in something different on each host.
mkdir -p "$HOMES/one/.local/share/teamviewer15" "$HOMES/one/.local/share/teamviewer 9"
# shellcheck disable=SC2086
$SH_UNDER_TEST "$T/requests.sh" linux | sed "s#$HOMES/one#HOME#" > "$T/asked-tv"
check 'a folder with a wildcard gives every one that is there' eq "$(sed -n 's/^root=1 | tree HOME\/.local\/share\/\(teamviewer.*\) 3 .*/\1/p' "$T/asked-tv" | LC_ALL=C sort | tr '\n' ';')" 'teamviewer 9;teamviewer15;'
check 'a home with pattern characters in its name is taken literally' has "$T/asked" 'file .*/t\[w\]o/.bashrc'
# Accounts of services live outside /home. The rest are the ways this list can go wrong.
SRV="$T/srv"; mkdir -p "$SRV/web site" "$SRV/plain"; ln -s "$HOMES/one" "$SRV/again"; ln -s / "$SRV/slash"
cat > "$T/passwd" <<PASSWD
www:x:33:33:www:$SRV/web site:/usr/sbin/nologin
www2:x:34:33:the same:$SRV/web site/:/usr/sbin/nologin
one:x:1000:1000::$SRV/again:/bin/sh
up:x:1001:1001::$SRV/plain/../../srv/plain:/bin/sh
gone:x:1002:1002::$SRV/missing:/bin/sh
root2:x:0:0::/:/bin/sh
root3:x:0:0::$SRV/slash:/bin/sh
rel:x:1003:1003::plain:/bin/sh
# comment:x:1:1::$SRV:/bin/sh
short:x
PASSWD
# shellcheck disable=SC2086
$SH_UNDER_TEST "$T/requests.sh" linux "$T/passwd" | sed -n 's/^root=1 | file \(.*\)\/\.bash_history$/\1/p' | sed "s#^$T/##; s#^.*/srv/#srv/#" > "$T/homes-asked"
check 'the homes in /etc/passwd are added, each once' eq "$(tr '\n' ';' < "$T/homes-asked")" 'homes/one;homes/t[w]o;srv/web site;srv/plain;'
check '... and none of their paths can leave the output folder' hasnt "$T/homes-asked" '\.\.'

echo 'Folders where anybody writes'
L="$T/limited"; mkdir -p "$L/sub"; echo a > "$L/a"; echo b > "$L/sub/b"
dd if=/dev/zero of="$L/exact" bs=1048576 count=1 2>/dev/null; { cat "$L/exact"; echo; } > "$L/large"
build "_max=1; copy_limited '$L' 4; LIMITED_FILES=2; copy_limited '$L' 4; mkdir -p \"\$OUT_ROOT/[root]$L\"; copy_limited \"\$OUT_ROOT\" 9" "$T/limited-artifact-extract.sh"
run limited
check 'files up to the limit are copied' eq "$(find "$D/[root]$L" -type f | sed 's#.*/limited/##' | sort | tr '\n' ' ')" 'a exact sub/b '
check 'a larger one is left, and said' eq "$(grep '"status":"skipped"' "$M" | grep -c '/large".*over the limit of 1 MB')" 2
check 'so is the number of files' has "$M" '3 files: only the first 2 were copied'
check 'the output does not copy itself' hasnt "$M" 'cp [^"]*limited/[^"]*limited/a"'

echo 'Processes'
# A /proc made of files. A real one says "(deleted)" of a file with no name left; here the name
# itself ends like that, which the collector cannot tell apart.
P="$T/proc"; F="$T/files"; mkdir -p "$F" "$P/self"
printf '\177ELF one' > "$F/gone (deleted)"; printf '\177ELF two' > "$F/dropped (deleted)"
printf '#!/bin/sh\n' > "$F/line
break (deleted)"
printf '\177ELF lib' > "$F/lib (deleted)"; echo 'last lines' > "$F/log (deleted)"
{ printf '\177ELF'; dd if=/dev/zero bs=1024 count=2048 2>/dev/null; } > "$F/huge (deleted)"
mkfifo "$F/pipe (deleted)"; printf '\177ELF fine' > "$F/normal"
for _p in 101 102 103 104; do
    mkdir -p "$P/$_p/fd" "$P/$_p/map_files"
    printf 'Name:\tp%s\n' "$_p" > "$P/$_p/status"; echo "p$_p" > "$P/$_p/comm"
    printf 'p%s\000-x\000' "$_p" > "$P/$_p/cmdline"; echo 1000 > "$P/$_p/loginuid"
    printf 'SECRET=hunter2\000LD_PRELOAD=/tmp/x.so\000' > "$P/$_p/environ"
    ln -s "$F/normal" "$P/$_p/exe"
done
rm "$P/102/exe" "$P/103/exe"; ln -s "$F/gone (deleted)" "$P/102/exe"; ln -s "$F/gone (deleted)" "$P/103/exe"
mkdir "$P/105"                                    # it ended before it could be read
ln -s "$F/normal" "$P/104/fd/1"; ln -s "$F/dropped (deleted)" "$P/104/fd/3"; ln -s "$F/log (deleted)" "$P/104/fd/4"
ln -s "$F/line
break (deleted)" "$P/104/fd/5"; ln -s "$F/pipe (deleted)" "$P/104/fd/6"; ln -s "$F/huge (deleted)" "$P/104/fd/7"
cat > "$P/104/maps" <<'MAPS'
00400000-00401000 r-xp 00000000 08:01 55                         /srv/lib (deleted)
00401000-00402000 rw-p 00000000 08:01 56                         /srv/data (deleted)
7f0000000000-7f0000001000 r-xp 00000000 00:00 0                  [vdso]
MAPS
cp "$P/104/maps" "$P/103/maps"
for _p in 103 104; do ln -s "$F/lib (deleted)" "$P/$_p/map_files/400000-401000"; ln -s "$F/log (deleted)" "$P/$_p/map_files/401000-402000"; done
# shellcheck disable=SC2016  # expanded by the generated script
PROCESSES='PROCFS='"'$P'"'; RECOVER_MAX_MB=1; LR="$OUT_ROOT/live_response"; PROC="$LR/process"; capture_proc; recover_programs; capture_proc_internals; recover_open_files; hash_running'
build "$PROCESSES" "$T/proc-artifact-extract.sh"
run proc; Q="$D/live_response/process"
check 'a deleted program is recovered from its process' eq "$(cat "$Q/proc/102/recovered_exe" 2>/dev/null)" "$(cat "$F/gone (deleted)")"
check '... once, saying which others run it' has "$M" 'proc/103/exe.*the same file as .*proc/102/exe'
check '... and one that is on the disk is not copied' eq "$(find "$Q/proc/101" "$Q/proc/104" -name recovered_exe | wc -l | tr -d ' ')" 0
check 'a deleted program that is only open is recovered' has "$Q/proc/104/recovered_fd_3" 'ELF two'
check '... although its name has a line break' has "$Q/proc/104/recovered_fd_5" '#!/bin/sh'
check 'and a deleted library that is loaded, once' eq "$(find "$Q" -name 'recovered_map_*' | wc -l | tr -d ' ')" 1
check 'other deleted files are listed, not copied' eq "$([ ! -e "$Q/proc/104/recovered_fd_4" ] && grep -c 'log (deleted)' "$Q/proc/104/fd.txt")" 1
check 'one over the limit is left out, and said' has "$M" 'proc/104/fd/7.*skipped.*over the limit'
check 'a pipe does not stop it' eq "$RC" 2
check 'quick keeps the variables that matter' has "$Q/proc/101/environ_selected.txt" '^LD_PRELOAD=/tmp/x.so'
check '... and no secrets' eq "$(grep -r hunter2 "$D" | wc -l | tr -d ' ')" 0
check 'a process that ended leaves nothing' eq "$([ -e "$Q/proc/105" ] && echo there)" ''
check 'each running program is hashed once' eq "$(grep -c '^[0-9a-f]\{64\}  /' "$Q/hash_running_processes.sha256")" 2
check '... with the hash of what runs' has "$Q/hash_running_processes.sha256" "^$(sum_of "$F/normal")  .*/normal\$"
check 'every small file is in one of the lists' eq "$(cat "$Q/proc.sha256" "$Q/proc_internals.sha256" | wc -l | tr -d ' ')" "$(find "$Q/proc" -type f ! -name 'recovered_*' | wc -l | tr -d ' ')"
check 'no step failed' hasnt "$M" '"status":"error"'
check 'the manifest is valid JSON' json_ok "$M"
# Another name: two collections in the same second would be the same folder.
cp "$T/proc-artifact-extract.sh" "$T/procfull-artifact-extract.sh"
run procfull --profile full; Q="$D/live_response/process"
check 'full also keeps deleted files of any kind' has "$Q/proc/104/recovered_fd_4" 'last lines'
check '... and the whole environment' has "$Q/proc/101/environ.txt" '^SECRET='

H="$T/bin"; mkdir -p "$H"; echo one > "$H/a|b c"; echo two > "$H/plain"; echo big > "$H/big"; : > "$H/pipe"; echo new > "$H/new"
cat > "$T/bf" <<BODY
0|$H/a|b c|1|-rwxr-xr-x|0|0|4|1|1|1|0
0|$H/plain|2|-rw-r--r--|0|0|4|1|1|1|0
0|$H/big|3|-rwxr-xr-x|0|0|999999999999|1|1|1|0
0|$H/new|6|-rwxr-xr-x|0|0|4|1|1|20|0
0|$H|4|drwxr-xr-x|0|0|4096|1|1|1|0
0|$H/vanished|5|-rwsr-xr-x|0|0|4|1|1|1|0
BODY
# shellcheck disable=SC2016
build 'mkdir "$OUT_ROOT/bodyfile"; cp '"'$T/bf'"' "$OUT_ROOT/bodyfile/bodyfile.txt"; hash_executables; rm "$OUT_ROOT/bodyfile/bodyfile.txt"' "$T/hash-artifact-extract.sh"
run hash --profile full
# Only Linux does this. The sha256sum of FreeBSD writes the | of a name in another way.
[ "$(uname -s)" != Linux ] || check 'the executables on the disk are hashed, the newest first, and only them' eq "$(cat "$D/hash_executables/hash_executables.sha256")" "$(sum_of "$H/new")  $H/new
$(sum_of "$H/a|b c")  $H/a|b c"
check '... and one that has gone is not a failure' hasnt "$M" '"status":"error"'
cp "$T/hash-artifact-extract.sh" "$T/hashquick-artifact-extract.sh"
# shellcheck disable=SC2016
build 'STEP_TIMEOUT=1; PARTIAL_OK=1; run_step late x "$OUT_ROOT/late.txt" disk sh -c "echo part; sleep 20"' "$T/late-artifact-extract.sh"
run late
check 'running out of time keeps what there was, and says so' has "$M" '"status":"degraded".*stopped after 1s'
check '... with exit code 2' eq "$RC" 2
run hashquick
check 'and not in the quick profile' eq "$(find "$D" -name 'hash_executables*' | wc -l | tr -d ' ')" 0

echo 'Archive verification'
# shellcheck disable=SC2016  # expanded by the generated script
build "copy_artifact '$S/regular'"' ; verify_archive() { _why="tampered"; return 1; }' "$T/bad-artifact-extract.sh"
run bad
check 'an unverified archive keeps the folder' eq "$(find "$OUT" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')" 1
check '... with exit code 2' eq "$RC" 2
sed -n '/^verify_archive()/,/^}/p' "$COLLECTOR" > "$T/verify.sh"
cat >> "$T/verify.sh" <<'VERIFY'
mkdir -p "$1/p/c"; echo one > "$1/p/c/1"; echo two > "$1/p/c/2"
tar czf "$1/good.tgz" -C "$1/p" c
tar czf "$1/short.tgz" -C "$1/p" c/1
head -c 60 "$1/good.tgz" > "$1/cut.tgz"
verify_archive "$1/good.tgz" "$1/p" c || { echo "good rejected: $_why"; exit 1; }
verify_archive "$1/short.tgz" "$1/p" c && { echo 'short accepted'; exit 1; }
verify_archive "$1/cut.tgz" "$1/p" c && { echo 'damaged accepted'; exit 1; }
exit 0
VERIFY
mkdir "$T/v"
# shellcheck disable=SC2086
check 'accepts a whole archive, rejects a short or damaged one' $SH_UNDER_TEST "$T/verify.sh" "$T/v"

echo 'Interruption'
build "copy_artifact '$S/regular'; run_step hang 'sleep 60' \"\$OUT_ROOT/h.txt\" disk sleep 60" "$T/int-artifact-extract.sh"
OUT="$T/out-int"
# shellcheck disable=SC2086
$SH_UNDER_TEST "$T/int-artifact-extract.sh" --output "$OUT" > "$T/int.log" 2>&1 &
_p=$!
_n=0; while [ "$_n" -lt 20 ] && ! find "$OUT" -name h.txt 2>/dev/null | grep -q .; do sleep 1; _n=$((_n+1)); done
_t0=$(date +%s); kill -TERM "$_p"; wait "$_p"; RC=$?; _t1=$(date +%s)
for d in "$OUT"/*/; do D="${d%/}"; done
check 'stops at once' [ $((_t1 - _t0)) -lt 10 ]
check 'records the interruption' has "$D/collection_manifest.ndjson" 'collection_interrupted'
check 'metadata says it was interrupted' has "$D/metadata.json" '"outcome": "interrupted"'
check 'seals what there is' sealed "$D/manifest.sha256" "$D/collection_manifest.ndjson"
check 'exit code 2' eq "$RC" 2

echo 'Arguments'
# shellcheck disable=SC2086
for a in '--profile' '--output' '--profile bogus' '--bogus'; do
    $SH_UNDER_TEST "$COLLECTOR" $a >/dev/null 2>&1; check "rejects: $a" eq "$?" 64
done

echo
[ "$FAILURES" = 0 ] && { echo 'All tests passed'; exit 0; }
echo "$FAILURES test(s) failed"; exit 1
