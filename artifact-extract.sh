#!/bin/sh
# Artifact-extract - native, dependency-free DFIR artifact collector (Linux, macOS, FreeBSD).
# Collects triage artifacts using only POSIX sh and what the system brings, and writes a
# self-describing collection ([root]/ filesystem layout + NDJSON manifest with a full
# chain of custody). See README.md for the output contract.
#
# POSIX sh (no bashisms) so it runs on busybox/dash appliances too.
# Run as root for full coverage; degrades gracefully otherwise.

COLLECTOR_VERSION='0.7.4'

# --- Hostile environment ------------------------------------------------------------
# The collection holds /etc/shadow: nothing written here may be readable by anyone else.
umask 077
# The cheapest way to lie to a collector is through its environment. System directories
# come first (the inherited PATH stays last, for appliances that keep tools elsewhere),
# messages are not translated, and preloaded libraries are dropped - after noting them,
# because finding one set is evidence. This does not defeat a rootkit; nothing here can.
INHERITED_ENV=''
for _v in LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT BASH_ENV ENV; do
    eval "_x=\${$_v:-}"
    [ -n "$_x" ] && INHERITED_ENV="$INHERITED_ENV$_v=$_x "
done
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT BASH_ENV ENV
PATH="/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin${PATH:+:$PATH}"
LC_ALL=C
export PATH LC_ALL

# The other systems share most of this with BSD. One not named here is still tried: what is
# common to all of them is collected, and the log says nobody has tested it there.
case "$(uname -s 2>/dev/null)" in
    Linux) OS=linux ;;
    Darwin) OS=macos ;;
    *) OS=$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9'); OS=${OS:-unix} ;;
esac
HOME_DIRS='/root /home/*'
[ "$OS" = macos ] && HOME_DIRS='/var/root /Users/*'
PASSWD_FILE=/etc/passwd
PROCFS=/proc
# Without this, tar on macOS adds a file of its own for each one with extended attributes.
COPYFILE_DISABLE=1; export COPYFILE_DISABLE

STEP_TIMEOUT=300          # seconds any single command may take
COPY_TIMEOUT=900          # ... and any single file copy
BODYFILE_TIMEOUT=1800     # ... and listing the whole filesystem
HASH_TIMEOUT=600          # ... and hashing the executables on the disk
HASH_MAX_MB=100           # ... of which larger ones are left out
RECOVER_MAX_MB=256        # largest file taken from the memory of a process
JOURNAL_MAX_MB=1024       # raw journal kept by the quick profile, newest first
RESERVE_KB=524288         # never fill the destination to the last block

# --- Defaults / flag parsing (default = volatile + disk; naming any selects only those)
DISK=0; VOLATILE=0; MEMORY=0; PROFILE='quick'; OUTPUT=''; KEEP_FOLDER=0; CASE_ID=''; OPERATOR=''

usage() {
    cat <<EOF
Artifact-extract $COLLECTOR_VERSION - native DFIR collector (Linux, macOS, FreeBSD)

Usage: sh artifact-extract.sh [--disk] [--volatile] [--memory] [--all]
                              [--profile quick|full] [--output <path>] [--keep-folder]
                              [--case <id>] [--operator <name>]

  (no flags)     live captures, then disk      --volatile     live captures only
  --disk         disk artifacts only           --memory       memory image (stub in v1)
  --all          disk + volatile + memory      --profile      collection depth
  --output       destination root              --keep-folder  keep uncompressed folder
                 (default: <script dir>/result)
  --case         case or ticket number   --operator     who is collecting
                 (both only recorded in metadata.json)
  --help         this message

Exit codes: 0 completed, 1 could not start, 2 completed with gaps (see the manifest),
            64 wrong usage.

Output is packed into <host>_<os>_<UTC>.tar.gz (+ .sha256) in the destination root,
which defaults to a 'result' folder next to this script.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --disk) DISK=1 ;;
        --volatile) VOLATILE=1 ;;
        --memory) MEMORY=1 ;;
        --all) DISK=1; VOLATILE=1; MEMORY=1 ;;
        --profile|--output|--case|--operator)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 64; }
            case "$1" in
                --profile) PROFILE="$2" ;; --output) OUTPUT="$2" ;;
                --case) CASE_ID="$2" ;; --operator) OPERATOR="$2" ;;
            esac
            shift ;;
        --keep-folder) KEEP_FOLDER=1 ;;
        --help|-h) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 64 ;;
    esac
    shift
done
[ "$DISK" = 0 ] && [ "$VOLATILE" = 0 ] && [ "$MEMORY" = 0 ] && { DISK=1; VOLATILE=1; }
case "$PROFILE" in quick|full) ;; *) echo "Invalid profile: $PROFILE" >&2; exit 64 ;; esac

# Default destination: a 'result' folder next to this script (not the current directory),
# so the collection lands with the tool wherever it was copied to.
if [ -z "$OUTPUT" ]; then
    SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd) || SCRIPT_DIR='.'
    [ -z "$SCRIPT_DIR" ] && SCRIPT_DIR='.'
    OUTPUT="$SCRIPT_DIR/result"
fi

# --- Environment / clock ------------------------------------------------------------
HOSTNAME_V=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo unknown)
# The kernel validates a hostname's length, not its characters, so on a compromised host
# it can carry slashes or newlines. It becomes a directory name below, so reduce it to
# something that cannot escape the output root.
HOSTNAME_V=$(printf '%s' "$HOSTNAME_V" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-64)
[ -n "$HOSTNAME_V" ] || HOSTNAME_V=unknown
START_UTC=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
STAMP=$(date -u '+%Y%m%dT%H%M%SZ')
UTC_OFFSET=$(date '+%z' 2>/dev/null || echo '?')
TZ_NAME=$(date '+%Z' 2>/dev/null || echo '?')
if [ "$(id -u 2>/dev/null)" = "0" ]; then IS_ROOT=1; else IS_ROOT=0; fi

# --- Tool fallback resolution -------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }
if have sha256sum; then SHA_TOOL='sha256sum'
elif have sha256; then SHA_TOOL='sha256'
# There shasum is a Perl script, many times slower.
elif [ "$OS" = macos ] && have openssl; then SHA_TOOL='openssl'
elif have shasum; then SHA_TOOL='shasum'
elif have openssl; then SHA_TOOL='openssl'
else SHA_TOOL=''; fi
sha256_of() {
    case "$SHA_TOOL" in
        sha256sum) sha256sum < "$1" 2>/dev/null | awk '{print $1}' ;;
        sha256) sha256 -q < "$1" 2>/dev/null ;;
        shasum) shasum -a 256 < "$1" 2>/dev/null | awk '{print $1}' ;;
        openssl) openssl dgst -sha256 < "$1" 2>/dev/null | awk '{print $NF}' ;;
    esac
}

# timeout(1) is not POSIX and its syntax has changed, so ask it rather than guess.
if timeout -k 1 5 true 2>/dev/null; then TIMEOUT_KIND='kill'
elif timeout 5 true 2>/dev/null; then TIMEOUT_KIND=plain
else TIMEOUT_KIND=''; fi

# timed <seconds> <command...> : run it with a limit; returns 124 if it was stopped.
# The command runs in the background and is waited for, because a shell only acts on a
# signal between foreground commands: otherwise Ctrl+C would wait for a hung one.
CHILD=''
timed() {
    case "$TIMEOUT_KIND" in
        kill) timeout -k 5 "$@" & CHILD=$! ;;
        plain) timeout "$@" & CHILD=$! ;;
        *) timed_by_shell "$@"; return $? ;;
    esac
    wait "$CHILD"; _rc=$?; CHILD=''
    case "$_rc" in
        # 143: busybox reports the signal it sent instead of 124. 137: the command ignored
        # the polite signal and had to be killed.
        137|143) _rc=124 ;;
        # timeout itself failed and ran nothing. Some versions refuse arguments that are
        # not valid UTF-8, which would let a file escape collection through its name.
        125) timed_by_shell "$@"; return $? ;;
    esac
    return "$_rc"
}
timed_by_shell() {
    _limit="$1"; shift
    "$@" & CHILD=$!
    (
        _n=0
        while [ "$_n" -lt "$_limit" ]; do
            kill -0 "$CHILD" 2>/dev/null || exit 0
            sleep 1; _n=$((_n+1))
        done
        kill "$CHILD" 2>/dev/null; sleep 2; kill -9 "$CHILD" 2>/dev/null
        exit 124
    ) >/dev/null 2>&1 &
    _watch=$!
    wait "$CHILD"; _rc=$?; CHILD=''
    if [ "$_rc" -gt 128 ]; then wait "$_watch"; [ $? = 124 ] && _rc=124
    else kill "$_watch" 2>/dev/null; wait "$_watch" 2>/dev/null; fi
    return "$_rc"
}

# --- Output layout ------------------------------------------------------------------
OUT_ROOT="$OUTPUT/${HOSTNAME_V}_${OS}_${STAMP}"
mkdir -p "$OUTPUT" || { echo "Cannot create $OUTPUT" >&2; exit 1; }
# Plain mkdir for the leaf: -p would silently accept a pre-positioned symlink at this
# predictable path and write the whole collection wherever it points.
mkdir "$OUT_ROOT" || { echo "Cannot create $OUT_ROOT (already exists?)" >&2; exit 1; }
OUT_ROOT=$(cd "$OUT_ROOT" && pwd)   # absolutize
MANIFEST="$OUT_ROOT/collection_manifest.ndjson"
LOGFILE="$OUT_ROOT/collection.log"
# Scratch lists live inside the folder just created, which nobody else can write to; a
# predictable name beside it would let another user plant a symbolic link there.
WORK="$OUT_ROOT/.work"
mkdir "$WORK" || exit 1
: > "$MANIFEST"; : > "$LOGFILE"

C_OK=0; C_ERR=0; C_SKIP=0; C_DEGRADED=0; C_BYTES=0
INCOMPLETE=0              # something other than a single step fell short

# --- Logging helpers ----------------------------------------------------------------
log() {
    _lvl="${2:-INFO}"
    _line="$(date -u '+%Y-%m-%dT%H:%M:%SZ') [$_lvl] $1"
    printf '%s\n' "$_line" | tee -a "$LOGFILE"
}

_TAB=$(printf '\t')
json_escape() {   # escape a string for embedding in JSON
    # Nearly every value is plain ASCII with nothing to escape: spare it the processes.
    case "$1" in *[!\ -~]*|*[\"\\]*) ;; *) printf '%s' "$1"; return ;; esac
    # A file name is bytes, not text. Invalid UTF-8 would make the whole line unreadable,
    # so anything that is not provably valid has its high bytes replaced.
    _je="$1"
    case "$_je" in *[!\ -~]*)
        if ! have iconv || ! printf '%s' "$_je" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1; then
            _je=$(printf '%s' "$_je" | tr '\200-\377' '?')
        fi ;;
    esac
    # A literal tab byte rather than the \t pattern: that form is a GNU/busybox sed
    # extension, and a strict sed matches a backslash followed by t instead. Remaining
    # C0 control characters are dropped rather than emitted raw, which is invalid JSON.
    printf '%s' "$_je" \
      | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/${_TAB}/\\\\t/g" \
      | tr -d '\001-\010\013\014\016-\037\177' | tr -d '\n\r'
}

# clock : NOW_UTC, and UP_CS, hundredths of a second since boot. The second does not move
# when somebody sets the clock, so it times the steps and gives such a change away. Only
# Linux has it: elsewhere times are to the second and a change goes unnoticed.
clock() {
    _ck=$(date -u '+%s %Y-%m-%dT%H:%M:%SZ'); NOW_UTC=${_ck#* }; NOW_S=${_ck%% *}
    if read -r _up _ 2>/dev/null < /proc/uptime; then
        _cs=${_up#*.}; UP_CS=$(( ${_up%.*} * 100 + 1$_cs - 100 ))
    else UP_CS=$(( NOW_S * 100 )); fi
}
clock; CLOCK_BASE=$(( NOW_S - UP_CS / 100 ))
STEP_UTC=''; STEP_CS=''; SRC_TIMES=''
# begin : the next manifest line describes something that starts now.
begin() { clock; STEP_UTC=$NOW_UTC; STEP_CS=$UP_CS; SRC_TIMES=''; }

# manifest <action> <command> <target-abs|-> <category> <exit|-> <bytes> <sha> <ms> <status> [message]
# After a 'begin' the start and the duration are its own, and <ms> is ignored.
# NOTE: POSIX sh has no local scope, so every variable here is namespaced (_j*) to avoid
# clobbering the caller's variables (run_step/copy_artifact reuse _msg, _exit, ...).
manifest() {
    _jt="$3"
    if [ "$_jt" = "-" ] || [ -z "$_jt" ]; then _jrel='null'
    # Quoted parameter expansion, not sed: a path is not a regex, and splicing one into
    # a pattern makes any . * \ or # in it change the match instead of being stripped.
    else _jrel="\"$(json_escape "${_jt#"$OUT_ROOT"/}")\""; fi
    _jexit="$5"; [ "$_jexit" = "-" ] && _jexit='null'
    _jsha="$7"; if [ -z "$_jsha" ]; then _jsha='null'; else _jsha="\"$_jsha\""; fi
    _jmsg=''
    [ -n "${10}" ] && _jmsg=",\"message\":\"$(json_escape "${10}")\""
    clock
    _jstart=${STEP_UTC:-$NOW_UTC}; _jms=${8:-0}
    [ -n "$STEP_CS" ] && _jms=$(( (UP_CS - STEP_CS) * 10 ))
    _jtimes="$SRC_TIMES"; STEP_UTC=''; STEP_CS=''; SRC_TIMES=''
    printf '{"ts_utc":"%s","start_utc":"%s","action":"%s","command":"%s","target":%s,"category":"%s","exit_code":%s,"bytes":%s,"sha256":%s,"duration_ms":%s,"status":"%s"%s%s}\n' \
        "$NOW_UTC" "$_jstart" \
        "$(json_escape "$1")" "$(json_escape "$2")" "$_jrel" "$4" "$_jexit" "${6:-0}" "$_jsha" "$_jms" "$9" "$_jtimes" "$_jmsg" \
        >> "$MANIFEST"
    case "$9" in
        ok) C_OK=$((C_OK+1)) ;; error) C_ERR=$((C_ERR+1)) ;;
        skipped) C_SKIP=$((C_SKIP+1)) ;; degraded) C_DEGRADED=$((C_DEGRADED+1)) ;;
    esac
    C_BYTES=$((C_BYTES + ${6:-0}))
    _off=$(( NOW_S - UP_CS / 100 - CLOCK_BASE ))
    if [ "$_off" -gt 2 ] || [ "$_off" -lt -2 ]; then
        CLOCK_BASE=$(( CLOCK_BASE + _off ))
        manifest clock_change 'date against /proc/uptime' - meta - 0 '' 0 degraded "the system clock moved $_off s during the collection; times before and after this line are not comparable"
        log "  the system clock moved $_off s during the collection" WARN
    fi
}

# --- Destination space --------------------------------------------------------------
free_kb() { df -Pk "$OUT_ROOT" 2>/dev/null | awk 'NR==2 {print $4}'; }
FREE_KB=$(free_kb); _since=0
# has_room <bytes> : asks df again only when the running estimate gets close.
has_room() {
    [ -n "$FREE_KB" ] || return 0
    _need=$(( ${1:-0} / 1024 + 1 ))
    if [ $(( FREE_KB - _since - _need )) -lt "$RESERVE_KB" ]; then
        FREE_KB=$(free_kb); _since=0
        [ -n "$FREE_KB" ] || return 0
        [ $(( FREE_KB - _need )) -ge "$RESERVE_KB" ] || return 1
    fi
    _since=$(( _since + _need ))
    return 0
}

# --- Unresponsive network mounts ----------------------------------------------------
# Touching a path under a dead NFS or CIFS mount blocks the shell itself, where no
# timeout can reach. Each network mount is probed once and avoided if it does not answer.
DEAD_MOUNTS=''
# /proc/mounts writes spaces and the like in octal. Decodes _mp in place.
unescape_mount() {
    case "$_mp" in *\\*) _mp=$(printf '%b' "$(printf '%s' "$_mp" | sed 's/\\\([0-7][0-7][0-7]\)/\\0\1/g')") ;; esac
}
# list_mounts : one line per mounted filesystem, "type<tab>folder<tab>device", to $WORK/mounts.
list_mounts() {
    if [ -r /proc/mounts ]; then
        while read -r _dev _mp _type _rest; do printf '%s\t%s\t%s\n' "$_type" "$_mp" "$_dev"; done < /proc/mounts
    else
        # device on /folder (type, options)
        mount 2>/dev/null | while IFS= read -r _line; do
            _dev=${_line%% on /*}; _mp=${_line#"$_dev on "}; _type=${_mp##* \(}; _mp=${_mp% \(*}
            _type=${_type%%,*}; printf '%s\t%s\t%s\n' "${_type%\)}" "$_mp" "$_dev"
        done
    fi > "$WORK/mounts"
}
is_network() {
    case "$1" in
        nfs|nfs4|cifs|smb3|smbfs|ceph|9p|afs|lustre|glusterfs|ocfs2|gfs2|fuse.*|afpfs|webdav|ftp|fusefs*|macfuse|osxfuse) return 0 ;;
    esac
    return 1
}
probe_mounts() {
    list_mounts
    while IFS="$_TAB" read -r _type _mp _dev; do
        is_network "$_type" || continue
        unescape_mount
        timed 10 ls -d "$_mp/." >/dev/null 2>&1
        [ $? = 124 ] || continue
        DEAD_MOUNTS="$DEAD_MOUNTS$_mp
"
        INCOMPLETE=1
        manifest mount_unresponsive "ls $_mp" - meta - 0 '' 0 error "$_type mount from $_dev does not answer; nothing under $_mp was collected"
        log "  $_mp ($_type) does not answer - skipping everything under it" WARN
    done < "$WORK/mounts"
}
reachable() {
    [ -n "$DEAD_MOUNTS" ] || return 0
    while IFS= read -r _m; do
        [ -n "$_m" ] || continue
        case "$1/" in "$_m"/*) return 1 ;; esac
    done <<EOF_MOUNTS
$DEAD_MOUNTS
EOF_MOUNTS
    return 0
}

# fail_status : without root, a privileged step failing is expected degradation.
# On macOS root is not enough: see check_disk_access.
FULL_ACCESS=1
fail_status() { if [ "$IS_ROOT$FULL_ACCESS" = 11 ]; then echo error; else echo degraded; fi; }

# macOS keeps some folders from root itself unless the program that launched this (Terminal,
# sshd, an agent) has been given Full Disk Access.
check_disk_access() {
    [ "$OS" = macos ] && [ "$IS_ROOT" = 1 ] || return 0
    head -c 1 '/Library/Application Support/com.apple.TCC/TCC.db' >/dev/null 2>&1 && return 0
    FULL_ACCESS=0; INCOMPLETE=1
    manifest full_disk_access 'read TCC.db' - meta - 0 '' 0 degraded 'the program this was launched from has no Full Disk Access: folders protected by macOS will be missing'
    log 'No Full Disk Access: give it to the terminal this runs from (System Settings > Privacy & Security), or protected folders will be missing.' WARN
}

PROTECTED=''              # an exit code meaning that, for the step that sets it
# run_step <action> <command-display> <target-abs> <category> : runs $CMD producing target
# The command to execute is passed as remaining args after a '--' marker.
PARTIAL_OK=''
run_step() {
    _action="$1"; _disp="$2"; _target="$3"; _cat="$4"; shift 4
    _dir="${_target%/*}"; [ -d "$_dir" ] || mkdir -p "$_dir" 2>/dev/null
    begin; _status='ok'; _msg=''; _exit=0
    if ! has_room 0; then
        manifest "$_action" "$_disp" - "$_cat" - 0 '' 0 error 'not enough free space at the destination'
        log "  $_action -> error: not enough free space" WARN
        return 0
    fi
    timed "$STEP_TIMEOUT" "$@" >"$_target" 2>>"$LOGFILE" || {
        _exit=$?; _status=$(fail_status); _msg="exit code $_exit"
        [ "$_exit" = 124 ] && _msg="stopped after ${STEP_TIMEOUT}s; the output is partial"
        # For a step where a part is worth having, running out of time is not a failure.
        [ "$_exit" = 124 ] && [ -n "$PARTIAL_OK" ] && { _status=degraded; INCOMPLETE=1; }
        [ "$_exit" = "$PROTECTED" ] && { _status=degraded; _msg='some folders are protected by the system and could not be read; collection.log has their names'; }
    }
    _bytes=0; _sha=''
    if [ -f "$_target" ]; then
        _bytes=$(wc -c < "$_target" 2>/dev/null | tr -d ' ')
        [ -z "$_bytes" ] && _bytes=0
        [ "$_bytes" -gt 0 ] && _sha=$(sha256_of "$_target")
        if [ "$_bytes" = 0 ] && [ "$_status" = ok ]; then _status='degraded'; _msg='no output produced'; fi
    elif [ "$_status" = ok ]; then _status='degraded'; _msg='no output produced'; fi
    manifest "$_action" "$_disp" "$_target" "$_cat" "$_exit" "$_bytes" "$_sha" 0 "$_status" "$_msg"
    [ "$_status" != ok ] && log "  $_action -> $_status${_msg:+: $_msg}" WARN
    return 0
}

# describe <file> : _size and SRC_TIMES. Copying a file changes its access time, and the
# copy can only keep the modification one, so the originals are written down first.
if stat -Lc '%s|%x|%y|%z' / >/dev/null 2>&1; then STAT_KIND=gnu
elif TZ=UTC0 stat -L -f '%z|%Sa|%Fa' -t '%Y' / >/dev/null 2>&1; then STAT_KIND=bsd
else STAT_KIND=''; fi
iso() { _it=${1#* }; ISO="${1%% *}T${_it%% *}Z"; }      # 2026-01-02 03:04:05.678 +0000
source_time() { SRC_TIMES="$SRC_TIMES,\"source_$1_utc\":\"$2\""; }
describe() {
    SRC_TIMES=''; _st=''; _size=''
    case "$STAT_KIND" in
        gnu) _st=$(TZ=UTC0 stat -Lc '%s|%x|%y|%z' "$1" 2>/dev/null) ;;
        # Date and fraction come apart. The time zone is ours, so the Z is true.
        bsd) _st=$(TZ=UTC0 stat -L -f '%z|%Sa %Fa|%Sm %Fm|%Sc %Fc|%SB %FB' -t '%Y-%m-%dT%H:%M:%S' "$1" 2>/dev/null) ;;
    esac
    if [ -n "$_st" ]; then
        _size=${_st%%|*}
        for _which in accessed modified changed created; do
            case "$_st" in *'|'*) _st=${_st#*|} ;; *) break ;; esac
            _one=${_st%%|*}
            if [ "$STAT_KIND" = gnu ]; then iso "$_one"
            else ISO=${_one%% *}; case "$_one" in *.*) ISO="$ISO.${_one##*.}" ;; esac; ISO="${ISO}Z"; fi
            source_time "$_which" "$ISO"
        done
    else
        # shellcheck disable=SC2012  # the size field of a single, known file
        _size=$(ls -lnL "$1" 2>/dev/null | awk 'NR==1 {print $5}')
    fi
    _size=${_size:-0}
}

# copy_artifact <source-abs> : copy a file into [root]/ preserving its absolute path
# Only regular files are opened. A FIFO blocks forever and a device never ends, and both
# can be planted under a name we ask for. A symbolic link is recorded with its target -
# a history file pointing at /dev/null is a finding - and followed only to a regular file.
copy_artifact() {
    _src="$1"
    reachable "$_src" || return 0
    if [ -L "$_src" ]; then
        _to=$(readlink "$_src" 2>/dev/null)
        manifest symlink "readlink $_src" - disk - 0 '' 0 ok "$_src -> $_to"
        case "$_to" in /*) reachable "$_to" || return 0 ;; esac
    fi
    if [ ! -f "$_src" ]; then
        [ -e "$_src" ] && [ ! -d "$_src" ] &&
            manifest file_copy "cp $_src" - disk - 0 '' 0 skipped 'not a regular file (FIFO, socket or device)'
        return 0
    fi
    begin; describe "$_src"
    # A sparse file reads back at its apparent size: /var/log/lastlog is indexed by UID,
    # and directory-service UIDs make it hundreds of GB of zeros on a few KB of disk.
    if [ "$_size" -gt 1073741824 ]; then
        _alloc=$(du -kL "$_src" 2>/dev/null | awk 'NR==1 {print $1}'); _alloc=${_alloc:-0}
        if [ $(( _size / 1024 / 4 )) -gt "$_alloc" ]; then
            INCOMPLETE=1
            manifest file_copy "cp $_src" - disk - 0 '' 0 skipped "sparse file: $_size bytes apparent, $_alloc KB allocated"
            log "  $_src skipped: sparse, $_size bytes apparent" WARN
            return 0
        fi
    fi
    if ! has_room "$_size"; then
        manifest file_copy "cp $_src" - disk - 0 '' 0 error "not enough free space at the destination for $_size bytes"
        log "  $_src -> error: not enough free space" WARN
        return 0
    fi
    _target="$OUT_ROOT/[root]${_src}"
    _dir="${_target%/*}"; mkdir -p "$_dir" 2>/dev/null
    _status='ok'; _msg=''; _exit=0
    timed "$COPY_TIMEOUT" cp -p "$_src" "$_target" 2>>"$LOGFILE" || {
        _exit=$?; _status=$(fail_status); _msg="cp exit $_exit"
        [ "$_exit" = 124 ] && _msg="stopped after ${COPY_TIMEOUT}s; the copy is partial"
    }
    _bytes=0; _sha=''
    if [ -f "$_target" ]; then
        _bytes=$(wc -c < "$_target" 2>/dev/null | tr -d ' '); [ -z "$_bytes" ] && _bytes=0
        [ "$_bytes" -gt 0 ] && _sha=$(sha256_of "$_target")
        # An empty file is not a collected artifact, whoever emptied it.
        if [ "$_bytes" = 0 ] && [ "$_status" = ok ]; then _status='degraded'; _msg='the source is empty'; fi
    fi
    manifest 'file_copy' "cp $_src" "$_target" 'disk' "$_exit" "$_bytes" "$_sha" 0 "$_status" "$_msg"
    case "$_status" in ok) ;; *) [ "$_bytes" -gt 0 ] || [ "$_exit" != 0 ] && log "  file_copy $_src -> $_status: $_msg" WARN ;; esac
    return 0
}

# ==================================================================================
#  Collection modules
# ==================================================================================
# Consume a file list, by path, in the CURRENT shell, then discard the list.
# It must be called as a plain command and never as the right-hand side of a pipeline:
# POSIX runs every stage of a pipeline in a subshell, so counters incremented in there
# are lost when it closes, silently understating the run summary.
# The list lives in the scratch folder and is removed either way.
copy_list() {
    while IFS= read -r f; do
        if [ -e "$f" ] || [ -L "$f" ]; then copy_artifact "$f"
        else manifest file_copy "cp $f" - disk - 0 '' 0 skipped 'gone since it was listed, or its name contains a line break'; fi
    done < "$1"
    rm -f "$1"
}

# list_tree <dir> <depth> [find tests...] : files and links under a tree, into $LIST. What
# find could not read is recorded: its siblings are still collected, but not silently.
LIST="$WORK/list"
list_tree() {
    _lt_dir="$1"; _lt_depth="$2"; shift 2
    timed "$STEP_TIMEOUT" find "$_lt_dir" -maxdepth "$_lt_depth" \( -type f -o -type l \) "$@" >"$LIST" 2>"$WORK/err" || {
        _exit=$?
        _msg=$(head -n 3 "$WORK/err" | tr '\n' ' ')
        [ "$_exit" = 124 ] && _msg="stopped after ${STEP_TIMEOUT}s; the listing is partial"
        manifest tree_unreadable "find $_lt_dir" - disk "$_exit" 0 '' 0 "$(fail_status)" "$_msg"
        log "  $_lt_dir could not be read completely: $_msg" WARN
    }
    cat "$WORK/err" >> "$LOGFILE"
}

# copy_tree <dir> <depth> [find tests...] : every file under a tree, into [root]/.
copy_tree() {
    reachable "$1" && [ -d "$1" ] || return 0
    list_tree "$@"
    copy_list "$LIST"
}

# copy_limited <dir> <depth> [find tests...] : the same for a folder where anybody leaves
# anything, such as /tmp. Files over $_max MB, and those past the first LIMITED_FILES, stay
# behind with a line in the manifest. The output may be in there: it does not copy itself.
LIMITED_FILES=5000
copy_limited() {
    reachable "$1" && [ -d "$1" ] || return 0
    _cl_dir="$1"; _cl_depth="$2"; shift 2
    set -- "$@" ! -path "$OUT_ROOT/*" ! -path "$WORK/*"
    list_tree "$_cl_dir" "$_cl_depth" "$@" -size +"$((_max * 2048))"
    while IFS= read -r f; do
        manifest file_copy "cp $f" - disk - 0 '' 0 skipped "over the limit of $_max MB for this folder"
    done < "$LIST"
    list_tree "$_cl_dir" "$_cl_depth" "$@" ! -size +"$((_max * 2048))"
    _cl_n=$(wc -l < "$LIST" | tr -d ' ')
    if [ "$_cl_n" -gt "$LIMITED_FILES" ]; then
        INCOMPLETE=1
        manifest tree_limit "find $_cl_dir" - disk - 0 '' 0 degraded "$_cl_n files: only the first $LIMITED_FILES were copied"
        log "  $_cl_dir has $_cl_n files: only the first $LIMITED_FILES are copied" WARN
        head -n "$LIMITED_FILES" "$LIST" > "$LIST.cut" && mv "$LIST.cut" "$LIST"
    fi
    copy_list "$LIST"
}

# The raw systemd journal. On hosts with no syslog daemon it is the only record of who
# logged on, so it is always collected: whole with --profile full, otherwise the newest
# files up to a limit, with every file left out named in the manifest.
copy_journal() {
    _left=$(( JOURNAL_MAX_MB * 1024 )); _omitted=0
    for d in /var/log/journal /run/log/journal; do
        reachable "$d" && [ -d "$d" ] || continue
        # shellcheck disable=SC2012  # names are machine ids and sequence numbers
        timed "$STEP_TIMEOUT" find "$d" -maxdepth 4 -type f -exec ls -1t {} + >"$LIST" 2>>"$LOGFILE"
        while IFS= read -r f; do
            if [ "$PROFILE" = quick ]; then
                _kb=$(du -k "$f" 2>/dev/null | awk 'NR==1 {print $1}'); _kb=${_kb:-0}
                if [ "$_kb" -gt "$_left" ]; then
                    _omitted=$((_omitted+1))
                    manifest file_copy "cp $f" - disk - 0 '' 0 skipped "over the ${JOURNAL_MAX_MB} MB journal limit of the quick profile"
                    continue
                fi
                _left=$(( _left - _kb ))
            fi
            copy_artifact "$f"
        done < "$LIST"
        rm -f "$LIST"
    done
    if [ "$_omitted" -gt 0 ]; then
        INCOMPLETE=1
        log "  $_omitted older journal file(s) left out - use --profile full for all of them" WARN
    fi
}

# Every file of the host with its times, owner and size, in mactime format. Taken before the
# first copy, because reading a file changes its access time. Kernel and network filesystems
# are left out: the first hold no files, the second are not this host's.
collect_bodyfile() { write_bodyfile /; }
write_bodyfile() {
    if [ -z "$STAT_KIND" ]; then
        INCOMPLETE=1
        manifest bodyfile "stat of every file under $1" - disk - 0 '' 0 skipped 'no stat here that can be told what to print'
        log '  no bodyfile: no stat here that can be told what to print' WARN
        return 0
    fi
    log 'Listing every file with its times (bodyfile)'
    _bf_root="$1"; _nl='
'
    if [ "$STAT_KIND" = gnu ]; then
        # An old stat does not know the creation time.
        _birth='%W'; case "$(stat -c '%W' / 2>/dev/null)" in ''|*[!0-9]*) _birth=0 ;; esac
        _opt=-c; _name='%n'; _fields="%i|%A|%u|%g|%s|%X|%Y|%Z|$_birth"
    else _opt=-f; _name='%N'; _fields='%i|%Sp|%u|%g|%z|%a|%m|%c|%B'; fi
    set -- -path "$OUT_ROOT"
    # On macOS its contents are already under /, through firmlinks.
    [ "$OS" = macos ] && set -- "$@" -o -path /System/Volumes/Data
    [ -f "$WORK/mounts" ] || list_mounts
    while IFS="$_TAB" read -r _type _mp _dev; do
        case "$_type" in
            proc|sysfs|cgroup|cgroup2|devpts|debugfs|tracefs|securityfs|pstore|bpf|configfs|fusectl|mqueue|hugetlbfs|binfmt_misc|nsfs|rpc_pipefs|selinuxfs|efivarfs|autofs) ;;
            devfs|fdescfs|procfs|linprocfs|linsysfs) ;;
            *) is_network "$_type" || continue ;;
        esac
        unescape_mount
        # find takes a pattern, not a path.
        case "$_mp" in *[][*?\\]*) _mp=$(printf '%s' "$_mp" | sed 's/[][*?\\]/\\&/g') ;; esac
        set -- "$@" -o -path "$_mp"
    done < "$WORK/mounts"
    # A line break in a name would let whoever chose it write lines of their own: there it
    # becomes a question mark. Files that vanish while being listed are normal; the rest is not.
    _limit_was=$STEP_TIMEOUT; STEP_TIMEOUT=$BODYFILE_TIMEOUT; PROTECTED=75
    opt=$_opt; export opt OS
    # shellcheck disable=SC2016  # expanded by the inner shell
    run_step bodyfile "find $_bf_root -exec stat {} +" "$OUT_ROOT/bodyfile/bodyfile.txt" disk sh -c '
        err="$1"; shift
        "$@" 2>"$err"; rc=$?
        [ "$rc" -le 1 ] || exit "$rc"
        grep -v "No such file or directory" "$err" >"$err.2" || exit 0
        cat "$err.2" >&2
        # Not even root may read some folders of macOS.
        [ "$OS" = macos ] && ! grep -v "Operation not permitted" "$err.2" >/dev/null && exit 75
        exit 1' sh "$WORK/bodyfile.err" \
        find "$_bf_root" \( "$@" \) -prune -o -path "*$_nl*" -exec sh -c '
            for f do s=$(stat "$opt" "$0" "$f") && printf "0|%s|%s\n" "$(printf "%s" "$f" | tr "\n" "?")" "$s"; done' "$_fields" {} + -o -exec stat "$_opt" "0|$_name|$_fields" {} +
    STEP_TIMEOUT=$_limit_was; PROTECTED=''
}

# What is copied is this list; everything else in this script is how. '%user%' stands for each
# home folder. Fields: system|kind|needs root|profiles|depth|only these names|except|path
# >>> artifact catalog (generated by tools/build_catalog.py from artifacts/ - do not edit here)
catalog() {
    cat <<'EOF_CATALOG'
# nix_accounts: Which accounts and groups are there?
unix|file|0|quick|||||/etc/passwd
unix|file|0|quick|||||/etc/group
# nix_name_resolution: Has name resolution been altered?
unix|file|0|quick|||||/etc/hosts
unix|file|0|quick|||||/etc/resolv.conf
# nix_sudoers: Who can become root?
unix|file|0|quick|||||/etc/sudoers
unix|tree|0|quick|1||||/etc/sudoers.d
# nix_ssh_config: How does the SSH server let people in?
unix|file|0|quick|||||/etc/ssh/sshd_config
unix|file|0|quick|||||/etc/ssh/ssh_config
unix|tree|0|quick|1||||/etc/ssh/sshd_config.d
unix|tree|0|quick|1||||/etc/ssh/ssh_config.d
# nix_accounts_backup: Which accounts were there before the last change? An account added or removed shows up as a difference.
unix|file|0|quick|||||/etc/passwd-
unix|file|0|quick|||||/etc/group-
# nix_network_access: Who may connect, and where are names looked up?
unix|file|0|quick|||||/etc/hosts.allow
unix|file|0|quick|||||/etc/hosts.deny
unix|file|0|quick|||||/etc/nsswitch.conf
# nix_logs: Who logged on, what ran and what failed? Everything under /var/log, rotated files included.
unix|tree|0|quick|8||/var/log/journal/*||/var/log
# nix_log_config: What is logged, where is it sent, and has it been turned off?
unix|file|0|quick|||||/etc/syslog.conf
unix|tree|0|quick|1||||/etc/syslog.d
unix|file|0|quick|||||/etc/rsyslog.conf
unix|tree|0|quick|1||||/etc/rsyslog.d
unix|file|0|quick|||||/etc/syslog-ng/syslog-ng.conf
unix|tree|0|quick|1||||/etc/syslog-ng/conf.d
unix|file|0|quick|||||/etc/logrotate.conf
unix|tree|0|quick|1||||/etc/logrotate.d
# nix_cron: Which jobs are scheduled, and what do they run?
unix|file|0|quick|||||/etc/crontab
unix|tree|0|quick|2||||/etc/cron.d
unix|tree|0|quick|2||||/etc/cron.hourly
unix|tree|0|quick|2||||/etc/cron.daily
unix|tree|0|quick|2||||/etc/cron.weekly
unix|tree|0|quick|2||||/etc/cron.monthly
unix|tree|0|quick|2||||/var/spool/cron
unix|tree|0|quick|2||||/var/spool/cron/crontabs
# nix_cron_access: Who may schedule jobs?
unix|file|0|quick|||||/etc/cron.allow
unix|file|0|quick|||||/etc/cron.deny
# nix_boot_scripts: What runs at boot, outside systemd?
unix|file|0|quick|||||/etc/rc.local
unix|tree|0|quick|1||||/etc/init.d
unix|tree|0|quick|1||||/etc/rc.d
# nix_login_hooks: What runs when somebody logs in, and has authentication been altered?
unix|file|0|quick|||||/etc/profile
unix|file|0|quick|||||/etc/bash.bashrc
unix|tree|0|quick|1||||/etc/profile.d
unix|tree|0|quick|1||||/etc/update-motd.d
unix|tree|0|quick|1||||/etc/pam.d
# nix_environment: Which variables and commands reach every session, whatever the shell?
unix|file|0|quick|||||/etc/environment
unix|file|0|quick|||||/etc/bashrc
unix|file|0|quick|||||/etc/zshrc
unix|file|0|quick|||||/etc/zprofile
unix|file|0|quick|||||/etc/zshenv
unix|tree|0|quick|1||||/etc/zsh
# nix_inetd: Does a connection to a port start a program?
unix|file|0|quick|||||/etc/inetd.conf
unix|file|0|quick|||||/etc/xinetd.conf
unix|tree|0|quick|1||||/etc/xinetd.d
# nix_authorized_keys: Which keys can log in as each user?
unix|file|0|quick|||||%user%/.ssh/authorized_keys
unix|file|0|quick|||||%user%/.ssh/authorized_keys2
# nix_ssh_client: Where has each user connected to over SSH, and with which keys?
unix|file|0|quick|||||%user%/.ssh/known_hosts
unix|file|0|quick|||||%user%/.ssh/config
unix|file|0|quick|||||%user%/.ssh/*.pub
# nix_shell_startup: What runs when each user opens a shell?
unix|file|0|quick|||||%user%/.bashrc
unix|file|0|quick|||||%user%/.bash_profile
unix|file|0|quick|||||%user%/.profile
unix|file|0|quick|||||%user%/.bash_logout
unix|file|0|quick|||||%user%/.zshrc
unix|file|0|quick|||||%user%/.zprofile
unix|file|0|quick|||||%user%/.bash_login
unix|file|0|quick|||||%user%/.bash_aliases
unix|file|0|quick|||||%user%/.kshrc
unix|file|0|quick|||||%user%/.zshenv
unix|file|0|quick|||||%user%/.zlogin
unix|file|0|quick|||||%user%/.zlogout
unix|file|0|quick|||||%user%/.config/fish/config.fish
unix|tree|0|quick|1||||%user%/.config/fish/conf.d
# nix_shell_history: What did each user type?
unix|file|0|quick|||||%user%/.bash_history
unix|file|0|quick|||||%user%/.zsh_history
unix|file|0|quick|||||%user%/.sh_history
unix|file|0|quick|||||%user%/.ash_history
unix|file|0|quick|||||%user%/.local/share/fish/fish_history
# nix_app_history: What did each user do inside editors, interpreters and database clients?
unix|file|0|quick|||||%user%/.python_history
unix|file|0|quick|||||%user%/.mysql_history
unix|file|0|quick|||||%user%/.psql_history
unix|file|0|quick|||||%user%/.viminfo
unix|file|0|quick|||||%user%/.lesshst
unix|file|0|quick|||||%user%/.sqlite_history
unix|file|0|quick|||||%user%/.rediscli_history
unix|file|0|quick|||||%user%/.node_repl_history
unix|file|0|quick|||||%user%/.dbshell
unix|file|0|quick|||||%user%/.wget-hsts
# nix_ssh_rc: What runs when somebody logs in over SSH, before their shell?
unix|file|0|quick|||||/etc/ssh/sshrc
unix|file|0|quick|||||%user%/.ssh/rc
unix|file|0|quick|||||%user%/.ssh/environment
# nix_shell_history_more: The same, in other shells, and the copies that some keep of the previous one.
unix|file|0|quick|||||%user%/.bash_history?*
unix|file|0|quick|||||%user%/.zsh_history?*
unix|file|0|quick|||||%user%/.zhistory
unix|file|0|quick|||||%user%/.histfile
unix|file|0|quick|||||%user%/.history
unix|file|0|quick|||||%user%/.mksh_history
unix|file|0|quick|||||%user%/.ksh_history
unix|file|0|quick|||||%user%/.local/share/powershell/PSReadLine/ConsoleHost_history.txt
# nix_anydesk: Who connected with AnyDesk, from which address, and which files were moved?
unix|tree|0|quick|3|*.trace* *.conf *.txt|||%user%/.anydesk
unix|tree|0|quick|3|*.trace* *.conf *.txt|||/etc/anydesk
# nix_agents: Is there a MeshAgent or ScreenConnect here, and which server does it obey?
unix|tree|0|quick|3|*.msh *.log *.txt *.config|||/usr/local/mesh_services
unix|tree|0|quick|3|*.msh *.log *.txt *.config|||/usr/local/mesh
unix|tree|0|quick|3|*.msh *.log *.txt *.config|||/opt/meshagent
unix|tree|0|quick|3|*.msh *.log *.txt *.config|||/opt/screenconnect*
unix|tree|0|quick|3|*.msh *.log *.txt *.config|||/opt/connectwisecontrol*
# nix_vnc: Was a VNC session opened, and when?
unix|tree|0|quick|2|*.log config xstartup|||%user%/.vnc
unix|tree|0|quick|2|*.log config xstartup|||%user%/.config/tigervnc
unix|tree|0|quick|2|*.log config xstartup|||%user%/.local/state/tigervnc
# nix_tunnels: Is there a tunnel that lets somebody in, or traffic out, past the firewall?
unix|tree|0|quick|2|*.yml *.yaml *.json *.log|||%user%/.cloudflared
unix|tree|0|quick|2|*.yml *.yaml *.json *.log|||/etc/cloudflared
unix|tree|0|quick|2|*.yml *.yaml *.json *.log|||/usr/local/etc/cloudflared
unix|tree|0|quick|2|*.yml *.yaml *.json *.log|||%user%/.config/ngrok
unix|tree|0|quick|2|*.yml *.yaml *.json *.log|||%user%/.ngrok2
unix|tree|0|quick|2|*.yml *.yaml *.json *.log|||%user%/.vscode/cli
# nix_rclone: Where was data copied to with rclone? Its file has the destinations.
unix|file|0|quick|||||%user%/.config/rclone/rclone.conf
unix|file|0|quick|||||%user%/.rclone.conf
# nix_file_transfer: What was sent with MEGA or FileZilla, and to which servers?
unix|tree|0|quick|2|*.log* *.xml *.sqlite3*|||%user%/.megaCmd
unix|tree|0|quick|2|*.log* *.xml *.sqlite3*|||%user%/.config/filezilla
# lin_identity: Which host is this, and in what time zone?
linux|file|0|quick|||||/etc/hostname
linux|file|0|quick|||||/etc/machine-id
linux|file|0|quick|||||/etc/timezone
linux|file|0|quick|||||/etc/os-release
# lin_passwords: Which accounts have a password, and when was it changed?
linux|file|1|quick|||||/etc/shadow
linux|file|1|quick|||||/etc/gshadow
# lin_password_backups: Which accounts had a password before the last change?
linux|file|1|quick|||||/etc/shadow-
linux|file|1|quick|||||/etc/gshadow-
# lin_sessions: Who is logged in now?
linux|file|0|quick|||||/run/utmp
# lin_system_config: Who may log on and how, and what is mounted, shared or trusted?
linux|file|0|quick|||||/etc/fstab
linux|file|0|quick|||||/etc/exports
linux|file|0|quick|||||/etc/login.defs
linux|tree|0|quick|6||||/etc/security
linux|file|0|quick|||||/etc/hosts.equiv
linux|file|0|quick|||||%user%/.rhosts
linux|file|0|quick|||||%user%/.shosts
linux|file|0|quick|||||/etc/selinux/config
linux|tree|0|quick|6||||/etc/netplan
linux|tree|0|quick|6||||/etc/sysconfig/network-scripts
linux|tree|0|quick|6||||/etc/systemd/network
linux|file|0|quick|||||/etc/krb5.conf
linux|file|0|quick|||||/etc/sssd/sssd.conf
# lin_firewall_config: Which firewall rules come back after a restart?
linux|tree|0|quick|6||||/etc/iptables
linux|file|0|quick|||||/etc/sysconfig/iptables
linux|file|0|quick|||||/etc/sysconfig/ip6tables
linux|file|0|quick|||||/etc/nftables.conf
linux|tree|0|quick|6||||/etc/nftables
linux|tree|0|quick|6||||/etc/ufw
linux|tree|0|quick|6||||/etc/firewalld
# lin_audit_config: What does auditd watch, and has it been weakened?
linux|tree|1|quick|2||||/etc/audit
# lin_login_databases: Who logged on? Where recent distributions keep it, in place of wtmp and lastlog.
linux|tree|0|quick|6|*.db *.db-wal *.db-shm *.db-journal|||/var/lib/wtmpdb
linux|tree|0|quick|6|*.db *.db-wal *.db-shm *.db-journal|||/var/lib/lastlog
# lin_systemd_units: Which services and timers start on their own?
linux|tree|0|quick|2|*.service *.timer|||/etc/systemd/system
linux|tree|0|quick|2|*.service *.timer|||/lib/systemd/system
linux|tree|0|quick|2|*.service *.timer|||/usr/lib/systemd/system
linux|tree|0|quick|2|*.service *.timer|||/etc/systemd/user
# lin_preload: Is a library forced into every process? Any entry in ld.so.preload is a strong sign of a rootkit.
linux|file|0|quick|||||/etc/ld.so.preload
linux|tree|0|quick|1||||/etc/ld.so.conf.d
# lin_pam_modules: Are there authentication modules where only the distribution should put them?
linux|tree|0|quick|1||||/lib/security
linux|tree|0|quick|1||||/lib64/security
linux|tree|0|quick|1||||/lib/x86_64-linux-gnu/security
linux|tree|0|quick|1||||/lib/aarch64-linux-gnu/security
linux|tree|0|quick|1||||/lib/i386-linux-gnu/security
linux|tree|0|quick|1||||/lib/arm-linux-gnueabihf/security
# lin_systemd_dropins: Which services were changed without touching their file, and what starts them? Drop-ins, sockets, watched paths and links that enable them.
linux|tree|0|quick|2|*.conf *.socket *.path *.mount *.automount *.target|||/etc/systemd/system
linux|tree|0|quick|2|*.conf *.socket *.path *.mount *.automount *.target|||/etc/systemd/user
# lin_systemd_vendor: The same, where packages put theirs.
linux|tree|0|quick|2|*.conf *.socket *.path|||/lib/systemd/system
linux|tree|0|quick|2|*.conf *.socket *.path|||/usr/lib/systemd/system
# lin_systemd_local: Are there units where few people look? Installed by hand, or created on the fly with systemd-run and gone after a restart.
linux|tree|0|quick|2||||/usr/local/lib/systemd/system
linux|tree|0|quick|2||||/run/systemd/system
linux|tree|0|quick|2||||/run/systemd/transient
# lin_systemd_user: Which services has each user started for themselves, without being root?
linux|tree|0|quick|2||||%user%/.config/systemd/user
linux|tree|0|quick|2||||%user%/.local/share/systemd/user
# lin_systemd_generators: Does a program write units at every boot?
linux|tree|0|quick|1||||/etc/systemd/system-generators
linux|tree|0|quick|1||||/usr/local/lib/systemd/system-generators
linux|tree|0|quick|1||||/etc/systemd/user-generators
# lin_systemd_config: Does the journal survive a restart, and how is systemd set up?
linux|tree|0|quick|2|*.conf|||/etc/systemd
# lin_at_anacron: Which jobs were left for later with at, or run by anacron?
linux|tree|0|quick|2||||/var/spool/at
linux|file|0|quick|||||/etc/anacrontab
linux|tree|0|quick|2||||/var/spool/anacron
linux|file|0|quick|||||/etc/at.allow
linux|file|0|quick|||||/etc/at.deny
# lin_udev: What runs when a device is connected?
linux|tree|0|quick|1||||/etc/udev/rules.d
linux|tree|0|quick|1||||/run/udev/rules.d
linux|tree|0|quick|1||||/usr/local/lib/udev/rules.d
# lin_modules_load: Which kernel modules are loaded at boot, with which options, and what runs in their place?
linux|file|0|quick|||||/etc/modules
linux|tree|0|quick|1||||/etc/modules-load.d
linux|tree|0|quick|1||||/etc/modprobe.d
linux|file|0|quick|||||/etc/modprobe.conf
# lin_kernel_settings: Were protections of the kernel turned off, and what is added to its boot?
linux|file|0|quick|||||/etc/sysctl.conf
linux|tree|0|quick|2||||/etc/sysctl.d
linux|file|0|quick|||||/etc/default/grub
linux|tree|0|quick|2||||/etc/default/grub.d
linux|tree|0|quick|2||||/etc/initramfs-tools/hooks
linux|tree|0|quick|2||||/etc/initramfs-tools/scripts
linux|tree|0|quick|2||||/etc/dracut.conf.d
linux|tree|0|quick|2||||/etc/binfmt.d
# lin_autostart: What opens with the desktop?
linux|tree|0|quick|1||||/etc/xdg/autostart
linux|tree|0|quick|1||||%user%/.config/autostart
linux|file|0|quick|||||%user%/.xprofile
linux|file|0|quick|||||%user%/.xinitrc
linux|file|0|quick|||||%user%/.xsession
# lin_package_hooks: Does something run on every update, and where do packages come from?
linux|file|0|quick|||||/etc/apt/apt.conf
linux|tree|0|quick|1||||/etc/apt/apt.conf.d
linux|file|0|quick|||||/etc/apt/sources.list
linux|tree|0|quick|1||||/etc/apt/sources.list.d
linux|tree|0|quick|1||||/etc/dpkg/dpkg.cfg.d
linux|file|0|quick|||||/etc/yum.conf
linux|tree|0|quick|1||||/etc/yum.repos.d
linux|tree|0|quick|1||||/etc/yum/pluginconf.d
linux|file|0|quick|||||/etc/dnf/dnf.conf
linux|tree|0|quick|1||||/etc/dnf/plugins
# lin_network_hooks: What runs when the network comes up?
linux|tree|0|quick|2||||/etc/NetworkManager/dispatcher.d
linux|tree|0|quick|2||||/etc/networkd-dispatcher
linux|file|0|quick|||||/etc/network/interfaces
linux|tree|0|quick|2||||/etc/network/interfaces.d
linux|tree|0|quick|2||||/etc/network/if-pre-up.d
linux|tree|0|quick|2||||/etc/network/if-up.d
linux|tree|0|quick|2||||/etc/network/if-down.d
linux|tree|0|quick|2||||/etc/network/if-post-down.d
linux|tree|0|quick|2||||/etc/dhcp/dhclient-enter-hooks.d
linux|tree|0|quick|2||||/etc/dhcp/dhclient-exit-hooks.d
# lin_polkit: Who may do privileged things without sudo?
linux|tree|1|quick|3||||/etc/polkit-1/rules.d
linux|tree|1|quick|3||||/etc/polkit-1/localauthority
# lin_staging: What was left where anybody can write? Tools, scripts and stolen data usually pass through here.
linux|tree|0|quick|6|||20|/tmp
linux|tree|0|quick|6|||20|/var/tmp
linux|tree|0|quick|6|||20|/dev/shm
# lin_trash: What did each user delete, and when?
linux|tree|0|quick|6|*.trashinfo|||%user%/.local/share/Trash/info
# lin_recent_files: Which files did each user open on the desktop?
linux|file|0|quick|||||%user%/.local/share/recently-used.xbel
# lin_browser_history: Which sites did each user visit, and what did they download?
linux|tree|0|quick|3|places.sqlite places.sqlite-wal places.sqlite-shm History History-journal History-wal History-shm|||%user%/.mozilla/firefox
linux|tree|0|quick|3|places.sqlite places.sqlite-wal places.sqlite-shm History History-journal History-wal History-shm|||%user%/snap/firefox/common/.mozilla/firefox
linux|tree|0|quick|3|places.sqlite places.sqlite-wal places.sqlite-shm History History-journal History-wal History-shm|||%user%/.config/google-chrome
linux|tree|0|quick|3|places.sqlite places.sqlite-wal places.sqlite-shm History History-journal History-wal History-shm|||%user%/.config/chromium
linux|tree|0|quick|3|places.sqlite places.sqlite-wal places.sqlite-shm History History-journal History-wal History-shm|||%user%/snap/chromium/common/chromium
# lin_teamviewer: Who connected with TeamViewer?
linux|tree|0|quick|3|*.log Connections*.txt tvchatfilecache.db*|||/opt/teamviewer/logfiles
linux|tree|0|quick|3|*.log Connections*.txt tvchatfilecache.db*|||%user%/.local/share/teamviewer*
# lin_remote_desktops: The same, with RustDesk and Splashtop.
linux|tree|0|quick|3||||%user%/.local/share/logs/RustDesk
linux|tree|0|quick|3||||%user%/.config/rustdesk
linux|tree|0|quick|3||||/opt/splashtop*/log
linux|tree|0|quick|3||||/opt/splashtop*/config
# lin_vpn: Which private networks does this host join?
linux|tree|1|quick|3|*.conf *.ovpn *.json|||/etc/wireguard
linux|tree|1|quick|3|*.conf *.ovpn *.json|||/etc/openvpn
linux|tree|1|quick|3|*.conf *.ovpn *.json|||/etc/netbird
linux|tree|1|quick|3|*.conf *.ovpn *.json|||/var/lib/zerotier-one
# lin_file_transfer: What was sent with MEGAsync, or with FileZilla installed as a Flatpak?
linux|tree|0|quick|4|*.log* *.db *.db-wal *.xml *.sqlite3*|||%user%/.local/share/data/Mega Limited/MEGAsync
linux|tree|0|quick|4|*.log* *.db *.db-wal *.xml *.sqlite3*|||%user%/.var/app/org.filezillaproject.Filezilla
# mac_launchd: What does launchd start, for the system and for each user?
macos|tree|0|quick|1|*.plist|||/Library/LaunchDaemons
macos|tree|0|quick|1|*.plist|||/Library/LaunchAgents
macos|tree|0|quick|1|*.plist|||%user%/Library/LaunchAgents
# mac_login_items: Which items were allowed to open at login or in the background?
macos|tree|0|quick|1||||/var/db/com.apple.backgroundtaskmanagement
macos|file|0|quick|||||%user%/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm
# mac_cron_at: Which jobs are scheduled with cron or at?
macos|tree|1|quick|1||||/var/at/tabs
macos|tree|1|quick|1||||/var/at/jobs
# mac_periodic: What runs every day, week and month, or on a system event?
macos|tree|0|quick|3||||/etc/periodic
macos|file|0|quick|||||/etc/periodic.conf
macos|tree|0|quick|3||||/etc/emond.d
macos|tree|0|quick|3||||/Library/StartupItems
# mac_firewall_rules: Has the packet filter been altered?
macos|file|0|quick|||||/etc/pf.conf
macos|tree|0|quick|1||||/etc/pf.anchors
# mac_managed_preferences: Which settings were forced on this Mac by a configuration profile?
macos|tree|0|quick|2||||/Library/Managed Preferences
# mac_privacy_permissions: Which programs may read the disk, the screen, the keyboard or the camera?
macos|file|1|quick|||||/Library/Application Support/com.apple.TCC/TCC.db
macos|file|1|quick|||||/Library/Application Support/com.apple.TCC/TCC.db-wal
macos|file|1|quick|||||/Library/Application Support/com.apple.TCC/TCC.db-shm
macos|file|1|quick|||||%user%/Library/Application Support/com.apple.TCC/TCC.db
macos|file|1|quick|||||%user%/Library/Application Support/com.apple.TCC/TCC.db-wal
macos|file|1|quick|||||%user%/Library/Application Support/com.apple.TCC/TCC.db-shm
# mac_quarantine: What was downloaded, with which program and from where?
macos|file|0|quick|||||%user%/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2
macos|file|0|quick|||||%user%/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2-wal
macos|file|0|quick|||||%user%/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2-shm
# mac_app_usage: Which applications did each user have in front, and when?
macos|file|1|quick|||||%user%/Library/Application Support/Knowledge/knowledgeC.db
macos|file|1|quick|||||%user%/Library/Application Support/Knowledge/knowledgeC.db-wal
macos|file|1|quick|||||%user%/Library/Application Support/Knowledge/knowledgeC.db-shm
macos|file|1|quick|||||/var/db/CoreDuet/Knowledge/knowledgeC.db
macos|file|1|quick|||||/var/db/CoreDuet/Knowledge/knowledgeC.db-wal
macos|file|1|quick|||||/var/db/CoreDuet/Knowledge/knowledgeC.db-shm
# mac_recent_items: Which files, applications and servers did each user open?
macos|tree|0|quick|2|*.sfl *.sfl2 *.sfl3 *.sfl4|||%user%/Library/Application Support/com.apple.sharedfilelist
# mac_zsh_sessions: What did each user type, in each window of the terminal?
macos|tree|0|quick|1||||%user%/.zsh_sessions
# mac_safari_history: Which sites did each user visit, and what did they download?
macos|file|1|quick|||||%user%/Library/Safari/History.db
macos|file|1|quick|||||%user%/Library/Safari/History.db-wal
macos|file|1|quick|||||%user%/Library/Safari/History.db-shm
macos|file|1|quick|||||%user%/Library/Safari/Downloads.plist
# mac_chromium_history: The same, in Chrome and Edge.
macos|tree|0|quick|2|History History-journal History-wal History-shm|||%user%/Library/Application Support/Google/Chrome
macos|tree|0|quick|2|History History-journal History-wal History-shm|||%user%/Library/Application Support/Microsoft Edge
# mac_firefox_history: The same, in Firefox.
macos|tree|0|quick|2|places.sqlite places.sqlite-wal places.sqlite-shm|||%user%/Library/Application Support/Firefox/Profiles
# mac_remote_access: Who connected with TeamViewer or RustDesk, and is there a tunnel of ngrok or cloudflared?
macos|tree|0|quick|3|*.log *.txt *.toml *.yml *.yaml|||%user%/Library/Logs/TeamViewer
macos|tree|0|quick|3|*.log *.txt *.toml *.yml *.yaml|||%user%/Library/Logs/RustDesk
macos|tree|0|quick|3|*.log *.txt *.toml *.yml *.yaml|||%user%/Library/Preferences/com.carriez.RustDesk
macos|tree|0|quick|3|*.log *.txt *.toml *.yml *.yaml|||%user%/Library/Application Support/ngrok
# mac_megasync: What was sent with MEGAsync?
macos|tree|0|quick|3|*.log* *.db *.db-wal|||%user%/Library/Application Support/Mega Limited/MEGAsync
# mac_os_version: Which version of macOS is this?
macos|file|0|quick|||||/System/Library/CoreServices/SystemVersion.plist
# mac_accounts: Which local accounts are there, and when were their passwords changed?
macos|tree|1|quick|1||||/var/db/dslocal/nodes/Default/users
macos|file|1|quick|||||/var/db/dslocal/nodes/Default/groups/admin.plist
# mac_install_history: What was installed, and when?
macos|file|0|quick|||||/Library/Receipts/InstallHistory.plist
# mac_library_logs: What did applications log, and which ones crashed?
macos|tree|0|quick|3||||/Library/Logs
macos|tree|0|quick|3||||%user%/Library/Logs/DiagnosticReports
# mac_fsevents: Which files were created, renamed and deleted? The nearest thing to the NTFS change journal.
macos|tree|1|quick|1||||/System/Volumes/Data/.fseventsd
# bsd_passwords: Which accounts have a password, and when does it expire?
freebsd|file|1|quick|||||/etc/master.passwd
# bsd_identity: Which host is this?
freebsd|file|0|quick|||||/etc/hostid
freebsd|file|0|quick|||||/etc/machine-id
freebsd|file|0|quick|||||/etc/os-release
freebsd|file|0|quick|||||/var/run/os-release
freebsd|file|0|quick|||||/var/db/zoneinfo
# bsd_packages: What was installed, and when?
freebsd|file|0|quick|||||/var/db/pkg/local.sqlite
# bsd_accounting: Which commands ran, if process accounting was on?
freebsd|tree|1|quick|1||||/var/account
# bsd_sessions: Who is logged in now?
freebsd|file|0|quick|||||/var/run/utx.active
# bsd_boot_config: What starts at boot, and which kernel modules are loaded?
freebsd|file|0|quick|||||/etc/rc.conf
freebsd|file|0|quick|||||/etc/rc.conf.local
freebsd|tree|0|quick|2||||/etc/rc.conf.d
freebsd|tree|0|quick|2||||/usr/local/etc/rc.d
freebsd|file|0|quick|||||/boot/loader.conf
freebsd|file|0|quick|||||/boot/loader.conf.local
freebsd|tree|0|quick|2||||/boot/loader.conf.d
freebsd|file|0|quick|||||/etc/sysctl.conf
freebsd|file|0|quick|||||/etc/sysctl.conf.local
# bsd_cron_at: Which jobs are scheduled with cron or at?
freebsd|tree|1|quick|2||||/var/cron
freebsd|tree|1|quick|2||||/usr/local/etc/cron.d
freebsd|tree|1|quick|2||||/var/at/jobs
# bsd_periodic: What runs every day, week and month?
freebsd|file|0|quick|||||/etc/periodic.conf
freebsd|file|0|quick|||||/etc/periodic.conf.local
freebsd|tree|0|quick|2||||/etc/periodic
freebsd|tree|0|quick|2||||/usr/local/etc/periodic
# bsd_devd: What runs when a device is connected?
freebsd|file|0|quick|||||/etc/devd.conf
freebsd|tree|0|quick|1||||/etc/devd
freebsd|tree|0|quick|1||||/usr/local/etc/devd
# bsd_libmap: Are libraries being replaced by others?
freebsd|file|0|quick|||||/etc/libmap.conf
freebsd|tree|0|quick|1||||/usr/local/etc/libmap.d
# bsd_privileges: Who can become root, from software installed as a package?
freebsd|file|1|quick|||||/usr/local/etc/sudoers
freebsd|tree|1|quick|1||||/usr/local/etc/sudoers.d
freebsd|file|1|quick|||||/usr/local/etc/doas.conf
# bsd_pam_packages: Has authentication been altered in software installed as a package?
freebsd|tree|0|quick|1||||/usr/local/etc/pam.d
# bsd_firewall_rules: Which rules does the firewall load?
freebsd|file|0|quick|||||/etc/pf.conf
freebsd|file|0|quick|||||/etc/ipfw.rules
freebsd|file|0|quick|||||/etc/ipf.rules
# bsd_jails: Which jails are defined?
freebsd|file|0|quick|||||/etc/jail.conf
freebsd|tree|0|quick|1||||/etc/jail.conf.d
# bsd_shell_files: What runs when each user opens a shell, and what did they type? The shells of FreeBSD.
freebsd|file|0|quick|||||/etc/csh.cshrc
freebsd|file|0|quick|||||/etc/csh.login
freebsd|file|0|quick|||||%user%/.cshrc
freebsd|file|0|quick|||||%user%/.tcshrc
freebsd|file|0|quick|||||%user%/.login
freebsd|file|0|quick|||||%user%/.shrc
freebsd|file|0|quick|||||%user%/.history
EOF_CATALOG
}
# <<< artifact catalog

collect_tree() { if [ -n "$_max" ]; then copy_limited "$@"; else copy_tree "$@"; fi; }

# collect_entry <home or nothing> <path> : one catalog line, with its fields in _kind, _depth...
collect_entry() {
    if [ "$_kind" = file ]; then
        # The pattern is in the catalog's part and never in the home's name.
        # shellcheck disable=SC2086
        case "$2" in
            *'*'*) for f in "$1"$2; do copy_artifact "$f"; done ;;
            *) copy_artifact "$1$2" ;;
        esac
        return 0
    fi
    _in="$1"; _under="$2"
    set --
    [ -n "$_excl" ] && set -- "$@" ! -path "$_excl"
    if [ -n "$_filter" ]; then
        set -f
        for _name in $_filter; do
            if [ "$_name" = "${_filter%% *}" ]; then set -- "$@" \( -name "$_name"; else set -- "$@" -o -name "$_name"; fi
        done
        set +f
        set -- "$@" \)
    fi
    # shellcheck disable=SC2231  # the pattern is in the catalog's part
    case "$_under" in
        *'*'*) for f in "$_in"$_under; do collect_tree "$f" "$_depth" "$@"; done ;;
        *) collect_tree "$_in$_under" "$_depth" "$@" ;;
    esac
}

# passwd_homes : the homes that /etc/passwd names, one per line. Web servers, databases and
# service accounts have theirs outside /home, and a break-in through them leaves its keys there.
passwd_homes() { awk -F: '!/^#/ && $6 ~ /^\// {print $6}' "$PASSWD_FILE" 2>/dev/null; }

collect_disk() {
    log "Collecting disk artifacts ([root]/ filesystem layout) [profile=$PROFILE]"
    check_disk_access

    # Every home once, although it may have two names: /home is often a link.
    # shellcheck disable=SC2086  # patterns
    set -- $HOME_DIRS
    _nl='
'
    _seen="$_nl"
    for home do _real=$(reachable "$home" && cd -P "$home" 2>/dev/null && pwd -P); _seen="$_seen$home$_nl$_real$_nl"; done
    while IFS= read -r home; do
        home=${home%/}
        # "/" is not somebody's folder.
        [ -n "$home" ] && reachable "$home" && [ -d "$home" ] || continue
        _real=$(cd -P "$home" 2>/dev/null && pwd -P)
        # Whoever can write /etc/passwd chose this text, and it becomes a path of the output.
        case "$home/" in */../*|*/./*|*//*) home=$_real ;; esac
        case "$_seen" in *"$_nl$home$_nl"*|*"$_nl${_real:-$home}$_nl"*) continue ;; esac
        _seen="$_seen$home$_nl$_real$_nl"
        [ -n "$home" ] && [ "$_real" != / ] && set -- "$@" "$home"
    done <<EOF_HOMES
$(passwd_homes)
EOF_HOMES

    # Read through descriptor 3: the commands run in here must not eat the list.
    while IFS='|' read -r _sys _kind _admin _profs _depth _filter _excl _max _path <&3; do
        case "$_sys" in unix|"$OS") ;; *) continue ;; esac
        [ "$_admin" = 0 ] || [ "$IS_ROOT" = 1 ] || continue
        case ",$_profs," in *,quick,*|*",$PROFILE,"*) ;; *) continue ;; esac
        case "$_path" in
            %user%*)
                for home do
                    reachable "$home" && [ -d "$home" ] || continue
                    collect_entry "$home" "${_path#%user%}"
                done ;;
            *) collect_entry '' "$_path" ;;
        esac
    done 3<<EOF_LIST
$(catalog)
EOF_LIST

    # The binary journal goes apart, because of its size.
    copy_journal
    # Refused above when sparse; the command reads the same data without the holes.
    if [ -f /var/log/lastlog ] && [ ! -f "$OUT_ROOT/[root]/var/log/lastlog" ] && have lastlog; then
        run_step lastlog 'lastlog' "$OUT_ROOT/live_response/system/lastlog.txt" disk lastlog
    fi
    # No authentication record at all is something an analyst must not have to notice.
    _auth=0
    for f in "$OUT_ROOT/[root]/var/log/auth.log"* "$OUT_ROOT/[root]/var/log/secure"* \
             "$OUT_ROOT/[root]"/var/log/journal/*/* "$OUT_ROOT/[root]"/run/log/journal/*/* \
             "$OUT_ROOT/live_response/logs/unified_logs.sha256"; do
        [ -f "$f" ] && _auth=1
    done
    if [ "$_auth" = 0 ]; then
        INCOMPLETE=1
        manifest auth_logs 'look for auth.log, secure, a journal or unified logs' - disk - 0 '' 0 degraded 'no authentication log was found or readable on this host'
        log '  no authentication log collected (no auth.log, secure, journal or unified logs)' WARN
    fi
}

# The files below are named the way UAC names them - the command, with its spaces turned
# into underscores - because that is what Artifact Engine reads. The name says what was
# run, so a command that differs from UAC's gets a different name.
collect_volatile() {
    log 'Collecting volatile artifacts (live captures)'
    LR="$OUT_ROOT/live_response"
    SYS="$LR/system"; NET="$LR/network"; PROC="$LR/process"
    if [ "$OS" = linux ]; then live_linux; else live_bsd; fi
}

# opt <action> <file> <command...> : one live capture, if this host has the command.
opt() {
    _oa="$1"; _of="$2"; shift 2
    have "$1" && run_step "$_oa" "$*" "$LR/$_of" volatile "$@"
    return 0
}
# ... for a command that may have nothing to say, or complain about something normal.
opt_quiet() {
    _oa="$1"; _of="$2"; shift 2
    # shellcheck disable=SC2016  # expanded by the inner shell
    have "$1" && run_step "$_oa" "$*" "$LR/$_of" volatile sh -c '"$@" 2>&1; echo "# exit $?"' sh "$@"
    return 0
}

live_bsd() {
    opt date system/date.txt date
    export TZ_NAME UTC_OFFSET
    run_step date_utc 'date -u' "$SYS/date_utc.txt" volatile sh -c 'date -u; printf "tz=%s offset=%s\n" "$TZ_NAME" "$UTC_OFFSET"'

    # --- Processes ---
    opt processes process/ps_-axo_pid_user_lstart_args.txt ps -axo pid,user,lstart,args
    opt process_parents process/ps_-axo_pid_ppid_user_comm.txt ps -axo pid,ppid,user,comm
    opt process_usage process/ps_auxwww.txt ps auxwww

    # --- Network ---
    case "$OS" in
        macos)
            opt network_tcp network/netstat_-anv_-p_tcp.txt netstat -anv -p tcp
            opt network_udp network/netstat_-anv_-p_udp.txt netstat -anv -p udp
            opt_quiet network_processes network/lsof_-nPli.txt lsof -nPli
            opt dns network/scutil_--dns.txt scutil --dns
            opt proxy network/scutil_--proxy.txt scutil --proxy ;;
        *)
            opt network network/netstat_-an.txt netstat -an
            opt network_processes network/sockstat.txt sockstat
            opt neighbours_v6 network/ndp_-a.txt ndp -a ;;
    esac
    opt interfaces network/ifconfig_-a.txt ifconfig -a
    opt routes network/netstat_-rn.txt netstat -rn
    opt_quiet arp_cache network/arp_-a.txt arp -a
    # A firewall that is off says so with an error, and that is an answer.
    if [ "$IS_ROOT" = 1 ]; then
        opt_quiet firewall network/pfctl_-s_all.txt pfctl -s all
        [ "$OS" = freebsd ] && opt_quiet firewall_ipfw network/ipfw_list.txt ipfw list
    fi

    # --- Sessions / accounts ---
    opt_quiet logins system/last.txt last
    opt_quiet who system/who_-T.txt who -T
    # shellcheck disable=SC2016  # an awk program
    run_step uid0_accounts 'awk UID0 /etc/passwd' "$SYS/uid0_accounts.txt" volatile awk -F: '$3==0{print $1}' /etc/passwd
    if [ "$OS" = macos ]; then
        # The accounts of people are in the directory service and not in /etc/passwd.
        opt accounts system/dscl_list_users_uid.txt dscl . -list /Users UniqueID
        opt admins system/dscl_read_groups_admin.txt dscl . -read /Groups/admin
    fi

    # --- System ---
    opt system_info system/uname_-a.txt uname -a
    opt uptime system/uptime.txt uptime
    [ "$IS_ROOT" = 1 ] && opt_quiet kernel_messages hardware/dmesg.txt dmesg
    if [ "$OS" = macos ]; then
        opt os_version system/sw_vers.txt sw_vers
        opt_quiet kernel_extensions system/kextstat.txt kextstat
        opt_quiet system_extensions system/systemextensionsctl_list.txt systemextensionsctl list
        opt_quiet integrity_protection system/csrutil_status.txt csrutil status
        opt_quiet gatekeeper system/spctl_--status.txt spctl --status
        opt_quiet local_snapshots system/tmutil_listlocalsnapshots.txt tmutil listlocalsnapshots /
    else
        opt modules system/kldstat_-v.txt kldstat -v
        opt_quiet jails system/jls_-v.txt jls -v
    fi

    # --- Storage ---
    opt mounts storage/mount.txt mount
    if [ -z "$DEAD_MOUNTS" ]; then opt disk_usage storage/df.txt df; else opt disk_usage storage/df.txt df -l; fi
    [ "$OS" = macos ] && opt disks storage/diskutil_list.txt diskutil list
    have zpool && opt_quiet pools storage/zpool_status_-v.txt zpool status -v

    # --- Persistence live views ---
    if [ "$OS" = macos ]; then
        opt services system/launchctl_list.txt launchctl list
        # Asks for a password unless it is root.
        [ "$IS_ROOT" = 1 ] && opt_quiet login_items system/sfltool_dumpbtm.txt sfltool dumpbtm
        [ "$IS_ROOT" = 1 ] && opt_quiet profiles system/profiles_show_-all.txt profiles show -all
    else opt_quiet services system/service_-e.txt service -e; fi
    run_step socket_files 'find /tmp /var/tmp -type s' "$SYS/socket_files.txt" volatile sh -c 'find /tmp/. /var/tmp/. -type s 2>/dev/null; echo "# end of list"'

    # --- Installed software ---
    if [ "$OS" = macos ]; then opt packages packages/pkgutil_--packages.txt pkgutil --packages
    # Without -N it offers to install itself.
    elif have pkg && pkg -N >/dev/null 2>&1; then opt packages packages/pkg_info.txt pkg info; fi

    [ "$OS" = macos ] && capture_unified_logs
    capture_containers docker
    capture_containers podman

    if [ "$PROFILE" = full ]; then
        opt_quiet open_files process/lsof_-nPl.txt lsof -nPl
        if [ "$OS" = freebsd ]; then
            opt_quiet process_binaries process/procstat_-a_-b.txt procstat -a -b
            opt_quiet process_files process/procstat_-a_-f.txt procstat -a -f
        fi
        run_step staging_recent 'recent files /tmp /var/tmp' "$SYS/staging_recent.txt" volatile sh -c 'find /tmp/. /var/tmp/. -type f -mtime -7 2>/dev/null | head -n 500; echo "# end of list"'
    fi
}

# What other systems write under /var/log, macOS keeps in a database of its own. The system's
# tool exports it as a folder that any Mac opens; its files are hashed as one list.
capture_unified_logs() {
    have log && [ "$IS_ROOT" = 1 ] || return 0
    _days=3; [ "$PROFILE" = full ] && _days=30
    export LR SHA_TOOL
    # shellcheck disable=SC2016  # expanded by the inner shell
    run_step unified_logs "log collect --last ${_days}d" "$LR/logs/unified_logs.sha256" volatile sh -c '
        log collect --last "$1" --output "$LR/logs/unified_logs.logarchive" >&2 || exit 1
        cd "$LR/logs" || exit 1
        case "$SHA_TOOL" in
            sha256sum) find unified_logs.logarchive -type f -exec sha256sum {} + ;;
            openssl) find unified_logs.logarchive -type f -exec openssl dgst -sha256 -r {} + ;;
            *) find unified_logs.logarchive -type f -exec shasum -a 256 {} + ;;
        esac' sh "${_days}d"
}

live_linux() {

    # --- Clock, before anything else, so every other capture can be placed against it ---
    run_step date 'date' "$SYS/date.txt" volatile date
    # Exported and consumed as %s arguments: these come from the host's timezone data,
    # which root can craft, and a double-quoted body would let the child shell re-parse
    # their contents as code.
    export TZ_NAME UTC_OFFSET
    run_step date_utc 'date -u' "$SYS/date_utc.txt" volatile sh -c 'date -u; printf "tz=%s offset=%s
" "$TZ_NAME" "$UTC_OFFSET"'

    # --- Processes ---
    # Listed before the captures below start processes of their own.
    if ps -axo pid,user,lstart,args >/dev/null 2>&1; then
        run_step processes 'ps -axo pid,user,lstart,args' "$PROC/ps_-axo_pid_user_lstart_args.txt" volatile ps -axo pid,user,lstart,args
        run_step process_cgroups 'ps -axo pid,user,cgroup' "$PROC/ps_-axo_pid_user_cgroup.txt" volatile ps -axo pid,user,cgroup
        run_step process_tree 'ps -ef' "$PROC/ps_-ef.txt" volatile ps -ef
        run_step process_usage 'ps auxwww' "$PROC/ps_auxwww.txt" volatile ps auxwww
    else
        # busybox ps knows none of these options. The /proc captures below cover it.
        run_step processes 'ps' "$PROC/ps.txt" volatile ps
    fi
    # Kernel threads have no exe and processes come and go, so ls always complains.
    run_step process_exe 'ls -l /proc/<pid>/exe' "$PROC/running_processes_full_paths.txt" volatile sh -c 'ls -l /proc/[0-9]*/exe 2>/dev/null; true'
    run_step process_cwd 'ls -l /proc/<pid>/cwd' "$PROC/ls_-l_proc_pid_cwd.txt" volatile sh -c 'ls -l /proc/[0-9]*/cwd 2>/dev/null; true'
    # In /proc and in neither of two listings taken around it, and still there: not a
    # process that merely started or ended in between.
    run_step hidden_processes 'compare /proc with ps' "$PROC/hidden_pids_for_ps_command.txt" volatile sh -c '
        list() { ps ax 2>/dev/null || ps; }
        pids() { list | awk "{ for (i = 1; i <= 2; i++) if (\$i ~ /^[0-9]+\$/) { print \$i; break } }"; }
        a=" $(pids | tr "\n" " ") "
        set -- /proc/[0-9]*
        b=" $(pids | tr "\n" " ") "
        for p do
            pid=${p#/proc/}
            case "$a$b" in *" $pid "*) continue ;; esac
            [ -d "$p" ] && echo "$pid"
        done
        echo "# end of list"'
    capture_proc
    recover_programs

    # --- Network ---
    if have ss; then
        run_step network_tcp 'ss -tanp' "$NET/ss_-tanp.txt" volatile ss -tanp
        run_step network_udp 'ss -uanp' "$NET/ss_-uanp.txt" volatile ss -uanp
    elif have netstat; then run_step network 'netstat -anp' "$NET/netstat_-anp.txt" volatile netstat -anp
    else manifest network 'ss|netstat' - volatile - 0 '' 0 skipped 'no ss/netstat available'; fi
    if have ip; then
        run_step interfaces 'ip addr show' "$NET/ip_addr_show.txt" volatile ip addr show
        run_step routes 'ip route show' "$NET/ip_route_show.txt" volatile ip route show
        # Policy routing and VPN tables live outside the main one.
        run_step routes_all 'ip route show table all' "$NET/ip_route_show_table_all.txt" volatile ip route show table all
        run_step arp_cache 'ip neighbor show' "$NET/ip_neighbor_show.txt" volatile ip neighbor show
    else
        have ifconfig && run_step interfaces 'ifconfig -a' "$NET/ifconfig_-a.txt" volatile ifconfig -a
        have arp && run_step arp_cache 'arp -a' "$NET/arp_-a.txt" volatile arp -a
        have netstat && run_step routes 'netstat -rn' "$NET/netstat_-rn.txt" volatile netstat -rn
    fi
    # An absent firewall is a finding in itself, so it gets a line of its own.
    if have iptables; then
        run_step firewall 'iptables -L -v -n' "$NET/iptables_-L_-v_-n.txt" volatile iptables -L -v -n
        run_step firewall_nat 'iptables -t nat -L -v -n' "$NET/iptables_-t_nat_-L_-v_-n.txt" volatile iptables -t nat -L -v -n
    fi
    # An empty ruleset prints nothing at all, which would read as a failed capture.
    have nft && run_step firewall_nft 'nft list ruleset' "$NET/nft_list_ruleset.txt" volatile sh -c 'nft list ruleset && echo "# end of ruleset"'
    have iptables || have nft || manifest firewall 'iptables|nft' - volatile - 0 '' 0 skipped 'no firewall tooling on this host'

    # --- Processes, the slower part: connections change sooner ---
    capture_proc_internals
    recover_open_files
    hash_running

    # --- Sessions / accounts ---
    run_step logins 'last -F -a' "$SYS/last_-a_-F.txt" volatile sh -c 'command -v last >/dev/null 2>&1 || { echo "last not installed"; exit 0; }; last -F -a || last'
    have last && run_step logins_short 'last' "$SYS/last.txt" volatile last
    run_step failed_logins 'lastb' "$SYS/lastb.txt" volatile sh -c '
        command -v lastb >/dev/null 2>&1 || { echo "lastb not installed"; exit 0; }
        [ -e /var/log/btmp ] || { echo "no /var/log/btmp on this host"; exit 0; }
        lastb'
    # Nobody logged in is an answer, not a failure.
    run_step who 'who -T' "$SYS/who_-T.txt" volatile sh -c '{ who -T 2>/dev/null || who; } && echo "# end of list"'
    # shellcheck disable=SC2016  # an awk program
    run_step uid0_accounts 'awk UID0 /etc/passwd' "$SYS/uid0_accounts.txt" volatile awk -F: '$3==0{print $1}' /etc/passwd

    # --- System ---
    run_step system_info 'uname -a' "$SYS/uname_-a.txt" volatile uname -a
    run_step uptime 'uptime' "$SYS/uptime.txt" volatile sh -c 'uptime 2>/dev/null; echo; cat /proc/uptime 2>/dev/null'
    have free && run_step memory_usage 'free' "$SYS/free.txt" volatile free
    have hostnamectl && systemd_running && run_step host_identity 'hostnamectl' "$NET/hostnamectl.txt" volatile hostnamectl
    have lscpu && run_step cpu 'lscpu' "$LR/hardware/lscpu.txt" volatile lscpu

    # --- Kernel ---
    if [ -r /proc/modules ]; then
        run_step modules 'lsmod' "$SYS/lsmod.txt" volatile sh -c 'lsmod 2>/dev/null || { echo "Module Size Used by"; cat /proc/modules; }; echo'
    else manifest modules 'lsmod' - volatile - 0 '' 0 skipped 'no loadable module support, or /proc/modules is not readable'; fi
    run_step kernel_taint 'cat /proc/sys/kernel/tainted' "$SYS/cat_proc_sys_kernel_tainted.txt" volatile cat /proc/sys/kernel/tainted
    run_step core_pattern 'cat /proc/sys/kernel/core_pattern' "$SYS/core_pattern.txt" volatile cat /proc/sys/kernel/core_pattern
    [ "$IS_ROOT" = 1 ] && have bpftool && run_step ebpf_programs 'bpftool prog list' "$SYS/bpftool_prog_list.txt" volatile sh -c 'bpftool prog list && echo'
    [ "$IS_ROOT" = 1 ] && [ -d /sys/fs/bpf ] && run_step ebpf_pinned 'ls -la /sys/fs/bpf' "$SYS/ls_-la_sys_fs_bpf.txt" volatile ls -la /sys/fs/bpf

    # --- Storage ---
    run_step mounts 'mount' "$LR/storage/mount.txt" volatile mount
    # df asks every filesystem, so with a dead one it is limited to the local ones.
    if [ -z "$DEAD_MOUNTS" ]; then run_step disk_usage 'df' "$LR/storage/df.txt" volatile sh -c 'df; [ $? -le 1 ]'
    else run_step disk_usage 'df -l' "$LR/storage/df.txt" volatile sh -c 'df -l; [ $? -le 1 ]'; fi
    [ "$IS_ROOT" = 1 ] && have blkid && run_step filesystems 'blkid' "$LR/storage/blkid.txt" volatile sh -c 'blkid; echo "# exit $?"'

    # --- Persistence live views ---
    if systemd_running && have systemctl; then
        run_step services 'systemctl list-units' "$SYS/systemctl_list-units.txt" volatile systemctl list-units --no-pager --full
        run_step unit_files 'systemctl list-unit-files' "$SYS/systemctl_list-unit-files.txt" volatile systemctl list-unit-files --no-pager --full
        run_step timers 'systemctl list-timers --all' "$SYS/systemctl_list-timers_--all.txt" volatile systemctl list-timers --all --no-pager --full
    fi
    # Most accounts have no crontab, and crontab -l exits non-zero for each of them;
    # without the trailing true the last such account would fail the whole step.
    run_step crontab_all 'crontab -l per user' "$SYS/crontabs.txt" volatile sh -c '
        cut -d: -f1 /etc/passwd 2>/dev/null | while IFS= read -r u; do
          c=$(crontab -l -u "$u" 2>/dev/null)
          [ -n "$c" ] && printf "### %s\n%s\n\n" "$u" "$c"
        done
        echo "# accounts with no crontab are omitted"
        true'
    # Implants favour sockets where anybody can write.
    run_step socket_files 'find /tmp /var/tmp /dev/shm -type s' "$SYS/socket_files.txt" volatile sh -c 'find /tmp /var/tmp /dev/shm -type s 2>/dev/null; echo "# end of list"'
    run_step journal_json 'journalctl -o json (recent)' "$SYS/journal.json" volatile sh -c 'command -v journalctl >/dev/null 2>&1 && journalctl --no-pager -o json -n 20000 || echo "{}"'

    # --- Installed software ---
    if have dpkg; then run_step packages 'dpkg -l' "$LR/packages/dpkg_-l.txt" volatile dpkg -l
    elif have rpm; then
        run_step packages 'rpm -q -a --queryformat' "$LR/packages/rpm_-q_-a_--queryformat_installtime_name_version_release.txt" volatile \
            rpm -q -a --queryformat '%{INSTALLTIME}~%{NAME}~%{VERSION}-%{RELEASE}\n'
    elif have apk; then run_step packages 'apk info -v' "$LR/packages/apk_info_-v.txt" volatile apk info -v
    else manifest packages 'dpkg|rpm|apk' - volatile - 0 '' 0 skipped 'no known package manager'; fi

    capture_containers docker
    capture_containers podman
    [ -f /.dockerenv ] && manifest inside_container '/.dockerenv' - volatile - 0 '' 0 ok 'the collector is running inside a container: this is not the view from the host'

    if [ "$PROFILE" = full ]; then
        have lsof && run_step open_files 'lsof -nPl' "$PROC/lsof_-nPl.txt" volatile sh -c 'lsof -nPl || echo "# lsof reported errors: exit $?"'
        have auditctl && [ "$IS_ROOT" = 1 ] && run_step auditd_status 'auditctl -s/-l' "$SYS/auditd.txt" volatile sh -c 'auditctl -s; echo; auditctl -l; true'
        run_step staging_recent 'recent files /tmp /dev/shm /var/tmp' "$SYS/staging_recent.txt" volatile sh -c 'find /tmp /dev/shm /var/tmp -type f -mtime -7 2>/dev/null | head -n 500; echo "# end of list"'
    fi
}

systemd_running() { [ -d /run/systemd/system ]; }

# What the three captures below end with: the hash of every file that find is asked for.
# shellcheck disable=SC2016,SC2089,SC2090  # expanded by the inner shell, with eval
HASH_FILES='case "$SHA_TOOL" in
    sha256sum) find "$@" -exec sha256sum {} + ;;
    shasum) find "$@" -exec shasum -a 256 {} + ;;
    openssl) find "$@" -exec openssl dgst -sha256 -r {} + ;;
    *) find "$@" ;;
esac'

# status, comm and command line of every process, one folder per PID. Hashing and
# recording three small files per process one by one would take longer than collecting
# them, so the manifest carries the hash of a list that carries theirs.
capture_proc() {
    # shellcheck disable=SC2090
    export PROC SHA_TOOL PROCFS HASH_FILES
    run_step process_details '/proc/<pid>/{status,comm,cmdline}' "$PROC/proc.sha256" volatile sh -c '
        mkdir -p "$PROC/proc" && cd "$PROC/proc" || exit 1
        for p in "$PROCFS"/[0-9]*; do
            pid=${p##*/}
            mkdir "$pid" 2>/dev/null
            cat "$p/status" > "$pid/status.txt" 2>/dev/null
            cat "$p/comm" > "$pid/comm.txt" 2>/dev/null
            tr "\000" "\n" < "$p/cmdline" > "$pid/cmdline.txt" 2>/dev/null
            # It ended before it could be read.
            [ -s "$pid/status.txt" ] || rm -rf "./$pid"
        done 2>/dev/null
        set -- . -type f; eval "$HASH_FILES"'
}

# The rest of what the kernel says about each process: what it has open and mapped, who first
# logged in to start it, and in which container. An environment may hold passwords and tokens,
# so the quick profile only keeps the variables that answer something.
capture_proc_internals() {
    # shellcheck disable=SC2090
    export PROC SHA_TOOL PROCFS HASH_FILES PROFILE
    run_step process_internals '/proc/<pid>/{fd,maps,cgroup,loginuid,environ}' "$PROC/proc_internals.sha256" volatile sh -c '
        mkdir -p "$PROC/proc" && cd "$PROC/proc" || exit 1
        for p in "$PROCFS"/[0-9]*; do
            pid=${p##*/}
            [ -d "$pid" ] || mkdir "$pid" || continue
            ls -la "$p/fd" > "$pid/fd.txt"
            cat "$p/maps" > "$pid/maps.txt"
            cat "$p/cgroup" > "$pid/cgroup.txt"
            cat "$p/loginuid" > "$pid/loginuid.txt"
            if [ "$PROFILE" = full ]; then tr "\000" "\n" < "$p/environ" > "$pid/environ.txt"
            else tr "\000" "\n" < "$p/environ" | grep -a "^\(LD_[A-Z_]*\|HIST[A-Z]*\|SSH_C[A-Z]*\|SUDO_[A-Z]*\|PATH\|PWD\|HOME\|USER\)=" > "$pid/environ_selected.txt"; fi
        done 2>/dev/null
        find . -type f -size 0 -exec rm -f {} +
        find . -type d ! -name . -exec rmdir {} + 2>/dev/null
        set -- . -type f ! -name status.txt ! -name comm.txt ! -name cmdline.txt ! -name "recovered_*"
        eval "$HASH_FILES"'
}

# file_id <file> : what makes two names the same file.
file_id() {
    case "$STAT_KIND" in
        gnu) stat -Lc '%d:%i' "$1" 2>/dev/null ;;
        bsd) stat -L -f '%d:%i' "$1" 2>/dev/null ;;
    esac
}

# recover <path in /proc> <copy> <what it was> <exe|any|program> : a file that has no name left,
# through the process that still uses it. 'program' leaves out what neither is an ELF nor a script.
# An update of the system leaves the old libraries in use by everybody, so each is copied once.
RECOVERED='
'
recover() {
    [ -f "$1" ] || return 0
    _id=$(file_id "$1")
    case "$_id:$RECOVERED" in
        :*) ;;
        *"
$_id "*)
            [ "$4" = exe ] || return 0
            _id=${RECOVERED#*"
$_id "}
            manifest process_recovered "cat $1" - volatile - 0 '' 0 ok "was $3; the same file as ${_id%%
*}, already copied"
            return 0 ;;
    esac
    if [ "$4" = program ]; then
        case "$(timed 10 head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" in 7f454c46|2321*) ;; *) return 0 ;; esac
    fi
    begin; describe "$1"
    if [ "$_size" -gt $(( RECOVER_MAX_MB * 1048576 )) ]; then
        INCOMPLETE=1
        manifest process_recovered "cat $1" - volatile - 0 '' 0 skipped "was $3; $_size bytes, over the limit of $RECOVER_MAX_MB MB"
        return 0
    fi
    if ! has_room "$_size"; then
        manifest process_recovered "cat $1" - volatile - 0 '' 0 error "was $3; not enough free space at the destination"
        return 0
    fi
    mkdir -p "${2%/*}" 2>/dev/null
    _exit=0; _status=ok; _msg="was $3"
    # It may be growing: never more than the limit.
    timed "$COPY_TIMEOUT" head -c $(( RECOVER_MAX_MB * 1048576 )) "$1" > "$2" 2>>"$LOGFILE" || {
        _exit=$?; _status=degraded; _msg="$_msg; exit code $_exit, the process may have ended"; }
    _bytes=$(wc -c < "$2" 2>/dev/null | tr -d ' '); _bytes=${_bytes:-0}; _sha=''
    if [ "$_bytes" = 0 ]; then rm -f "$2"; manifest process_recovered "cat $1" - volatile "$_exit" 0 '' 0 degraded "$_msg; nothing could be read"; return 0; fi
    _sha=$(sha256_of "$2")
    [ -n "$_id" ] && RECOVERED="$RECOVERED$_id $1
"
    manifest process_recovered "cat $1" "$2" volatile "$_exit" "$_bytes" "$_sha" 0 "$_status" "$_msg"
}

# Programs running from a file that was deleted, or that never was on a disk (memfd). Malware
# does both, and this is then the only copy there is. So does any update of the system.
recover_programs() {
    for p in "$PROCFS"/[0-9]*; do
        _to=$(readlink "$p/exe" 2>/dev/null) || continue
        case "$_to" in *' (deleted)'|*/memfd:*) recover "$p/exe" "$PROC/proc/${p##*/}/recovered_exe" "$_to" exe ;; esac
    done
}
# The same for the files they have open and the libraries they have loaded, from the lists of
# capture_proc_internals. With --profile full, open files of any kind: a log deleted while its
# service goes on writing to it, for example.
recover_open_files() {
    _kind=program; [ "$PROFILE" = full ] && _kind=any
    # A name with a line break goes on in the next line, so the number is remembered.
    find "$PROC/proc" -name fd.txt -exec awk '
        FNR == 1 { fd = "" }
        / [0-9]+ -> / { split($0, part, " -> "); n = split(part[1], word, " "); fd = word[n] }
        fd != "" && (/ \(deleted\)$/ || /-> \/memfd:/) { n = split(FILENAME, dir, "/"); print dir[n-1], fd; fd = "" }' {} + >"$LIST" 2>>"$LOGFILE"
    while read -r _pid _fd <&4; do
        _from="$PROCFS/$_pid/fd/$_fd"
        recover "$_from" "$PROC/proc/$_pid/recovered_fd_$_fd" "$(readlink "$_from" 2>/dev/null)" "$_kind"
    done 4<"$LIST"
    # address perms offset device inode name: executable mappings, each file once.
    find "$PROC/proc" -name maps.txt -exec awk '
        $2 ~ /x/ && $5 > 0 && (/ \(deleted\)$/ || / \/memfd:/) && !seen[$4 " " $5]++ {
            split($1, a, "-"); sub(/^0+/, "", a[1]); sub(/^0+/, "", a[2])
            n = split(FILENAME, dir, "/"); print dir[n-1], a[1] "-" a[2] }' {} + >"$LIST" 2>>"$LOGFILE"
    while read -r _pid _range <&4; do
        _from="$PROCFS/$_pid/map_files/$_range"
        recover "$_from" "$PROC/proc/$_pid/recovered_map_$_range" "$(readlink "$_from" 2>/dev/null)" program
    done 4<"$LIST"
    rm -f "$LIST"
}

# The SHA-256 of what is running, read through the process and not through its path, which may
# lead to another file by now. Each program once, however many processes it has.
hash_running() {
    [ -n "$SHA_TOOL" ] || return 0
    : > "$LIST"; _seen='
'
    for p in "$PROCFS"/[0-9]*; do
        _id=$(file_id "$p/exe")
        [ -n "$_id" ] || { [ -z "$STAT_KIND" ] && [ -f "$p/exe" ]; } || continue
        [ -n "$_id" ] && case "$_seen" in *"
$_id
"*) continue ;; esac
        _seen="$_seen$_id
"
        printf '%s\n' "$p/exe" >> "$LIST"
    done
    export SHA_TOOL LIST
    run_step process_hashes 'sha256 of /proc/<pid>/exe' "$PROC/hash_running_processes.sha256" volatile sh -c '
        while IFS= read -r f <&4; do
            name=$(readlink "$f" 2>/dev/null | tr "\n" "?"); name=${name%\?}
            case "$SHA_TOOL" in
                sha256sum) h=$(sha256sum < "$f") ;;
                sha256) h=$(sha256 -q < "$f") ;;
                shasum) h=$(shasum -a 256 < "$f") ;;
                openssl) h=$(openssl dgst -sha256 -r < "$f") ;;
            esac 2>/dev/null
            [ -n "$h" ] && printf "%s  %s\n" "${h%% *}" "$name"
        done 4<"$LIST"
        echo "# end of list"'
    rm -f "$LIST"
}

# The SHA-256 of every executable on the disk. The bodyfile already says which files those are,
# and was taken before reading them all.
hash_executables() {
    [ "$PROFILE" = full ] && [ -n "$SHA_TOOL" ] || return 0
    _bf="$OUT_ROOT/bodyfile/bodyfile.txt"
    if [ ! -s "$_bf" ]; then
        manifest hash_executables 'sha256 of every executable' - disk - 0 '' 0 skipped 'needs the bodyfile, and there is none'
        return 0
    fi
    log 'Hashing the executables on the disk'
    # A name may have a | in it, so the fields are counted from the end. The last ones to
    # change go first: on a large disk there may not be time for all.
    awk -F'|' -v max=$(( HASH_MAX_MB * 1048576 )) '
        $(NF-7) ~ /^-.*[xst]/ && $(NF-4) > 0 && $(NF-4) <= max {
            name = $2; for (i = 3; i <= NF - 9; i++) name = name "|" $i; print $(NF-1) "\t" name }' "$_bf" 2>>"$LOGFILE" |
        LC_ALL=C sort -rn | cut -f 2- >"$LIST"
    _limit_was=$STEP_TIMEOUT; STEP_TIMEOUT=$HASH_TIMEOUT; PARTIAL_OK=1
    export SHA_TOOL
    # Neither a file that has gone nor one that cannot be read is a failure of the step.
    run_step hash_executables "sha256 of every executable up to $HASH_MAX_MB MB" "$OUT_ROOT/hash_executables/hash_executables.sha256" disk sh -c '
        some() {
            [ $# = 0 ] && return
            case "$SHA_TOOL" in
                # The one of FreeBSD puts a * before the name.
                sha256sum) sha256sum "$@" | sed "s/^\([0-9a-f]*\) \*/\1  /" ;;
                sha256) for f do printf "%s  %s\n" "$(sha256 -q "$f")" "$f"; done ;;
                shasum) shasum -a 256 "$@" ;;
                openssl) openssl dgst -sha256 -r "$@" | sed "s/ \*/  /" ;;
            esac
        }
        list=$1; set --
        while IFS= read -r f <&4; do
            [ -f "$f" ] && [ -r "$f" ] || { echo "not hashed, gone or not readable: $f" >&2; continue; }
            set -- "$@" "$f"
            [ $# -lt 200 ] || { some "$@"; set --; }
        done 4<"$list"
        some "$@"; true' sh "$LIST"
    STEP_TIMEOUT=$_limit_was; PARTIAL_OK=''; rm -f "$LIST"
}

# capture_containers <docker|podman> : what the runtime says about its containers.
capture_containers() {
    have "$1" || return 0
    _rt="$1"
    # The client is often installed on hosts where nothing is listening.
    if ! timed 30 "$_rt" ps -q >/dev/null 2>&1; then
        manifest containers "$_rt ps" - volatile - 0 '' 0 degraded "$_rt is installed but its service does not answer"
        return 0
    fi
    run_step containers "$_rt container ls --all --size" "$LR/containers/${_rt}_container_ls_--all_--size.txt" volatile "$_rt" container ls --all --size
    run_step container_images "$_rt image ls --all" "$LR/containers/${_rt}_image_ls_--all.txt" volatile "$_rt" image ls --all
    [ "$PROFILE" = full ] || return 0
    _running=" $("$_rt" ps -q 2>/dev/null | tr '\n' ' ') "
    for _id in $("$_rt" ps -a -q 2>/dev/null); do
        run_step container_inspect "$_rt inspect $_id" "$LR/containers/${_rt}_inspect_$_id.txt" volatile "$_rt" inspect "$_id"
        # shellcheck disable=SC2016  # expanded by the inner shell
        run_step container_diff "$_rt diff $_id" "$LR/containers/${_rt}_diff_$_id.txt" volatile sh -c '"$1" diff "$2" && echo' sh "$_rt" "$_id"
        case "$_running" in *" $_id "*) run_step container_top "$_rt top $_id" "$LR/containers/${_rt}_top_$_id.txt" volatile "$_rt" top "$_id" ;; esac
    done
}

collect_memory() {
    log 'Memory acquisition requested'
    mkdir -p "$OUT_ROOT/memory"
    _m='memory acquisition not implemented in v1 (no reliable native-only path; requires kernel access - out of scope)'
    manifest memory_acquire 'n/a' - memory - 0 '' 0 skipped "$_m"
    log "  memory -> skipped: $_m" WARN
}

# verify_archive <archive> <parent> <leaf> : does it hold what the folder holds? GNU tar
# compares contents; elsewhere the archive is read to the end and its entries counted.
verify_archive() {
    gzip -t "$1" 2>/dev/null || { _why='the compressed stream is damaged'; return 1; }
    case "$(tar --version 2>/dev/null)" in
        *GNU*)
            _why=$(gzip -dc "$1" | tar df - -C "$2" 2>&1 | head -n 3 | tr '\n' ' ')
            [ -z "$_why" ] || return 1 ;;
    esac
    _have=$(gzip -dc "$1" | tar tf - 2>/dev/null | grep -vc '/$')
    # File names may hold line breaks, so count one character per file, not lines.
    _want=$(find "$2/$3" ! -type d -exec sh -c 'for f do printf x; done' sh {} + | wc -c | tr -d ' ')
    [ "$_have" = "$_want" ] || { _why="$_have files in the archive, $_want collected"; return 1; }
    return 0
}

# claim <path> : create a file that does not exist yet. Refusing to follow or reuse
# anything matters when the output folder can be written by others.
claim() { ( set -C; : > "$1" ) 2>/dev/null; }

# Pack the collection into a single .tar.gz and hash it (outer chain-of-custody seal). The
# working folder is only ever deleted after the archive has been read back and matched.
compress_collection() {
    _parent="${OUT_ROOT%/*}"; _leaf="${OUT_ROOT##*/}"
    _archive="$OUT_ROOT.tar.gz"
    FREE_KB=$(free_kb); _since=0
    # Worst case the archive is as large as the folder.
    if ! has_room "$C_BYTES"; then
        INCOMPLETE=1
        log '  not enough free space to compress - keeping the uncompressed folder' WARN
        return
    fi
    log "Compressing collection -> $_leaf.tar.gz"
    if ! claim "$_archive" || ! claim "$_archive.sha256"; then
        INCOMPLETE=1
        log "  $_archive already exists - keeping the uncompressed folder" WARN
        return
    fi
    # The folder is already sealed. Stopping now must only discard the half-made archive.
    trap 'rm -f "$_archive" "$_archive.sha256"; printf "\nInterrupted. Collection in: %s\n" "$OUT_ROOT"; exit 2' INT TERM HUP
    # Nothing may be logged from here until the archive is verified: collection.log is
    # one of the files being packed. So diagnostics are kept in a variable.
    # A pipeline reports its LAST command's status, so tar's own is passed out on the side.
    _why=''
    # The tar of BSD and macOS translates names to UTF-8 and complains about those it cannot;
    # in this format it stores them byte by byte.
    _fmt=''; case "$(tar --version 2>/dev/null)" in *bsdtar*) _fmt='--format=gnutar' ;; esac
    # shellcheck disable=SC2086  # one word or none
    _err=$( { { tar cf - $_fmt -C "$_parent" "$_leaf" 2>&4 || echo "tar exit $?" >&4; } | gzip -c > "$_archive"; } 4>&1 | head -n 5 | tr '\n' ' ')
    if [ -n "$_err" ]; then _why="$_err"; else verify_archive "$_archive" "$_parent" "$_leaf"; fi
    _asha=$(sha256_of "$_archive")
    if [ -n "$_asha" ]; then printf '%s  %s\n' "$_asha" "$_leaf.tar.gz" > "$_archive.sha256"
    else rm -f "$_archive.sha256"; fi
    _amb=$(( $(wc -c < "$_archive" | tr -d ' ') / 1048576 ))
    trap '' INT TERM HUP
    FINAL_ARTIFACT="$_archive"; FINAL_SHA="$_asha"
    log "  archive: $_leaf.tar.gz (${_amb} MB) sha256=$_asha"
    if [ -n "$_why" ]; then
        INCOMPLETE=1
        log "  archive could not be verified: $_why" WARN
        log '  keeping the working folder as well' WARN
        return
    fi
    if [ "$KEEP_FOLDER" = 0 ]; then
        log '  archive verified; removing working folder (use --keep-folder to retain it)'
        # A copy keeps the immutable flag of the original, and then cannot be deleted.
        have chflags && chflags -R 0 "$OUT_ROOT" 2>/dev/null
        rm -rf "$OUT_ROOT"
    else log '  archive verified'; fi
}

json_or_null() { if [ -n "$1" ]; then printf '"%s"' "$(json_escape "$1")"; else printf null; fi; }

# write_metadata [outcome] : written at the start, so a killed run still says what it was,
# and again at the end with how it went.
write_metadata() {
    _fin=null; _out=null
    [ -n "$1" ] && { _fin="\"$(date -u '+%Y-%m-%dT%H:%M:%SZ')\""; _out="\"$1\""; }
    cat > "$OUT_ROOT/metadata.json" <<EOF
{
  "schema_version": 1,
  "collector": "artifact-extract",
  "collector_version": "$COLLECTOR_VERSION",
  "collector_sha256": $SCRIPT_SHA,
  "host": "$(json_escape "$HOSTNAME_V")",
  "os_name": "$(json_escape "$OSNAME")",
  "kernel": "$(json_escape "$KERNEL")",
  "user": "$(json_escape "$(id -un 2>/dev/null)")",
  "root": $([ "$IS_ROOT" = 1 ] && echo true || echo false),
  "timezone": "$(json_escape "$TZ_NAME")",
  "utc_offset": "$(json_escape "$UTC_OFFSET")",
  "started_utc": "$START_UTC",
  "finished_utc": $_fin,
  "outcome": $_out,
  "steps": {"ok": $C_OK, "degraded": $C_DEGRADED, "error": $C_ERR, "skipped": $C_SKIP},
  "case_id": $(json_or_null "$CASE_ID"),
  "operator": $(json_or_null "$OPERATOR"),
  "profile": "$PROFILE",
  "categories": "$(echo "$SELECTED" | sed 's/^ //')",
  "keep_folder": $([ "$KEEP_FOLDER" = 1 ] && echo true || echo false),
  "output_root": "$(json_escape "$OUTPUT")",
  "output_on_source": $ON_SOURCE,
  "output_free_kb": ${FREE_KB:-null}
}
EOF
}

# Seal the manifest. Nothing may append to it afterwards.
# seal <complete|interrupted> : the last line of the manifest carries the hash of
# metadata.json, so the manifest's own seal covers it too.
seal() {
    rm -rf "$WORK"
    write_metadata "$1"
    manifest collection_end "$1" "$OUT_ROOT/metadata.json" meta - "$(wc -c < "$OUT_ROOT/metadata.json" | tr -d ' ')" "$(sha256_of "$OUT_ROOT/metadata.json")" 0 ok
    MANIFEST_SHA=$(sha256_of "$MANIFEST")
    [ -n "$MANIFEST_SHA" ] && printf '%s  collection_manifest.ndjson\n' "$MANIFEST_SHA" > "$OUT_ROOT/manifest.sha256"
    log "Done | ok=$C_OK degraded=$C_DEGRADED error=$C_ERR skipped=$C_SKIP | $(( C_BYTES / 1048576 )) MB"
}

# An interrupted run is sealed as it stands and left unpacked: whoever stopped it wants
# out, and a lost SSH session must not cost what was already collected.
# shellcheck disable=SC2329  # called from the traps
interrupted() {
    trap '' INT TERM HUP
    [ -n "$CHILD" ] && kill "$CHILD" 2>/dev/null
    manifest collection_interrupted "signal $1" - meta - 0 '' 0 error 'stopped before finishing; the step in progress may have left a partial file with no entry of its own'
    log "Interrupted ($1) - sealing what was collected" WARN
    seal interrupted
    printf '\nPartial collection in: %s\n' "$OUT_ROOT"
    exit 2
}

# ==================================================================================
#  Main
# ==================================================================================
SELECTED=''
[ "$VOLATILE" = 1 ] && SELECTED="$SELECTED volatile"
[ "$DISK" = 1 ] && SELECTED="$SELECTED disk"
[ "$MEMORY" = 1 ] && SELECTED="$SELECTED memory"

trap 'interrupted INT' INT
trap 'interrupted TERM' TERM
trap 'interrupted HUP' HUP

log "Artifact-extract $COLLECTOR_VERSION starting on $HOSTNAME_V"
log "Root: $IS_ROOT | Profile: $PROFILE | Categories:$SELECTED"
log "Output: $OUT_ROOT"
case "$OS" in linux|macos|freebsd) ;; *) log "Not tested on $OS: only what is common to every Unix will be collected." WARN ;; esac
[ "$IS_ROOT" = 0 ] && log 'Not root - disk collection will be partial (steps marked degraded).' WARN

if [ -z "$SHA_TOOL" ]; then
    INCOMPLETE=1
    manifest host_capability 'sha256sum, shasum or openssl' - meta - 0 '' 0 error 'no SHA-256 tool on this host: nothing is hashed or sealed'
    log 'No SHA-256 tool found: the collection will NOT be hashed or sealed. Hash the archive yourself.' WARN
fi
if [ -n "$INHERITED_ENV" ]; then
    manifest inherited_environment 'environment of the calling shell' - meta - 0 '' 0 ok "dropped before collecting: $INHERITED_ENV"
    log "Dropped from the environment: $INHERITED_ENV" WARN
fi
# Writing to the filesystem under investigation overwrites unallocated space, which is
# where deleted evidence lives. Sometimes there is no alternative: recorded, not refused.
ON_SOURCE=false
[ "$(df -Pk "$OUT_ROOT" 2>/dev/null | awk 'NR==2 {print $1}')" = "$(df -Pk / 2>/dev/null | awk 'NR==2 {print $1}')" ] && ON_SOURCE=true
[ "$ON_SOURCE" = true ] && log 'The output is on the root filesystem being collected from - prefer --output on external media.' WARN

# Collection metadata. Piped into a shell, $0 is the shell and not this script.
SCRIPT_SHA=null
case "$0" in *artifact-extract*) [ -f "$0" ] && [ -n "$SHA_TOOL" ] && SCRIPT_SHA="\"$(sha256_of "$0")\"" ;; esac
KERNEL=$(uname -r 2>/dev/null); OSNAME=$(uname -s 2>/dev/null)
write_metadata

probe_mounts
# Volatile first: copying gigabytes changes, and outlives, what is in memory.
[ "$VOLATILE" = 1 ] && collect_volatile
[ "$DISK" = 1 ] && { collect_bodyfile; collect_disk; [ "$OS" = linux ] && hash_executables; }
[ "$MEMORY" = 1 ] && collect_memory

seal complete
FINAL_ARTIFACT="$OUT_ROOT"; FINAL_SHA=''
compress_collection

printf '\nCollection written to: %s\n' "$FINAL_ARTIFACT"
[ -n "$FINAL_SHA" ] && printf 'SHA-256: %s\nWrite that hash down away from this host: it is what proves the archive is this one.\n' "$FINAL_SHA"
# Per-step detail lives in the manifest; the exit code only says whether to go and look.
# Steps marked degraded do not count: an empty log is normal.
[ "$C_ERR" = 0 ] && [ "$INCOMPLETE" = 0 ] && [ "$IS_ROOT" = 1 ] || exit 2
exit 0
