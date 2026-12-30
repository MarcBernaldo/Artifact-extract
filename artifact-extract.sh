#!/bin/sh
# Artifact-extract - native, dependency-free DFIR artifact collector (Linux).
# Collects triage artifacts using only POSIX sh + coreutils/procfs and writes a
# self-describing collection ([root]/ filesystem layout + NDJSON manifest with a full
# chain of custody). See README.md for the output contract.
#
# POSIX sh (no bashisms) so it runs on busybox/dash appliances too.
# Run as root for full coverage; degrades gracefully otherwise.

COLLECTOR_VERSION='0.2.0'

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

STEP_TIMEOUT=300          # seconds any single command may take
COPY_TIMEOUT=900          # ... and any single file copy
JOURNAL_MAX_MB=1024       # raw journal kept by the quick profile, newest first
RESERVE_KB=524288         # never fill the destination to the last block

# --- Defaults / flag parsing (categories additive; default = disk only) -------------
DISK=0; VOLATILE=0; MEMORY=0; PROFILE='quick'; OUTPUT=''; KEEP_FOLDER=0

usage() {
    cat <<EOF
Artifact-extract $COLLECTOR_VERSION - native DFIR collector (Linux)

Usage: sh artifact-extract.sh [--disk] [--volatile] [--memory] [--all]
                              [--profile quick|full] [--output <path>] [--keep-folder]

  (no flags)     disk only ([root]/)          --volatile     live captures
  --disk         disk artifacts, explicit      --memory       memory image (stub in v1)
  --all          disk + volatile + memory      --profile      collection depth
  --output       destination root              --keep-folder  keep uncompressed folder
                 (default: <script dir>/result)
  --help         this message

Exit codes: 0 completed, 1 could not start, 2 completed with gaps (see the manifest),
            64 wrong usage.

Output is packed into <host>_linux_<UTC>.tar.gz (+ .sha256) in the destination root,
which defaults to a 'result' folder next to this script.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --disk) DISK=1 ;;
        --volatile) VOLATILE=1 ;;
        --memory) MEMORY=1 ;;
        --all) DISK=1; VOLATILE=1; MEMORY=1 ;;
        --profile|--output)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 64; }
            if [ "$1" = --profile ]; then PROFILE="$2"; else OUTPUT="$2"; fi
            shift ;;
        --keep-folder) KEEP_FOLDER=1 ;;
        --help|-h) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 64 ;;
    esac
    shift
done
[ "$DISK" = 0 ] && [ "$VOLATILE" = 0 ] && [ "$MEMORY" = 0 ] && DISK=1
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
elif have shasum; then SHA_TOOL='shasum'
elif have openssl; then SHA_TOOL='openssl'
else SHA_TOOL=''; fi
sha256_of() {
    case "$SHA_TOOL" in
        sha256sum) sha256sum < "$1" 2>/dev/null | awk '{print $1}' ;;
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
OUT_ROOT="$OUTPUT/${HOSTNAME_V}_linux_${STAMP}"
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

# manifest <action> <command> <target-abs|-> <category> <exit|-> <bytes> <sha> <ms> <status> [message]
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
    printf '{"ts_utc":"%s","action":"%s","command":"%s","target":%s,"category":"%s","exit_code":%s,"bytes":%s,"sha256":%s,"duration_ms":%s,"status":"%s"%s}\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
        "$(json_escape "$1")" "$(json_escape "$2")" "$_jrel" "$4" "$_jexit" "${6:-0}" "$_jsha" "${8:-0}" "$9" "$_jmsg" \
        >> "$MANIFEST"
    case "$9" in
        ok) C_OK=$((C_OK+1)) ;; error) C_ERR=$((C_ERR+1)) ;;
        skipped) C_SKIP=$((C_SKIP+1)) ;; degraded) C_DEGRADED=$((C_DEGRADED+1)) ;;
    esac
    C_BYTES=$((C_BYTES + ${6:-0}))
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
probe_mounts() {
    [ -r /proc/mounts ] || return 0
    while read -r _dev _mp _type _rest; do
        case "$_type" in
            nfs|nfs4|cifs|smb3|smbfs|ceph|9p|afs|lustre|glusterfs|ocfs2|gfs2|fuse.*) ;;
            *) continue ;;
        esac
        _mp=$(printf '%b' "$(printf '%s' "$_mp" | sed 's/\\\([0-7][0-7][0-7]\)/\\0\1/g')")
        timed 10 ls -d "$_mp/." >/dev/null 2>&1
        [ $? = 124 ] || continue
        DEAD_MOUNTS="$DEAD_MOUNTS$_mp
"
        INCOMPLETE=1
        manifest mount_unresponsive "ls $_mp" - meta - 0 '' 0 error "$_type mount from $_dev does not answer; nothing under $_mp was collected"
        log "  $_mp ($_type) does not answer - skipping everything under it" WARN
    done < /proc/mounts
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
fail_status() { if [ "$IS_ROOT" = 1 ]; then echo error; else echo degraded; fi; }

# run_step <action> <command-display> <target-abs> <category> : runs $CMD producing target
# The command to execute is passed as remaining args after a '--' marker.
run_step() {
    _action="$1"; _disp="$2"; _target="$3"; _cat="$4"; shift 4
    _dir="${_target%/*}"; [ -d "$_dir" ] || mkdir -p "$_dir" 2>/dev/null
    _t0=$(date '+%s'); _status='ok'; _msg=''; _exit=0
    if ! has_room 0; then
        manifest "$_action" "$_disp" - "$_cat" - 0 '' 0 error 'not enough free space at the destination'
        log "  $_action -> error: not enough free space" WARN
        return 0
    fi
    timed "$STEP_TIMEOUT" "$@" >"$_target" 2>>"$LOGFILE" || {
        _exit=$?; _status=$(fail_status); _msg="exit code $_exit"
        [ "$_exit" = 124 ] && _msg="stopped after ${STEP_TIMEOUT}s; the output is partial"
    }
    _t1=$(date '+%s'); _ms=$(( (_t1 - _t0) * 1000 ))
    _bytes=0; _sha=''
    if [ -f "$_target" ]; then
        _bytes=$(wc -c < "$_target" 2>/dev/null | tr -d ' ')
        [ -z "$_bytes" ] && _bytes=0
        [ "$_bytes" -gt 0 ] && _sha=$(sha256_of "$_target")
        if [ "$_bytes" = 0 ] && [ "$_status" = ok ]; then _status='degraded'; _msg='no output produced'; fi
    elif [ "$_status" = ok ]; then _status='degraded'; _msg='no output produced'; fi
    manifest "$_action" "$_disp" "$_target" "$_cat" "$_exit" "$_bytes" "$_sha" "$_ms" "$_status" "$_msg"
    [ "$_status" != ok ] && log "  $_action -> $_status${_msg:+: $_msg}" WARN
    return 0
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
    # shellcheck disable=SC2012  # the size field of a single, known file
    _size=$(ls -lnL "$_src" 2>/dev/null | awk 'NR==1 {print $5}'); _size=${_size:-0}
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

# Copy every file under a directory tree into [root]/ (bounded depth).
copy_tree() {
    reachable "$1" && [ -d "$1" ] || return 0
    list_tree "$1" "${2:-6}"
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

collect_disk() {
    log "Collecting disk artifacts ([root]/ filesystem layout) [profile=$PROFILE]"

    # --- Identity / system config ---
    for f in /etc/hostname /etc/machine-id /etc/timezone /etc/os-release \
             /etc/passwd /etc/group /etc/hosts /etc/resolv.conf \
             /etc/crontab /etc/cron.allow /etc/cron.deny \
             /etc/sudoers /etc/ssh/sshd_config /etc/ssh/ssh_config; do
        copy_artifact "$f"
    done
    [ "$IS_ROOT" = 1 ] && { copy_artifact /etc/shadow; copy_artifact /etc/gshadow; }
    copy_tree /etc/sudoers.d 1

    # --- Logs: everything under /var/log, not a curated subset ---
    # Covers auth/secure, audit, wtmp/btmp/lastlog, syslog/messages, cron, kernel, package
    # managers and web servers, including rotated and compressed files. The binary journal
    # is handled separately, because of its size.
    list_tree /var/log 8 ! -path '/var/log/journal/*'
    copy_list "$LIST"
    copy_journal
    # Refused above when sparse; the command reads the same data without the holes.
    if [ -f /var/log/lastlog ] && [ ! -f "$OUT_ROOT/[root]/var/log/lastlog" ] && have lastlog; then
        run_step lastlog 'lastlog' "$OUT_ROOT/live_response/system/lastlog.txt" disk lastlog
    fi
    # No authentication record at all is something an analyst must not have to notice.
    _auth=0
    for f in "$OUT_ROOT/[root]/var/log/auth.log"* "$OUT_ROOT/[root]/var/log/secure"* \
             "$OUT_ROOT/[root]"/var/log/journal/*/* "$OUT_ROOT/[root]"/run/log/journal/*/*; do
        [ -f "$f" ] && _auth=1
    done
    if [ "$_auth" = 0 ]; then
        INCOMPLETE=1
        manifest auth_logs 'look for auth.log, secure or a journal' - disk - 0 '' 0 degraded 'no authentication log was found or readable on this host'
        log '  no authentication log collected (no auth.log, secure or journal)' WARN
    fi

    # --- Persistence: cron, systemd, rc/init, PAM, ld.so, MOTD ---
    for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
             /var/spool/cron /var/spool/cron/crontabs; do
        copy_tree "$d" 2
    done
    for d in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system /etc/systemd/user; do
        [ -d "$d" ] || continue
        list_tree "$d" 2 \( -name '*.service' -o -name '*.timer' \)
        copy_list "$LIST"
    done
    copy_artifact /etc/rc.local
    copy_artifact /etc/ld.so.preload         # any entry here is a critical rootkit red flag
    for d in /etc/ld.so.conf.d /etc/init.d /etc/rc.d /etc/update-motd.d /etc/pam.d /lib/security; do
        copy_tree "$d" 1
    done

    # --- Per-user: SSH keys, shell init files, shell history ---
    for home in /root /home/*; do
        reachable "$home" && [ -d "$home" ] || continue
        for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2" \
                 "$home/.ssh/known_hosts" "$home/.ssh/config" \
                 "$home/.bashrc" "$home/.bash_profile" "$home/.profile" "$home/.bash_logout" \
                 "$home/.zshrc" "$home/.zprofile" \
                 "$home/.bash_history" "$home/.zsh_history" "$home/.sh_history" \
                 "$home/.python_history" "$home/.mysql_history" "$home/.psql_history" \
                 "$home/.viminfo" "$home/.lesshst"; do
            copy_artifact "$f"
        done
        for pub in "$home"/.ssh/*.pub; do copy_artifact "$pub"; done
    done
    copy_artifact /etc/profile
    copy_artifact /etc/bash.bashrc
    copy_tree /etc/profile.d 1
}

collect_volatile() {
    log 'Collecting volatile artifacts (live captures)'
    LR="$OUT_ROOT/live_response"

    # --- System ---
    run_step system_info 'uname -a' "$LR/system/uname.txt" volatile uname -a
    # Exported and consumed as %s arguments: these come from the host's timezone data,
    # which root can craft, and a double-quoted body would let the child shell re-parse
    # their contents as code.
    export TZ_NAME UTC_OFFSET
    run_step date_utc 'date -u' "$LR/system/date_utc.txt" volatile sh -c 'date -u; printf "tz=%s offset=%s
" "$TZ_NAME" "$UTC_OFFSET"'
    run_step uptime 'uptime' "$LR/system/uptime.txt" volatile sh -c 'uptime 2>/dev/null; echo; cat /proc/uptime 2>/dev/null'

    # --- Processes (incl. per-PID /proc detail to flag deleted/fileless binaries) ---
    run_step processes 'ps -ef' "$LR/process/ps.txt" volatile ps -ef
    run_step process_tree 'ps auxww' "$LR/process/ps_auxww.txt" volatile ps auxww
    run_step proc_detail '/proc/<pid>/{exe,cmdline,cwd}' "$LR/process/proc_detail.txt" volatile sh -c '
        for p in /proc/[0-9]*; do
          pid=${p#/proc/}
          exe=$(readlink "$p/exe" 2>/dev/null | tr "\n\t" "  ")
          cwd=$(readlink "$p/cwd" 2>/dev/null | tr "\n\t" "  ")
          cmd=$(tr "\000\n\t" "   " < "$p/cmdline" 2>/dev/null)
          [ -n "$exe$cmd" ] && printf "PID=%s EXE=%s CWD=%s CMD=%s\n" "$pid" "$exe" "$cwd" "$cmd"
        done
        true'

    # --- Network ---
    if have ss; then run_step network 'ss -tunap' "$LR/network/connections.txt" volatile ss -tunap
    elif have netstat; then run_step network 'netstat -tunap' "$LR/network/connections.txt" volatile netstat -tunap
    else manifest network 'ss|netstat' - volatile - 0 '' 0 skipped 'no ss/netstat available'; fi
    if have ip; then
        run_step interfaces 'ip addr' "$LR/network/interfaces.txt" volatile ip addr
        run_step routes 'ip route' "$LR/network/routes.txt" volatile ip route
        run_step arp_cache 'ip neigh' "$LR/network/arp.txt" volatile ip neigh
    elif have ifconfig; then
        run_step interfaces 'ifconfig -a' "$LR/network/interfaces.txt" volatile ifconfig -a
    fi
    # An absent firewall is a finding in itself, so say so rather than leaving the
    # capture empty - an empty file is indistinguishable from a failed one.
    run_step firewall 'iptables/nft ruleset' "$LR/network/firewall.txt" volatile sh -c '
        _fw=0
        command -v iptables >/dev/null 2>&1 && { echo "# iptables"; iptables -L -n -v || echo "# iptables failed: exit $?"; echo; _fw=1; }
        command -v nft >/dev/null 2>&1 && { echo "# nftables"; nft list ruleset || echo "# nft failed: exit $?"; _fw=1; }
        [ "$_fw" -eq 0 ] && echo "# no firewall tooling present (iptables/nft not installed)"
        true'
    run_step listening 'lsof -nP -iTCP -sTCP:LISTEN' "$LR/network/listening.txt" volatile sh -c 'command -v lsof >/dev/null 2>&1 || { echo "lsof not available"; exit 0; }; lsof -nP -iTCP -sTCP:LISTEN || echo "# lsof found nothing or failed: exit $?"'

    # --- Sessions / accounts ---
    run_step logins 'last -F -a' "$LR/system/last.txt" volatile sh -c 'command -v last >/dev/null 2>&1 || { echo "last not installed"; exit 0; }; last -F -a || last'
    run_step failed_logins 'lastb -F -a' "$LR/system/lastb.txt" volatile sh -c '
        command -v lastb >/dev/null 2>&1 || { echo "lastb not installed"; exit 0; }
        [ -e /var/log/btmp ] || { echo "no /var/log/btmp on this host"; exit 0; }
        lastb -F -a || lastb'
    run_step who 'who -a' "$LR/system/who.txt" volatile sh -c 'who -a || who'
    # shellcheck disable=SC2016  # an awk program
    run_step uid0_accounts 'awk UID0 /etc/passwd' "$LR/system/uid0_accounts.txt" volatile awk -F: '$3==0{print $1}' /etc/passwd

    # --- Persistence live views ---
    # Most accounts have no crontab, and crontab -l exits non-zero for each of them;
    # without the trailing true the last such account would fail the whole step.
    run_step crontab_all 'crontab -l per user' "$LR/system/crontabs.txt" volatile sh -c '
        cut -d: -f1 /etc/passwd 2>/dev/null | while IFS= read -r u; do
          c=$(crontab -l -u "$u" 2>/dev/null)
          [ -n "$c" ] && printf "### %s\n%s\n\n" "$u" "$c"
        done
        echo "# accounts with no crontab are omitted"
        true'
    run_step journal_json 'journalctl -o json (recent)' "$LR/system/journal.json" volatile sh -c 'command -v journalctl >/dev/null 2>&1 && journalctl --no-pager -o json -n 20000 || echo "{}"'

    if [ "$PROFILE" = full ]; then
        run_step modules 'lsmod' "$LR/system/lsmod.txt" volatile sh -c 'lsmod 2>/dev/null || cat /proc/modules'
        run_step mounts 'mount' "$LR/system/mounts.txt" volatile sh -c 'mount; echo; cat /proc/mounts 2>/dev/null'
        [ -d /run/systemd/system ] && have systemctl && run_step services 'systemctl list-units' "$LR/system/services.txt" volatile systemctl list-units --type=service --no-pager
        [ -d /run/systemd/system ] && have systemctl && run_step timers 'systemctl list-timers' "$LR/system/timers.txt" volatile systemctl list-timers --all --no-pager
        run_step packages 'dpkg -l / rpm -qa' "$LR/system/packages.txt" volatile sh -c 'command -v dpkg >/dev/null 2>&1 && dpkg -l 2>/dev/null || { command -v rpm >/dev/null 2>&1 && rpm -qa 2>/dev/null; } || echo "no dpkg/rpm"'
        run_step open_files 'lsof -nP' "$LR/system/lsof.txt" volatile sh -c 'command -v lsof >/dev/null 2>&1 || { echo "lsof unavailable"; exit 0; }; lsof -nP || echo "# lsof reported errors: exit $?"'
        run_step auditd_status 'auditctl -s/-l' "$LR/system/auditd.txt" volatile sh -c 'command -v auditctl >/dev/null 2>&1 && { auditctl -s; echo; auditctl -l; } || echo "auditctl unavailable or refused"'
        run_step containers 'docker ps -a' "$LR/system/containers.txt" volatile sh -c 'command -v docker >/dev/null 2>&1 && { docker ps -a || echo "# docker failed: exit $?"; }; [ -f /.dockerenv ] && echo "INSIDE CONTAINER (/.dockerenv present)"; true'
        run_step staging_recent 'recent files /tmp /dev/shm /var/tmp' "$LR/system/staging_recent.txt" volatile sh -c 'find /tmp /dev/shm /var/tmp -type f -mtime -7 2>/dev/null | head -n 500'
    fi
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
    _err=$( { { tar cf - -C "$_parent" "$_leaf" 2>&4 || echo "tar exit $?" >&4; } | gzip -c > "$_archive"; } 4>&1 | head -n 5 | tr '\n' ' ')
    if [ -n "$_err" ]; then _why="$_err"; else verify_archive "$_archive" "$_parent" "$_leaf"; fi
    _asha=$(sha256_of "$_archive")
    if [ -n "$_asha" ]; then printf '%s  %s\n' "$_asha" "$_leaf.tar.gz" > "$_archive.sha256"
    else rm -f "$_archive.sha256"; fi
    _amb=$(( $(wc -c < "$_archive" | tr -d ' ') / 1048576 ))
    trap '' INT TERM HUP
    FINAL_ARTIFACT="$_archive"
    log "  archive: $_leaf.tar.gz (${_amb} MB) sha256=$_asha"
    if [ -n "$_why" ]; then
        INCOMPLETE=1
        log "  archive could not be verified: $_why" WARN
        log '  keeping the working folder as well' WARN
        return
    fi
    if [ "$KEEP_FOLDER" = 0 ]; then
        log '  archive verified; removing working folder (use --keep-folder to retain it)'
        rm -rf "$OUT_ROOT"
    else log '  archive verified'; fi
}

# Seal the manifest. Nothing may append to it afterwards.
seal() {
    rm -rf "$WORK"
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
    seal
    printf '\nPartial collection in: %s\n' "$OUT_ROOT"
    exit 2
}

# ==================================================================================
#  Main
# ==================================================================================
SELECTED=''
[ "$DISK" = 1 ] && SELECTED="disk"
[ "$VOLATILE" = 1 ] && SELECTED="$SELECTED volatile"
[ "$MEMORY" = 1 ] && SELECTED="$SELECTED memory"

trap 'interrupted INT' INT
trap 'interrupted TERM' TERM
trap 'interrupted HUP' HUP

log "Artifact-extract $COLLECTOR_VERSION starting on $HOSTNAME_V"
log "Root: $IS_ROOT | Profile: $PROFILE | Categories:$SELECTED"
log "Output: $OUT_ROOT"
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
cat > "$OUT_ROOT/metadata.json" <<EOF
{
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
  "profile": "$PROFILE",
  "categories": "$(echo "$SELECTED" | sed 's/^ //')",
  "keep_folder": $([ "$KEEP_FOLDER" = 1 ] && echo true || echo false),
  "output_root": "$(json_escape "$OUTPUT")",
  "output_on_source": $ON_SOURCE,
  "output_free_kb": ${FREE_KB:-null}
}
EOF

probe_mounts
[ "$DISK" = 1 ] && collect_disk
[ "$VOLATILE" = 1 ] && collect_volatile
[ "$MEMORY" = 1 ] && collect_memory

seal
FINAL_ARTIFACT="$OUT_ROOT"
compress_collection

printf '\nCollection written to: %s\n' "$FINAL_ARTIFACT"
# Per-step detail lives in the manifest; the exit code only says whether to go and look.
# Steps marked degraded do not count: an empty log is normal.
[ "$C_ERR" = 0 ] && [ "$INCOMPLETE" = 0 ] && [ "$IS_ROOT" = 1 ] || exit 2
exit 0
