#!/bin/sh
# Finds out what the shell of an ESXi host can do, so that support for it is written from facts.
# It changes no setting and reads no content of the host: only names, sizes, exit codes and
# times. The report has no host name, address, account or name of a virtual machine.
#
#     sh probe-esxi.sh <new folder on a datastore>      the report is <folder>/report.txt
#
# It also runs on any other Unix, where most answers will be "no". docs/TESTING_ESXI.md says how
# to build the host and what to do with the report.

# shellcheck disable=SC2012  # single, known files
DIR=$1
[ -n "$DIR" ] || { echo "usage: sh $0 <new folder on a datastore>" >&2; exit 64; }
mkdir "$DIR" || { echo "Cannot create $DIR (it must not exist)" >&2; exit 1; }
DIR=$(cd "$DIR" && pwd) || exit 1
R="$DIR/report.txt"; T="$DIR/tmp"; mkdir "$T" || exit 1
trap 'rm -rf "$T"; exit 1' INT TERM HUP
umask 077

# Most commands end at once: where sleep takes fractions, do not wait a second for each.
if sleep 0.1 2>/dev/null; then TICK=0.1; TICKS=10; else TICK=1; TICKS=1; fi
have() { command -v "$1" >/dev/null 2>&1; }
title() { printf '\n## %s\n' "$1"; }
# limited <seconds> <command...> : output in $T/out and $T/err, exit code in RC, 124 if stopped.
limited() {
    _n=$(( $1 * TICKS )); shift
    "$@" >"$T/out" 2>"$T/err" </dev/null & _pid=$!
    while [ "$_n" -gt 0 ] && kill -0 "$_pid" 2>/dev/null; do sleep "$TICK"; _n=$((_n-1)); done
    if kill -0 "$_pid" 2>/dev/null; then kill -9 "$_pid" 2>/dev/null; wait "$_pid" 2>/dev/null; RC=124
    else wait "$_pid"; RC=$?; fi
}
# works <description> <expected output or nothing> <command...>
works() {
    _what=$1; _want=$2; shift 2
    limited 20 "$@"
    _got=$(head -n 1 "$T/out" | cut -c1-120)
    if [ "$RC" = 0 ] && { [ -z "$_want" ] || [ "$_got" = "$_want" ]; }; then echo "yes  $_what"
    else echo "no   $_what (exit $RC: $(head -n 1 "$T/err" | cut -c1-160))"; fi
}
# size_of <command...> : how much a command says and how long it takes, not what it says.
size_of() {
    have "$1" || { echo "no   $*"; return; }
    _t0=$(date +%s); limited 60 "$@"
    echo "exit $RC  $(( $(date +%s) - _t0 ))s  $(wc -c < "$T/out" | tr -d ' ') bytes  $(wc -l < "$T/out" | tr -d ' ') lines  $*"
}

{
echo "# probe-esxi 1"
date -u '+%Y-%m-%dT%H:%M:%SZ'

title 'System'
for o in -s -r -v -m; do printf 'uname %s: ' "$o"; uname "$o"; done
have vmware && vmware -vl
echo "privileges: uid $(id -u 2>/dev/null || echo unknown)"
echo "sh is: $(ls -l /bin/sh 2>/dev/null | sed 's/.* \/bin\/sh/\/bin\/sh/')"
echo "integers: $(( 2147483647 + 1 )) $(( 4611686018427387904 + 1 ))"

title 'Commands'
for c in awk base64 busybox cat chmod chown cksum cmp cp crontab cut date dd df diff dmesg du env \
         esxcfg-info esxcli esxtop expr find grep gunzip gzip head hostname iconv id kill last ls lsof \
         md5sum mkdir mkfifo mktemp mount nice nohup od openssl ps python python3 readlink sed sha1sum \
         sha256sum shasum sleep sort sqlite3 stat strings tail tar tee test timeout touch tr uniq uptime \
         vdf vim-cmd vm-support vmkfstools vmkvsitools vsish wc who xargs; do
    p=$(command -v "$c" 2>/dev/null) && echo "$c: $p$([ -L "$p" ] && echo " -> $(readlink "$p" 2>/dev/null)")" || echo "$c: no"
done

title 'What the collector relies on'
printf 'one\n' > "$T/f"; printf 'x' > "$T/a b'\"c"; ln -s f "$T/link"; mkdir "$T/d"
works 'sha256sum from standard input' '' sh -c 'sha256sum < "$1"' sh "$T/f"
works 'openssl dgst -sha256' '' openssl dgst -sha256 "$T/f"
works 'stat -Lc with size, dates and fractions' '' stat -Lc '%s|%x|%y|%z' "$T/f"; cat "$T/out"
works 'stat -c for the bodyfile' '' stat -c '%i|%A|%u|%g|%s|%X|%Y|%Z|%W' "$T/f"; cat "$T/out"
works 'timeout -k 1 5' '' timeout -k 1 5 true
works 'timeout 5' '' timeout 5 true
works 'timeout -t 5 (old busybox)' '' timeout -t 5 true
limited 20 timeout 1 sleep 5; echo "     exit code of timeout when it stops something: $RC"
works 'find -maxdepth, -type, -o' '' find "$T" -maxdepth 1 \( -type f -o -type l \)
works 'find ! -path and -name' '' find "$T" ! -path "$T/d/*" -name 'f'
works 'find -prune -o -exec {} +' '' find "$T" -path "$T/d" -prune -o -exec ls -d {} +
works 'find -exec keeps strange names' '' find "$T" -name "a b*" -exec ls -l {} ';'
works 'find -mtime' '' find "$T" -mtime -7
works 'find -xdev' '' find "$T" -xdev -type f
works 'cp -p keeps the date' '' sh -c 'touch -t 202001020304 "$1/f" && cp -p "$1/f" "$1/g" && [ ! "$1/g" -nt "$1/f" ] && ls -l "$1/g"' sh "$T"
works 'readlink' f readlink "$T/link"
works 'mkfifo' '' mkfifo "$T/fifo"
works 'df -Pk' '' df -Pk "$DIR"; awk 'NR==1 || NR==2 {print "     " NF " columns, fourth is " $4}' "$T/out"
works 'du -k' '' du -k "$T/f"
works 'tar -c with gzip' '' sh -c 'cd "$1" && tar czf t.tgz f d link "a b"*' sh "$T"
works 'tar cf - | gzip' '' sh -c 'cd "$1" && tar cf - f d | gzip -c > t2.tgz && gzip -t t2.tgz' sh "$T"
works 'tar -t and -O' '' sh -c 'tar tzf "$1/t.tgz" && tar xzOf "$1/t.tgz" f' sh "$T"
works 'awk' 3 awk 'BEGIN {print 1+2}'
works 'sed with \{n\} and groups' ab-ab sh -c 'echo abab | sed "s/^\(ab\)\{1\}\(ab\)$/\1-\2/"'
works 'printf %b with octal' A printf '%b' '\0101'
works 'tr with octal ranges' '?' sh -c 'printf "\303" | tr "\200-\377" "?"'
works 'ps -axo' '' ps -axo pid,user,lstart,args
works 'ps -c' '' ps -c
works 'ls --full-time' '' ls -l --full-time "$T/f"
works '/proc/mounts' '' cat /proc/mounts
works '/proc/uptime' '' cat /proc/uptime
works 'mount with no arguments' '' mount
works 'trap and wait in the background' ok sh -c 'trap "echo ok; exit 0" TERM; (sleep 1; kill -TERM $$) & sleep 9 & wait'
works 'python3 with hashlib, tarfile and sqlite3' '' python3 -c 'import hashlib, tarfile, sqlite3; print(1)'

title 'Paths: permissions, size and kind, never the content'
for p in / /tmp /var /var/log /var/run/log /scratch /scratch/log /var/core /etc /etc/passwd /etc/shadow \
         /etc/group /etc/hosts /etc/resolv.conf /etc/inetd.conf /etc/profile /etc/rc.local /etc/rc.local.d \
         /etc/rc.local.d/local.sh /etc/init.d /etc/ssh/sshd_config /etc/ssh/keys-root \
         /etc/ssh/keys-root/authorized_keys /etc/vmware /etc/vmware/esx.conf /etc/vmware/hostd/config.xml \
         /etc/vmware/hostd/vmInventory.xml /etc/vmware/hostd/authorization.xml /etc/vmware/configstore \
         /etc/vmware/configstore/current-store-1 /etc/vmware/firewall /etc/vmsyslog.conf \
         /etc/vmsyslog.conf.d /etc/pam.d /etc/likewise /var/lib/vmware /var/lib/vmware/configstore/backup \
         /var/lib/vmware/configstore/backup/current-store-1 /var/spool/cron/crontabs \
         /var/spool/cron/crontabs/root /store /locker /bootbank /bootbank/boot.cfg /bootbank/state.tgz \
         /bootbank/local.tgz /altbootbank /altbootbank/state.tgz /vmfs/volumes /vmfs/devices/disks \
         /usr/lib/vmware/hostd/docroot /usr/lib/vmware/weasel; do
    if [ -L "$p" ]; then echo "$p is a link to $(readlink "$p" 2>/dev/null | sed 's/[0-9a-f]\{8\}-[-0-9a-f]\{8,\}/<volume>/g')"
    elif [ -d "$p" ]; then echo "$p folder, $(find "$p/." -maxdepth 1 2>/dev/null | wc -l | tr -d ' ') entries"
    elif [ -e "$p" ]; then
        if head -c 1 "$p" >/dev/null 2>&1; then r=readable; else r='NOT readable'; fi
        echo "$p $(ls -ln "$p" 2>/dev/null | awk '{print $1, $5, "bytes"}') $r"
    else echo "$p missing"; fi
done
echo "log files: $(find /var/run/log/. -maxdepth 1 2>/dev/null | sed 's/.*\///' | sed 's/\.[0-9][0-9]*\(\.gz\)*$/.N\1/' | sort | uniq -c | awk '{printf "%s x%s, ", $2, $1}')"

title 'How much there is to walk'
X=-xdev; [ "$(uname -s)" = VMkernel ] && X=''      # elsewhere, only the root filesystem
# shellcheck disable=SC2086  # nothing, or one option
{ _t0=$(date +%s); limited 300 find / $X -path /vmfs -prune -o -print; }
echo "outside /vmfs: exit $RC, $(wc -l < "$T/out" | tr -d ' ') files in $(( $(date +%s) - _t0 ))s"
_t0=$(date +%s); limited 300 find /vmfs/volumes/. -print
echo "under /vmfs/volumes: exit $RC, $(wc -l < "$T/out" | tr -d ' ') files in $(( $(date +%s) - _t0 ))s"
echo "kinds: $(sed -n 's/.*\.\([a-zA-Z0-9]\{1,8\}\)$/\1/p' "$T/out" | sort | uniq -c | sort -rn | head -n 20 | awk '{printf "%s x%s, ", $2, $1}')"

title 'Live captures: exit code, time and size'
while IFS= read -r line; do
    # shellcheck disable=SC2086  # each line is a command with its arguments
    size_of $line
done <<'EOF_COMMANDS'
esxcli system version get
esxcli system time get
esxcli system hostname get
esxcli system stats uptime get
esxcli system stats installtime get
esxcli system boot device get
esxcli system account list
esxcli system permission list
esxcli system process list
esxcli system module list
esxcli system settings advanced list
esxcli system settings advanced list -d
esxcli system settings kernel list
esxcli system settings kernel list -o execInstalledOnly
esxcli system settings encryption get
esxcli system syslog config get
esxcli system syslog config logger list
esxcli system visorfs ramdisk list
esxcli software vib list
esxcli software profile get
esxcli software acceptance get
esxcli hardware platform get
esxcli network ip connection list
esxcli network ip interface list
esxcli network ip interface ipv4 get
esxcli network ip neighbor list
esxcli network ip route ipv4 list
esxcli network ip dns server list
esxcli network firewall get
esxcli network firewall ruleset list
esxcli network firewall ruleset rule list
esxcli network firewall ruleset allowedip list
esxcli network vswitch standard list
esxcli network vswitch standard portgroup list
esxcli network vm list
esxcli storage filesystem list
esxcli storage nfs list
esxcli storage nfs41 list
esxcli storage core device list
esxcli vm process list
esxcli --formatter=json vm process list
esxcli --formatter=csv network ip connection list
vim-cmd vmsvc/getallvms
vim-cmd hostsvc/hostsummary
vim-cmd hostsvc/net/config
vim-cmd vimsvc/task_list
chkconfig --list
vdf -h
ps -c
ps -P -T -c -g -s -t -J
lsof
last
who
dmesg
EOF_COMMANDS

title 'End'
} > "$R" 2>&1
rm -rf "$T"
echo "Report: $R"
