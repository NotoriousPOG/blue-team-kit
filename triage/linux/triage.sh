#!/usr/bin/env bash
# Read-only live triage of a Linux endpoint (Arch/CachyOS, Debian/Ubuntu, RHEL/Fedora).
#
# Collects volatile state, persistence locations, package-integrity results,
# suspicious files, shell histories and logs into one folder and a .tar.gz.
# It changes nothing on the host: no installs, no service or config changes.
# It does write its output to -o; point that at removable media or a share
# when you can.
#
#   sudo ./triage.sh                      # output: ./triage-<host>-<timestamp>
#   sudo ./triage.sh -o /mnt/usb/INC1234  # write to external media
#   sudo ./triage.sh -d 7 --skip-integrity
#
# Options:
#   -o DIR             output folder
#   -d DAYS            home-directory sweep and "recently changed" window (default 30)
#   --skip-integrity   skip package verification (pacman/dpkg/rpm), which can take minutes
#   --skip-logs        skip copying logs and the journal
#   --no-archive       leave the folder; do not create a .tar.gz
#
# Every .tsv with a "flags" column marks rows worth a look:
#   writable-path   lives in /tmp, /var/tmp, /dev/shm, /run/user or a hidden home folder
#   deleted-exe     process is running from a binary that was deleted
#   unowned         file is not owned by any installed package
#   suspicious-cmd  download-and-run, reverse shell, base64-to-shell and similar patterns
#   elf-in-tmp      compiled binary sitting in /tmp, /var/tmp or /dev/shm
#
# Part of blue-team-kit. See triage/linux/README.md.
set -uo pipefail
export LC_ALL=C

days=30
skip_integrity=0
skip_logs=0
archive=1
out="./triage-$(hostname -s 2>/dev/null || cat /proc/sys/kernel/hostname)-$(date +%Y%m%d-%H%M%S)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -d) days="$2"; shift 2 ;;
    --skip-integrity) skip_integrity=1; shift ;;
    --skip-logs) skip_logs=1; shift ;;
    --no-archive) archive=0; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$out" || exit 1
out="$(cd "$out" && pwd)"
log="$out/collection.log"
err="$out/errors.log"
started=$(date +%s)

say() { printf '%s %s\n' "$(date -Iseconds)" "$*" | tee -a "$log"; }
have() { command -v "$1" >/dev/null 2>&1; }
# run NAME CMD...   save command output (stdout and stderr) to commands/NAME.txt.
# stderr matters: pacman -Qkk and paccheck report modified files as warnings on stderr.
run() { local n="$1"; shift; mkdir -p "$out/commands"; { echo "# $*"; "$@"; } >"$out/commands/$n.txt" 2>&1; }
# keep SRC...   copy files/dirs into files/, preserving the original path
keep() { local p; for p in "$@"; do [[ -e "$p" ]] && cp -a --parents "$p" "$out/files/" 2>>"$err"; done; return 0; }
step() { say "== $1"; }
mkdir -p "$out/files"

if [[ $EUID -ne 0 ]]; then
  say "WARNING: not running as root. Other users' files, sudoers, some process details and logs will be missing."
fi

# Patterns. Paths any user can write, and command lines that fetch-and-run or open shells.
writable_re='^(/tmp/|/var/tmp/|/dev/shm/|/run/user/|/home/[^/]+/\.[^/]+/|/root/\.[^/]+/)'
susp_cmd_re='(curl|wget)[^|;]*\|[[:space:]]*(ba|z|da)?sh|base64[[:space:]]+(-d|--decode)[^|]*\|[[:space:]]*(ba|z)?sh|/dev/(tcp|udp)/|nc(at)?[[:space:]].*-[ec][[:space:]]|socat[[:space:]].*exec|python[0-9.]*[[:space:]]+-c[[:space:]].*socket|perl[[:space:]]+-e[[:space:]].*socket|mkfifo[[:space:]].*/tmp/|chmod[[:space:]]+\+x[[:space:]]+/(tmp|dev/shm|var/tmp)/'

# Package ownership, for whichever package manager this host has.
pkg_owner() {
  local f="$1"
  if have pacman; then pacman -Qoq -- "$f" 2>/dev/null | head -1
  elif have dpkg-query; then dpkg-query -S -- "$f" 2>/dev/null | head -1 | cut -d: -f1
  elif have rpm; then rpm -qf -- "$f" 2>/dev/null | grep -v 'not owned' | head -1
  fi
}

flags_for() { # flags_for PATH CMDLINE [check_owner]
  local p="$1" c="${2:-}" f=()
  [[ "$p" =~ $writable_re ]] && f+=("writable-path")
  [[ "$p" == *" (deleted)" ]] && f+=("deleted-exe")
  if [[ -n "$c" ]] && grep -qE -- "$susp_cmd_re" <<<"$c"; then f+=("suspicious-cmd"); fi
  if [[ "${3:-}" == owner && -f "$p" && -z "$(pkg_owner "$p")" ]]; then f+=("unowned"); fi
  local IFS=';'; echo "${f[*]}"
}

clean() { tr '\t\n\r' '   '; }

say "blue-team-kit triage.sh on $(hostname) as $(id -un) (uid=$EUID) -> $out"

# ---------------------------------------------------------------- system
step system
{
  echo "hostname: $(hostname)"
  echo "collected_utc: $(date -u -Iseconds)"
  echo "collected_local: $(date -Iseconds)"
  echo "collected_by: $(id)"
  echo "kernel: $(uname -a)"
  echo "uptime: $(uptime)"
  echo "boot: $(uptime -s 2>/dev/null)"
  echo "kernel_tainted: $(cat /proc/sys/kernel/tainted 2>/dev/null)"
  cat /etc/os-release 2>/dev/null
} >"$out/system.txt"
have timedatectl && run timedatectl timedatectl
run who who -a
run w w
if have last; then run last last -F -n 200; elif have wtmpdb; then run last wtmpdb last -n 200; fi
have lastb && run lastb lastb -F -n 200
have lastlog2 && run lastlog lastlog2
run mounts findmnt -l
run df df -hT

# ---------------------------------------------------------------- volatile
step processes
{
  printf 'pid\tppid\tuser\tstarted\texe\tsha256\tcwd\tcmdline\tflags\n'
  for d in /proc/[0-9]*; do
    pid=${d#/proc/}
    [[ -r "$d/stat" ]] || continue
    exe=$(readlink "$d/exe" 2>/dev/null) || exe=""
    [[ -z "$exe" ]] && continue   # kernel threads
    cmd=$(tr '\0' ' ' <"$d/cmdline" 2>/dev/null | clean)
    ppid=$(awk '/^PPid:/{print $2}' "$d/status" 2>/dev/null)
    user=$(stat -c %U "$d" 2>/dev/null)
    pstart=$(ps -o lstart= -p "$pid" 2>/dev/null | sed "s/^ *//")
    cwd=$(readlink "$d/cwd" 2>/dev/null)
    # /proc/<pid>/exe still reads a deleted binary, so the hash works even then.
    sha=$(sha256sum "$d/exe" 2>/dev/null | cut -d' ' -f1)
    pf=$(flags_for "$exe" "$cmd")
    [[ "$cwd" =~ $writable_re ]] && pf="${pf:+$pf;}cwd-writable"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$ppid" "$user" "$pstart" "$exe" "$sha" "$cwd" "$cmd" "$pf"
  done
} >"$out/processes.tsv" 2>>"$err"
say "processes: $(($(wc -l <"$out/processes.tsv") - 1)) rows, $(awk -F'\t' 'NR>1 && $9!=""' "$out/processes.tsv" | wc -l) flagged"
run ps-tree ps -eo pid,ppid,user,lstart,etime,args --forest

step network
run ss-listening ss -tulpn
run ss-established ss -tanp state established
run ss-all ss -anp
run ip-addr ip addr
run ip-route ip route
run ip-neigh ip neigh
have nft && run nft-ruleset nft list ruleset
have iptables && run iptables iptables-save
keep /etc/hosts /etc/resolv.conf /etc/nsswitch.conf

# ---------------------------------------------------------------- persistence
homes=()
while IFS=: read -r _ _ uid _ _ home shell; do
  [[ -d "$home" ]] || continue
  if [[ "$uid" -ge 1000 || "$uid" -eq 0 ]] && [[ "$shell" != */nologin && "$shell" != */false ]]; then homes+=("$home"); fi
done </etc/passwd

step accounts
keep /etc/passwd /etc/group
awk -F: '$3==0{print "uid0: "$1}' /etc/passwd >"$out/accounts-uid0.txt"
awk -F: '$7 !~ /(nologin|false)$/ {print $1"\t"$3"\t"$6"\t"$7}' /etc/passwd >"$out/accounts-with-shell.tsv"
keep /etc/sudoers /etc/sudoers.d
for h in "${homes[@]}"; do keep "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2" "$h/.ssh/config"; done
keep /etc/ssh/sshd_config /etc/ssh/sshd_config.d

step systemd
run systemd-unit-files systemctl list-unit-files --no-pager
run systemd-units systemctl list-units --all --no-pager
run systemd-timers systemctl list-timers --all --no-pager
unit_dirs=(/etc/systemd/system /etc/systemd/user /run/systemd/system /usr/local/lib/systemd)
for h in "${homes[@]}"; do unit_dirs+=("$h/.config/systemd/user" "$h/.local/share/systemd/user"); done
keep "${unit_dirs[@]}"
{
  printf 'unit_file\tdirective\tcommand\tpath\tflags\n'
  for dir in "${unit_dirs[@]}" /usr/lib/systemd/system /usr/lib/systemd/user; do
    [[ -d "$dir" ]] || continue
    grep -rHE '^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecReload)=' "$dir" 2>/dev/null |
    while IFS= read -r line; do
      file=${line%%:*}; rest=${line#*:}; key=${rest%%=*}; cmd=${rest#*=}
      bin=$(sed -E 's/^[-@:+!]+//; s/[[:space:]].*//' <<<"$cmd")
      owner_check=""
      [[ "$dir" == /etc/* || "$dir" == /home/* || "$dir" == /root/* || "$dir" == /run/* ]] && owner_check=owner
      printf '%s\t%s\t%s\t%s\t%s\n' "$file" "$key" "$(clean <<<"$cmd")" "$bin" "$(flags_for "$bin" "$cmd" $owner_check)"
    done
  done
} >"$out/systemd-exec.tsv" 2>>"$err"
say "systemd-exec: $(($(wc -l <"$out/systemd-exec.tsv") - 1)) rows, $(awk -F'\t' 'NR>1 && $5!=""' "$out/systemd-exec.tsv" | wc -l) flagged"

step cron-and-at
keep /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/anacrontab \
     /var/spool/cron /var/spool/at /var/spool/anacron

step shell-and-login
keep /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc /etc/environment /etc/zsh /etc/zshenv /etc/zshrc /etc/fish \
     /etc/xdg/autostart /etc/rc.local /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d
for h in "${homes[@]}"; do
  keep "$h/.bashrc" "$h/.bash_profile" "$h/.bash_login" "$h/.bash_logout" "$h/.profile" "$h/.zshrc" "$h/.zprofile" \
       "$h/.zshenv" "$h/.zlogin" "$h/.xprofile" "$h/.xinitrc" "$h/.config/fish/config.fish" "$h/.config/fish/conf.d" \
       "$h/.config/fish/functions" "$h/.config/autostart" "$h/.config/autostart-scripts" \
       "$h/.config/plasma-workspace/env" "$h/.config/plasma-workspace/shutdown" "$h/.config/environment.d"
done
if [[ -e /etc/ld.so.preload ]]; then say "NOTE: /etc/ld.so.preload exists. It is rarely legitimate: review files/etc/ld.so.preload"; fi
grep -rsHn 'LD_PRELOAD' /etc/environment /etc/profile /etc/profile.d "${homes[@]/%//.bashrc}" "${homes[@]/%//.profile}" >"$out/ld_preload-refs.txt" 2>/dev/null

step kernel-pam-udev-hooks
run lsmod lsmod
keep /etc/modules-load.d /etc/modprobe.d /etc/modules /etc/udev/rules.d /etc/pam.d
keep /etc/pacman.d/hooks /etc/apt/apt.conf.d /etc/dnf/plugins /etc/yum/pluginconf.d
{
  printf 'pam_module\towner\tflags\n'
  for m in /usr/lib/security/*.so /lib/security/*.so /usr/lib64/security/*.so /lib/*/security/*.so /usr/lib/*/security/*.so; do
    [[ -f "$m" ]] || continue
    o=$(pkg_owner "$m"); printf '%s\t%s\t%s\n' "$m" "$o" "$([[ -z "$o" ]] && echo unowned)"
  done
} >"$out/pam-modules.tsv" 2>>"$err"

# ---------------------------------------------------------------- files on disk
step suid-sgid
{
  printf 'path\tmode\towner_pkg\tmodified\tflags\n'
  find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | while IFS= read -r f; do
    o=$(pkg_owner "$f")
    printf '%s\t%s\t%s\t%s\t%s\n' "$f" "$(stat -c %A "$f")" "$o" "$(stat -c %y "$f" | cut -d. -f1)" \
      "$( { [[ -z "$o" ]] && echo -n unowned; [[ "$f" =~ $writable_re ]] && echo -n ';writable-path'; } | sed 's/^;//')"
  done
} >"$out/suid-sgid.tsv"
say "suid-sgid: $(($(wc -l <"$out/suid-sgid.tsv") - 1)) rows, $(awk -F'\t' 'NR>1 && $5!=""' "$out/suid-sgid.tsv" | wc -l) flagged"

step writable-locations
# Everything in the world-writable temp areas, plus executables and scripts in home
# folders changed in the last $days days. Batched (one find, one file, one sha256sum)
# so a home folder full of caches does not take forever.
wl="$out/.wl"; mkdir -p "$wl"; : >"$wl/sha"; : >"$wl/type"
{ find /tmp /var/tmp /dev/shm /run/user -xdev -type f -print0 2>/dev/null
  for h in "${homes[@]}"; do
    find "$h" -xdev -type f -mtime "-$days" \( -perm -u+x -o -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.elf' -o -name '*.so' \) \
      -not -path '*/node_modules/*' -not -path '*/.git/*' -print0 2>/dev/null
  done
} >"$wl/list"
xargs -0 -r stat --printf '%n\t%U\t%A\t%s\t%y\n' <"$wl/list" >"$wl/meta" 2>>"$err"
xargs -0 -r file -N -F $'\t' -- <"$wl/list" >"$wl/type" 2>>"$err"
awk -F'\t' '$4 < 104857600 { printf "%s%c", $1, 0 }' "$wl/meta" | xargs -0 -r sha256sum >"$wl/sha" 2>>"$err"
{
  printf 'path\towner\tmode\tsize\tmodified\ttype\tsha256\tflags\n'
  WRE="$writable_re" awk -F'\t' '
    BEGIN { wre = ENVIRON["WRE"] }
    FILENAME == ARGV[1] { i = index($0, "  "); sha[substr($0, i + 2)] = substr($0, 1, i - 1); next }
    FILENAME == ARGV[2] { i = index($0, "\t"); t = substr($0, i + 1); sub(/^ +/, "", t); typ[substr($0, 1, i - 1)] = substr(t, 1, 60); next }
    {
      p = $1; fl = ""
      if (p ~ wre) fl = "writable-path"
      if (typ[p] ~ /^ELF/ && p ~ /^\/(tmp|var\/tmp|dev\/shm)\//) fl = fl (fl == "" ? "" : ";") "elf-in-tmp"
      split($5, d, ".")
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p, $2, $3, $4, d[1], typ[p], sha[p], fl
    }' "$wl/sha" "$wl/type" "$wl/meta"
} >"$out/writable-files.tsv"
rm -rf "$wl"
say "writable-files: $(($(wc -l <"$out/writable-files.tsv") - 1)) rows, $(awk -F'\t' 'NR>1 && $8 ~ /elf-in-tmp/' "$out/writable-files.tsv" | wc -l) ELF binaries in temp folders"

step recently-changed-system-files
find /etc /usr/bin /usr/sbin /usr/lib/systemd /usr/local /opt -xdev -type f -mtime "-$days" \
  -printf '%TY-%Tm-%Td %TH:%TM\t%u\t%m\t%p\n' 2>/dev/null | sort -r >"$out/recently-changed-system-files.tsv"

if [[ $skip_integrity -eq 0 ]]; then
  step package-integrity
  if have pacman; then
    run pacman-foreign pacman -Qm          # AUR and other non-repo packages
    run pacman-Qkk pacman -Qkk
    have paccheck && run paccheck paccheck --sha256sum --quiet
    have pacreport && run pacreport-unowned pacreport --unowned-files
  elif have dpkg; then
    run dpkg-verify dpkg --verify
    have debsums && run debsums debsums -s
  elif have rpm; then
    run rpm-verify rpm -Va
  fi
fi

# ---------------------------------------------------------------- histories and logs
step histories
for h in "${homes[@]}"; do
  keep "$h/.bash_history" "$h/.zsh_history" "$h/.local/share/fish/fish_history" "$h/.python_history" \
       "$h/.mysql_history" "$h/.psql_history" "$h/.lesshst" "$h/.viminfo" "$h/.wget-hsts"
done

if [[ $skip_logs -eq 0 ]]; then
  step logs
  keep /var/log/auth.log /var/log/auth.log.1 /var/log/secure /var/log/syslog /var/log/messages /var/log/audit \
       /var/log/wtmp /var/log/btmp /var/log/lastlog /var/lib/wtmpdb /var/log/pacman.log /var/log/dpkg.log /var/log/apt/history.log \
       /var/log/dnf.log /var/log/sysmon
  if have journalctl; then
    journalctl --no-pager -o short-iso-precise --since "-${days} days" >"$out/journal.txt" 2>>"$err"
    journalctl --no-pager -o json --since "-${days} days" _COMM=sshd + _COMM=sudo + _COMM=su + SYSLOG_IDENTIFIER=systemd-logind \
      >"$out/journal-auth.jsonl" 2>>"$err"
  fi
fi

# ---------------------------------------------------------------- finish
say "collection finished in $(( $(date +%s) - started ))s"
(cd "$out" && find . -type f ! -name hashes.sha256 -print0 | xargs -0 sha256sum >hashes.sha256 2>>"$err")

if [[ $archive -eq 1 ]]; then
  tgz="$out.tar.gz"
  tar -czf "$tgz" -C "$(dirname "$out")" "$(basename "$out")" 2>>"$err"
  echo
  echo "Archive: $tgz"
  echo "SHA256:  $(sha256sum "$tgz" | cut -d' ' -f1)"
  echo "Record this hash in your case notes before moving the archive."
fi
echo
echo "Start with the flags column in: processes.tsv, systemd-exec.tsv, suid-sgid.tsv, writable-files.tsv, pam-modules.tsv"
echo "Then read: commands/pacman-Qkk.txt or dpkg-verify.txt, commands/ss-listening.txt, files/ (cron, shell init, autostart, authorized_keys)"
