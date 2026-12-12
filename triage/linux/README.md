# Linux live triage: `triage.sh`

A read-only bash script for Arch/CachyOS, Debian/Ubuntu and RHEL/Fedora. It needs only
tools that are on almost every system (coreutils, findutils, procps, iproute2, `file`),
so nothing is installed on the suspect host.

## What it collects

| Output | Contents |
|---|---|
| `system.txt` | Host, kernel, OS release, boot time, kernel taint flag, collection time (local and UTC) |
| `commands/` | `who`, `w`, `last`/`lastb`, mounts, `ss` (listening, established, all), routes, neighbours, nftables/iptables rules, `lsmod`, systemd units and timers, process tree, package-integrity results |
| `processes.tsv` | Every process: exe path, **SHA-256 of the running binary** (it works even if the file was deleted), cwd, command line |
| `systemd-exec.tsv` | Every `ExecStart`-style line in system and user unit files, with flags |
| `suid-sgid.tsv` | SUID/SGID binaries and the package that owns each one |
| `pam-modules.tsv` | PAM modules and their owning package. An unowned PAM module is a classic backdoor. |
| `writable-files.tsv` | Everything in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`, plus executables and scripts in home folders changed in the last *N* days |
| `recently-changed-system-files.tsv` | Files changed in `/etc`, `/usr/bin`, `/usr/sbin`, `/usr/lib/systemd`, `/usr/local`, `/opt` in the last *N* days |
| `accounts-*.txt/tsv` | UID-0 accounts and accounts with a login shell |
| `files/` | Copies of cron and at jobs, systemd unit files, shell init files (bash, zsh, **fish**), XDG/KDE autostart, `ld.so.preload`, sudoers, `authorized_keys`, sshd config, PAM, udev, modprobe, **pacman hooks** and apt hooks, shell histories, auth/audit/package logs |
| `journal.txt`, `journal-auth.jsonl` | The journal for the last *N* days, and the sshd/sudo/su/logind entries as JSON |
| `hashes.sha256`, `collection.log`, `errors.log` | SHA-256 of every output file; what ran; what couldn't be read |

## Running it

```bash
sudo ./triage.sh                               # output: ./triage-<host>-<timestamp>[.tar.gz]
sudo ./triage.sh -o /mnt/usb/INC1234           # write to external media
sudo ./triage.sh -d 7 --skip-integrity         # last 7 days only, skip package verification
```

Remotely, without copying files onto the host first:

```bash
ssh admin@host 'sudo bash -s -- -o /var/tmp/INC1234' < triage.sh
scp admin@host:/var/tmp/INC1234.tar.gz ./cases/
```

| Option | Effect |
|---|---|
| `-o DIR` | Output folder |
| `-d DAYS` | Window for the home-folder sweep, recently changed system files and journal export (default 30) |
| `--skip-integrity` | Skip `pacman -Qkk`/`paccheck`/`pacreport`, `dpkg --verify`/`debsums` or `rpm -Va`. These take 1 to 5 minutes. |
| `--skip-logs` | Don't copy logs or export the journal |
| `--no-archive` | Leave the folder; don't create a `.tar.gz` |

### What you get

With `-o /mnt/usb/INC1234`, the script writes the folder `/mnt/usb/INC1234/` and then
`/mnt/usb/INC1234.tar.gz`, and prints the archive's SHA-256. Without `-o`, both go in
the current folder as `triage-<host>-<timestamp>`. The archive contains the folder, so
it unpacks to a folder of the same name:

```bash
mkdir -p ~/cases && tar -xzf INC1234.tar.gz -C ~/cases      # gives ~/cases/INC1234/
```

It runs without root but warns that much will be missing: other users' homes, sudoers,
some `/proc` entries and protected logs.

Runtime on a desktop with a busy home folder: about 2 minutes without integrity checks
and 5 with them. A server is usually faster.

## Reading the results

Do this on your analysis workstation, against the unpacked copy. The `.tsv` files are
tab-separated and open in LibreOffice or Excel. On the command line,
`column -t -s $'\t' processes.tsv | less -S` lines them up. In `processes`,
`systemd-exec`, `suid-sgid`, `pam-modules` and `writable-files`, the last column is
`flags`. The other files, `commands/` and `files/` are raw output and copies, with no
flags.

Work through them in this order:

1. **`commands/pacman-Qkk.txt`** (Arch), **`dpkg-verify.txt`** (Debian) or **`rpm-verify.txt`** (RHEL).
   A changed checksum on a binary in `/usr/bin` or `/usr/lib` is the strongest single
   signal of tampering. Edited config files in `/etc` are normal noise.
2. **`processes.tsv`**: rows with `deleted-exe`, or an exe in `/tmp` or `/dev/shm`. Check
   the hash on VirusTotal.
3. **`systemd-exec.tsv`**, then `files/` (cron, shell init, autostart, `authorized_keys`,
   `ld.so.preload`, pacman hooks). This is where persistence lives.
4. **`suid-sgid.tsv`** and **`pam-modules.tsv`**: anything `unowned`.
5. **`writable-files.tsv`**: `elf-in-tmp` rows first.
6. **`commands/pacman-foreign.txt`** on Arch: AUR and other non-repo packages. Malicious
   AUR packages have shipped RATs. Check that each package is one you expect.
7. Then run Zircolite over `files/var/log/audit/` if auditd was running (see [analysis](../../analysis/README.md#linux-logs)).

[Where Linux malware lives](../../docs/linux-locations.md) explains each persistence
location, and the [glossary](../../docs/glossary.md) covers terms such as SUID, PAM and
`ld.so.preload`.

| Flag | Meaning |
|---|---|
| `writable-path` | In `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user` or a hidden folder in a home directory (`~/.something/`). Plenty of normal software runs from `~/.local` or `~/.config` (AppImages, Electron apps, uv/pipx), so this is a pointer, not a verdict. |
| `cwd-writable` | The process's working directory is one of those places |
| `deleted-exe` | The process runs from a binary that has since been deleted. This also happens to long-running programs after a package upgrade, so compare with the package log. |
| `unowned` | No installed package owns the file |
| `suspicious-cmd` | `curl`/`wget` piped to a shell, `base64 -d` piped to a shell, `/dev/tcp`, `nc -e`, socat exec, Python/Perl socket one-liners |
| `elf-in-tmp` | A compiled binary in `/tmp`, `/var/tmp` or `/dev/shm` |

### Worked examples

| Row (abridged) | Verdict |
|---|---|
| `processes.tsv`: exe `/usr/lib/firefox/firefox`, flags `deleted-exe`, started 9 days ago | Probably benign. Firefox was upgraded while running. Confirm with the package log (`files/var/log/pacman.log`, `dpkg.log` or `dnf.log`). |
| `processes.tsv`: exe `/dev/shm/.x/kworker (deleted)`, user `www-data`, flags `writable-path;deleted-exe` | Malicious until proven otherwise. A fake kernel-thread name, running from memory-backed temp space, by the web server account, and deleted after starting. |
| `systemd-exec.tsv`: `~/.config/systemd/user/syncthing.service` → `/usr/bin/syncthing`, no flags | Normal user service. |
| `systemd-exec.tsv`: `/etc/systemd/system/dbus-org.service` → `/bin/bash -c 'curl -s http://… \| sh'`, flags `suspicious-cmd` | Malicious. A system service that downloads and runs a script, named to look like a system component. |
| `writable-files.tsv`: `/tmp/.ICE-unix/…`, type `socket`, flags `writable-path` | Normal desktop session file. |
| `writable-files.tsv`: `/tmp/.font-unix/b`, type `ELF 64-bit LSB executable`, flags `writable-path;elf-in-tmp` | Investigate. A compiled binary hidden in a dot-folder in `/tmp`. Check its `sha256` on VirusTotal and copy it off for [YARA-X](../../analysis/README.md#files-on-disk-yara-x-and-loki-rs). |
| `pam-modules.tsv`: `/usr/lib/security/pam_unix2.so`, owner `unowned` | Serious. A PAM module no package installed can capture or bypass passwords. |

## What it does not do

- No memory capture. Use AVML or LiME if you need memory.
- No full-disk or bodyfile timeline. For a deeper forensic collection, use
  [UAC](../../analysis/README.md#uac-unix-like-artifacts-collector), which is included in `tools/`.
- No remediation.
