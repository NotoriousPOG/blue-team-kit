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

It runs without root but warns that much will be missing: other users' homes, sudoers,
some `/proc` entries and protected logs.

Runtime on a desktop with a busy home folder: about 2 minutes without integrity checks
and 5 with them. A server is usually faster.

## Reading the results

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
7. Then run Zircolite over `files/var/log/audit/` if auditd was running (see [analysis](../../analysis/README.md)).

| Flag | Meaning |
|---|---|
| `writable-path` | In `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user` or a hidden folder in a home directory (`~/.something/`). Plenty of normal software runs from `~/.local` or `~/.config` (AppImages, Electron apps, uv/pipx), so this is a pointer, not a verdict. |
| `cwd-writable` | The process's working directory is one of those places |
| `deleted-exe` | The process runs from a binary that has since been deleted. This also happens to long-running programs after a package upgrade, so compare with the package log. |
| `unowned` | No installed package owns the file |
| `suspicious-cmd` | `curl`/`wget` piped to a shell, `base64 -d` piped to a shell, `/dev/tcp`, `nc -e`, socat exec, Python/Perl socket one-liners |
| `elf-in-tmp` | A compiled binary in `/tmp`, `/var/tmp` or `/dev/shm` |

## What it does not do

- No memory capture. Use AVML or LiME if you need memory.
- No full-disk or bodyfile timeline. For a deeper forensic collection, use
  [UAC](../../analysis/README.md#uac-linux-macos-bsd-esxi), which is included in `tools/`.
- No remediation.
