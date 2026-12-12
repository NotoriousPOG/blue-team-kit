# Linux: where malware lives

The same three rules as on Windows: **writable drop locations**, **persistence**, and
**records of what ran**. On Linux add a fourth: **the package manager knows what every
system file should look like.**

`triage/linux/triage.sh` checks every location on this page.

## Where malware gets dropped

`/tmp`, `/var/tmp`, `/dev/shm` (memory-backed, a favourite), `/run/user/<uid>`,
`~/.local/bin`, `~/.local/share`, `~/.cache`, `~/Downloads`, and any hidden folder such
as `~/.something/`. Web servers add their upload and webroot folders (`/var/www`, `/srv`).

## Persistence

| Location | Notes |
|---|---|
| `/etc/systemd/system/`, `/etc/systemd/user/`, `~/.config/systemd/user/` | Services and timers. Check `ExecStart` paths. Packages install into `/usr/lib/systemd/`, so anything in `/etc` or home deserves a look. |
| `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron/`, `/etc/anacrontab`, `/var/spool/at/` | Cron and at jobs |
| `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`, `~/.config/fish/` (`config.fish`, `conf.d/`, `functions/`), `/etc/profile.d/` | Runs on every shell start. Don't forget fish if it's anyone's shell. |
| `~/.config/autostart/`, `/etc/xdg/autostart/`, KDE `~/.config/autostart-scripts/`, `~/.config/plasma-workspace/env/` | Desktop login autostart |
| `/etc/ld.so.preload`, `LD_PRELOAD` in `/etc/environment` | Userland rootkits. `ld.so.preload` should almost never exist. |
| `~/.ssh/authorized_keys`, `/etc/ssh/sshd_config(.d)` | Backdoor access |
| `/etc/sudoers`, `/etc/sudoers.d/` | Privilege persistence |
| `/etc/pam.d/`, `/usr/lib/security/*.so` | PAM backdoors (password capture, master password) |
| `/etc/pacman.d/hooks/` (Arch), `/etc/apt/apt.conf.d/` (`APT::Update::Pre-Invoke`) | Root code execution on every package operation |
| `/etc/udev/rules.d/`, `/etc/modules-load.d/`, `lsmod` | Device-triggered execution; kernel rootkits |
| `/etc/rc.local`, `/etc/init.d/` | Legacy init, still honoured on some systems |

## Is it running right now?

```bash
ss -tulpn                                   # listening sockets and owners
ss -tp state established                    # outbound connections
sudo ls -l /proc/*/exe 2>/dev/null | grep '(deleted)'   # running from a deleted binary
cat /proc/sys/kernel/tainted                # non-zero: unsigned or out-of-tree module loaded
```

## Package integrity

| Distro | Command | Finds |
|---|---|---|
| Arch / CachyOS | `pacman -Qkk`, `paccheck --sha256sum` (pacutils) | Modified package files |
| | `pacreport --unowned-files` | Files no package owns in system paths |
| | `pacman -Qm` | AUR and other non-repo packages: read their PKGBUILDs |
| Debian / Ubuntu | `dpkg --verify`, `debsums -s` | Modified package files |
| RHEL / Fedora | `rpm -Va` | Modified files (size, mode, hash, owner) |

A changed binary in `/usr/bin`, `/usr/sbin` or `/usr/lib` is the strongest single signal.
Edited config files in `/etc` are normal.

## Records of what ran

| Source | Location |
|---|---|
| Journal | `journalctl` (`-u sshd`, `_COMM=sudo`, `--since`) |
| Auth logs | `/var/log/auth.log` (Debian), `/var/log/secure` (RHEL) |
| auditd | `/var/log/audit/audit.log` (`ausearch -m EXECVE`), analyse with Zircolite |
| Logins | `last`, `lastb`, `wtmpdb last` (newer distros) |
| Shell history | `~/.bash_history`, `~/.zsh_history`, `~/.local/share/fish/fish_history` |
| Package history | `/var/log/pacman.log`, `/var/log/dpkg.log`, `/var/log/apt/history.log`, `/var/log/dnf.log` |

## Tools in the distro repos

`rkhunter`, `unhide` (hidden processes and ports), `lynis` (hardening audit), `clamav`,
`yara`, `osquery`, `pacutils` (Arch). chkrootkit and AIDE are in the AUR on Arch. Install
them on machines **before** an incident, or run them from trusted media. Installing
packages on a compromised host changes the evidence.
