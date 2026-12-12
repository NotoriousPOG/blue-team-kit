# Playbook: suspected compromised endpoint

A vendor-neutral checklist. Adapt it to your organisation's incident response plan,
which takes precedence. If you have an EDR, start with its alert and process tree, and
use this kit for anything the EDR can't show you. Terms are explained in the
[glossary](glossary.md).

## 0. Before you touch the machine

- [ ] **Authorisation.** Confirm you're allowed to investigate this system, and who to
      notify (manager, IR lead, privacy or legal if personal or regulated data could be involved).
- [ ] **Open a case.** Record the ticket or ID, the reason for suspicion, the time (UTC), and
      who reported it. Every later step gets a timestamped note.
- [ ] **What does this machine do?** Before isolating it, check whether anything critical
      depends on it (production service, safety-critical or OT system, a shared workstation in use).
      Agree the containment approach with its owner if so.

## 1. Contain (if needed)

- [ ] Decide **isolate now** or **watch first**. Isolate when there's active harm: ransomware,
      exfiltration, an attacker working interactively. Watch first when you need to see the
      attacker's infrastructure and the risk is contained.
- [ ] Isolate through the network or EDR (host isolation, switch port, VLAN). **Don't power
      off**, because memory and running processes are evidence.
- [ ] If an account is involved, disable it or reset its credentials **after** collection,
      unless it is being actively abused.

## 2. Collect (read-only)

- [ ] Use a **network logon** (PowerShell remoting, SSH, EDR live response). Avoid RDP or
      console logons with privileged accounts on the suspect host.
- [ ] Run the triage script from read-only media, writing to external media or a share:
      - Windows: `triage\windows\Invoke-Triage.ps1 -OutputPath <external>` ([guide](../triage/windows/README.md))
      - Linux: `sudo triage/linux/triage.sh -o <external>` ([guide](../triage/linux/README.md))
- [ ] Record the archive's SHA-256 in the case notes.
- [ ] If memory matters (fileless malware, credential theft, injected code), capture it
      **before** anything else changes. Use WinPmem or Magnet RAM Capture on Windows, AVML or LiME on Linux.
- [ ] If it's confirmed or likely real, take a deeper collection: a Velociraptor offline
      collector (Windows, Linux) or UAC (Linux and other Unix-like systems). See
      [deeper collection](../analysis/README.md#deeper-collection-velociraptor-and-uac).

## 3. Analyse (on a clean machine)

Copy the archive off, check its SHA-256, and unpack it (see
[before you start](../analysis/README.md#before-you-start)).

- [ ] Triage **Flags** first. See [triage/windows](../triage/windows/README.md#reading-the-results)
      and [triage/linux](../triage/linux/README.md#reading-the-results).
- [ ] Event-log timeline: [Hayabusa](../analysis/README.md#hayabusa-timeline-and-detections-start-here)
      `dfir-timeline -m high` over `evtx/`, then `-m medium` around the times that matter.
- [ ] Linux: package-integrity output, `systemd-exec.tsv`, cron, shell init, `authorized_keys`,
      and [Zircolite](../analysis/README.md#linux-logs) if auditd was running.
- [ ] Loki-RS or YARA-X over the triage folder and any files you copied off
      ([what to scan](../analysis/README.md#files-on-disk-yara-x-and-loki-rs)).
- [ ] Build the story: **initial access → execution → persistence → what it did → when.**
      Note the earliest malicious timestamp you can prove.
- [ ] Extract indicators: hashes, file paths, domains, IPs, account names, task and service names.

## 4. Scope

- [ ] Search the whole estate for each indicator
      ([indicator searches](../hunts/README.md#indicator-searches) for your SIEM or EDR).
- [ ] Run the [behaviour hunts](../hunts/README.md#behaviour-hunts-using-the-packs) for the
      techniques you saw, across the same time window.
- [ ] Check what the affected accounts touched elsewhere (logons, VPN, email, cloud).
- [ ] Assume there is more than one machine until the searches show otherwise.

## 5. Eradicate and recover

- [ ] Remove persistence and malware, or (better) re-image from a known-good build.
- [ ] Reset credentials used on the host, including service accounts and cached admin accounts.
- [ ] Patch or close the initial access path.
- [ ] Watch the host and indicators closely for at least two weeks after recovery.

## 6. Close out

- [ ] Write up the timeline, root cause, scope, actions and lessons learned.
- [ ] Turn what you learned into a detection (a Sigma rule, so every tool in this kit can use it).
- [ ] Hand any regulatory or notification questions to the right owner (privacy, legal,
      compliance). Breach-notification clocks can start at discovery.

## Evidence handling

- Keep the original archive untouched. Work on copies.
- Store archives encrypted. Triage output can contain personal data, credentials in
  command lines and shell history, and business data.
- Note who had custody of the evidence and when, if the case might go to HR, legal or law enforcement.
