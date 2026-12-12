# Playbook: suspected compromised endpoint

A vendor-neutral checklist. Adapt it to your organisation's incident response plan,
which takes precedence. If you have an EDR, start with its alert and process tree, and
use this kit for anything the EDR can't show you.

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
      - Windows: `Invoke-Triage.ps1 -OutputPath <external>`
      - Linux: `sudo triage.sh -o <external>`
- [ ] Record the archive's SHA-256 in the case notes.
- [ ] If memory matters (fileless malware, credential theft, injected code), capture it
      **before** anything else changes. Use WinPmem or Magnet RAM Capture on Windows, AVML or LiME on Linux.
- [ ] If it's confirmed or likely real, take a deeper collection: a Velociraptor offline
      collector (Windows) or UAC (Linux).

## 3. Analyse (on a clean machine)

- [ ] Triage **Flags** first. See [triage/windows](../triage/windows/README.md#reading-the-results)
      and [triage/linux](../triage/linux/README.md#reading-the-results).
- [ ] Event-log timeline: Hayabusa `dfir-timeline -m high` over `evtx/`.
- [ ] Linux: package-integrity output, `systemd-exec.tsv`, cron, shell init, `authorized_keys`.
- [ ] YARA (YARA-X with YARA Forge) over suspicious files.
- [ ] Build the story: **initial access → execution → persistence → what it did → when.**
      Note the earliest malicious timestamp you can prove.
- [ ] Extract indicators: hashes, file paths, domains, IPs, account names, task and service names.

## 4. Scope

- [ ] Search the whole estate for each indicator (SIEM or EDR; [hunts/](../hunts/README.md)).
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
