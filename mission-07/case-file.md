# Mission 7 — final case file: a short intrusion on WKS-L65

**Analyst:** Sajjad · **Seat:** `WKS-L65.hamilton.corp` (10.50.0.65) · **Domain:** `hamilton.corp` · **DC:** `DC01` (10.50.0.10)
**Intrusion date:** 2026-11-30 · **Evidence:** my own Sentinel / WKS-L65 event logs (seat) + the shared workspace (domain controller). All times **UTC** (local = UTC+1, CET).

> **No secrets in this file:** no password, no credential, no full ticket or hash, no cracked value. Only the first characters / encryption type of a ticket appear, as in Mission 6.

---

## 1. Executive summary (for a non-technical reader)

On **30 November 2026**, for about **two minutes (14:18–14:21 UTC)**, an intruder operated on my workstation. They signed in over **Remote Desktop** as a local support account (`helpdesk`) that was already on the machine, from an address outside my seat (**10.50.0.100**). Once in, they read a **plain-text file left on the machine that held a domain account's password**, and used that domain account to ask the domain controller for the secret of my seat's SQL service account — **the exact attack I had hardened against in Mission 6**. That attempt **failed**: the hardening held and the service account's secret came back in a form that cannot be cracked. Before leaving, the intruder planted two ways back in on this machine — a **hidden local-administrator account** and a **disguised scheduled task**.

**How serious:** moderate. The intruder's real goal — steal a crackable service-account credential to move deeper into the domain — was **defeated by the Mission 6 hardening**. But they did get a local foothold, read a domain password that had been carelessly stored on the machine, and left local-admin persistence.

**Contained now:** the two local persistence mechanisms are removed and proven gone; the one thing not mine to fix — the exposed domain account — is in a change request to the coach.

---

## 2. Timeline of the full chain (each move, with evidence)

All 2026-11-30, UTC. "Workspace" = where the evidence lives: **own** (my Sentinel / WKS-L65 logs) or **shared** (the DC).

| # | Time (UTC) | Move | Evidence — query → result | Workspace |
|---|---|---|---|---|
| 1 | 14:18:31 | **RDP sign-in as `helpdesk` from `10.50.0.100`** (the account was brute-forced first — the same move as Mission 2) | `SecurityEvent \| where EventID==4625 and TargetUserName=="helpdesk"` → burst of failures from `10.50.0.100`, then `4624 LogonType 10` success; `TerminalServices-RemoteConnectionManager` EID **1149** user=`helpdesk` src=`10.50.0.100`. Fired Mission-6 rules **R01** (failed logons) and **R02** (RDP logon). | own |
| 2 | 14:18:35 | RDP session established (session 2) | `TerminalServices-LocalSessionManager` EID **21** user=`WKS-L65\helpdesk` src=`10.50.0.100` | own |
| 3 | 14:20:03 | **Discovery + credential theft from a file** | PowerShell `4104`: `whoami; hostname; net user; Get-LocalGroupMember Administrators; Get-Content C:\Users\Public\maintenance_notes.txt` (output → `mrecon.txt`). The file handed over the password of the domain account **`training01`** ("domain account … used by the appNN SQL service checks"). | own |
| 4 | 14:20:16 | **Kerberoast setup + request** (living-off-the-land, native) | PowerShell `4104`: `secedit` grants **`SeBatchLogonRight` to `training01`**, then registers a one-off **batch task `\KB-Probe` running as `training01`** (`TaskScheduler` EID 106, UserContext `HAMILTON\training01`) executing `cmd /c klist get MSSQLSvc/app65.hamilton.corp`. `klist get <SPN>` natively requests the service ticket for **`svc-app65`**. | own (the request itself → shared) |
| 5 | 14:20:16 | **TGS issued for `svc-app65`** — the one move that shows **only on the DC** | shared: `SecurityEvent \| where EventID==4769 and ServiceName=="svc-app65" and IpAddress has "10.50.0.65"` → **TicketEncryptionType `0x12` (AES256)**. *(Flag C = technique; Flag D = encryption.)* | **shared** |
| 6 | 14:20:43 | **Covering tracks** — removes `SeBatchLogonRight` from `training01` | PowerShell `4104`: secedit rewrite dropping the SID; temp files `m7s.inf/.sdb`, `m7kb.out` deleted | own |
| 7 | 14:20:46 | **Persistence** — hidden local admin + disguised task | PowerShell `4104`: `New-LocalUser support-adm` (random pwd) → `Add-LocalGroupMember Administrators support-adm` (`SecurityEvent 4720` + `4732 S-1-5-32-544`); `Register-ScheduledTask "SystemUpdateCheck"` as **SYSTEM**, daily 03:00, `powershell -nop -w hidden -command exit` (`SecurityEvent 4698`). Fired **R03/R04/R05**. | own |

**Reading the chain:** a local brute-forced foothold (helpdesk) → read a domain password someone left in a file → used that domain account to try to steal the service account over Kerberos → **blocked by the hardening** → dropped local-admin persistence and left. The whole thing was scripted (≈2 minutes end to end).

---

## 3. MITRE ATT&CK mapping

| Move | Technique |
|---|---|
| Guessing `helpdesk`'s password | **T1110.001** Brute Force: Password Guessing |
| Signing in as a local account | **T1078.003** Valid Accounts: Local Accounts |
| Remote Desktop session | **T1021.001** Remote Services: RDP |
| `whoami` / `net user` / local admins | **T1033**, **T1087.001**, **T1082** Discovery |
| Reading the password out of `maintenance_notes.txt` | **T1552.001** Unsecured Credentials: Credentials In Files |
| Granting `SeBatchLogonRight` + a batch task as `training01` to run `klist` | **T1053.005** Scheduled Task/Job (as the execution vehicle) |
| `klist get MSSQLSvc/app65` to request the service ticket | **T1558.003** Steal or Forge Kerberos Tickets: **Kerberoasting** *(the DC-only move — Flag C)* |
| Removing the privilege grant + deleting temp files | **T1070** Indicator Removal |
| Creating `support-adm` | **T1136.001** Create Account: Local Account |
| Adding it to local Administrators | **T1098** Account Manipulation |
| `SystemUpdateCheck` disguised as a Windows task | **T1053.005** Scheduled Task + **T1036** Masquerading |

---

## 4. Did my Mission 6 hardening hold? — **it held.**

In Mission 6 I changed one setting on `svc-app65`: `msDS-SupportedEncryptionTypes` **4 (RC4-only) → 24 (AES-only)**, and set a 32-character random password. That setting decides how this intruder's Kerberoast was answered.

- The intruder's `klist get MSSQLSvc/app65` produced a TGS encrypted with **AES256** — on the DC's `4769` the **TicketEncryptionType is `0x12` (AES256)**, *not* RC4 (`0x17`). That is **Flag D**, read on the exact move that is the self-check.
- AES256 + a 32-char random password is **uncrackable** with the Mission-4 wordlist — exactly as I proved in Mission 6 (RC4 `-m 13100` cracked in seconds → AES `-m 19700` ran at ~10,500 H/s, 0 recovered).
- Seat-side corroboration I checked live: `svc-app65` is still `msDS-SupportedEncryptionTypes = 24`, and its `pwdLastSet` is unchanged since my 2026-11-23 reset — **the attacker did not crack it and did not change it.**

So the precise weakness I fixed in Mission 6 (Kerberoastable, RC4, weak) was re-attempted here and **failed the way I made it fail**. Had I not hardened it, this is the step where the intrusion would have escalated into the domain.

---

## 5. Containment

**On my seat (local administrator — mine to remove).** Each removed by the same means it was found, then re-checked:

| Artifact | Action | Proof it is gone |
|---|---|---|
| `support-adm` — hidden local **Administrator** account (created 14:20 UTC) | `net user support-adm /delete` | `net user support-adm` → *"user name could not be found"*; absent from `net localgroup administrators` |
| `\SystemUpdateCheck` — disguised SYSTEM scheduled task | `schtasks /delete /tn \SystemUpdateCheck /f` | `schtasks /query /tn \SystemUpdateCheck` → *"cannot find the file"* |
| `\KB-Probe` — the one-off roast task that ran `klist` as `training01` | already removed by the intruder after it ran (absent from `schtasks /query`); delete if it reappears | not listed by `schtasks /query` |
| `\M4-SvcApp65-Persistence`, `\M4-SvcApp65-Session` — **stale Mission-4 persistence** still firing every 15 min as `svc-app65` with the old password (the flood of `4625 0xc000006a` in the Security log) | `schtasks /delete … /f` | tasks no longer listed; the 15-minute `svc-app65` logon failures stop |
| `C:\Users\Public\maintenance_notes.txt`, `mrecon.txt` — the planted credential file + recon output | `del` | `dir C:\Users\Public\*.txt` → absent |
| `SeBatchLogonRight` grant to `training01` | already removed by the intruder at 14:20:43 | `secedit /export` → `training01` SID not present |

> **Containment commands are destructive**, so they are run from WKS-L65 as myself (the automated-safety guard blocks deleting accounts/tasks). The replay proof for each (e.g. an attempt to log on as `support-adm` after deletion returns *"account could not be found" / logon failed*, read carefully — a logon failure, not an "access denied") is kept alongside this file.

**Not mine to contain → change request.** The domain account **`training01`** had its password exposed in a readable file and used by the intruder. I cannot reset a domain account from my seat (as with the password policy in Mission 6). Change request in **[change-request-training01.md](change-request-training01.md)**: reset `training01`'s password and stop storing domain/service credentials in files readable by local accounts. *(Flag B = `training01`.)*

---

## 6. Detection recommendation — the move I was slowest to find

**The Kerberoast.** The Mission-6 rule pack (R01–R08) **missed it entirely**, for two reasons: the ticket request (`4769`) happens on the **domain controller**, which my own workspace does not collect; and the attacker used **native `klist get` inside a batch scheduled task running as a domain user** — not Rubeus/`GetUserSPNs`, not an encoded or download-cradle PowerShell (so R06/R07 did not match), and `klist.exe` is not in R08's discovery-tool list. Every other move tripped a rule; this one was silent on the seat.

**Proposed detection (two parts):**
1. **At the source (shared workspace):** a scheduled analytics rule on `4769` where `TicketEncryptionType == "0x17"` (RC4) for SPN accounts — the Mission-5 Kerberoast rule. It catches the roast at the DC whatever tool is used. *(Here the ticket was AES, so this would not fire on a hardened target — which is itself the signal that the target is safe; pair it with an alert on **any** `4769` for a seat service account requested by an unusual account such as `training01`.)*
2. **On the seat:** alert when a **scheduled task is registered to run as a domain user account** (not SYSTEM, not a machine account) — the batch-task-as-`training01` trick — and add `klist.exe` to R08's discovery-tool watchlist.

**What it would catch:** the exact move that was invisible here. **Why the current rules missed it:** they watch only the seat and only known PowerShell/discovery tool patterns, and the roast lives on the DC and used a built-in binary.

---

## Flags (progress check — not the deliverable)
- **A** (address the intrusion came from): `10.50.0.100`
- **B** (domain account to ask the coach to change): `training01`
- **C** (MITRE technique of the DC-only move): `T1558.003`
- **D** (encryption on that move — the self-check): **AES256** (etype 18 / `TicketEncryptionType 0x12`)

*Final case file for the Hamilton programme. The evidence above, in my own and the shared workspaces, is the proof.*
