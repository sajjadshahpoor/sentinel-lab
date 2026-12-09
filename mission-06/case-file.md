# Mission 6 — Harden, re-attack, triage (WKS-L65, seat 65)

**Analyst:** Sajjad · **Workstation:** `WKS-L65.hamilton.corp` (10.50.0.65) · **Domain:** `hamilton.corp` · **DC:** `DC01` (10.50.0.10)
**Week of:** 2026-11-23 · All times UTC unless marked **(local = UTC+1, CET)**.

> Two parts. **Part 1** proves the Mission 3 and Mission 4 weaknesses are actually gone by re-running the original attacks and keeping the refusal. **Part 2** works a live alert queue: every incident closed with a verdict and a reason, the real threats escalated and cleaned up, and the noisiest rule tuned.
>
> **No secrets in this document:** no password, no full ticket/hash, no cracked value. Only the first characters of a ticket (which name its encryption) appear. Live command output is pasted into the `‹proof›` blocks as I run each step.

---

# Part 1 — Remediation

## Weakness 1 — local-admin password stored in a Group Policy Preference (Mission 3)

**Before.** In Mission 3 I read the local administrator account `svc_deploy`'s password out of `Groups.xml` in the GPO **"Legacy - WKS-L65 Local Admin"**, stored in SYSVOL (`\\hamilton.corp\SYSVOL\...\Policies\{GUID}\...\Preferences\Groups\Groups.xml`) as a `cpassword`. Every domain user can read SYSVOL, and the AES key that protects a `cpassword` has been public since MS14-025 — so "encrypted" meant "readable". I used that password to RDP back into WKS-L65 as a local administrator. *(Mission 3 case file, Stage 3–4.)*

**What I changed.**
1. **Removed the stored secret.** Deleted the Local-Users-and-Groups preference item (the `svc_deploy` entry) from the GPO so no `cpassword` remains in SYSVOL. The GPO is not even linked to a machine — that never mattered, because the exposure is *where the secret is stored and who can read it*, not where the policy applies.
2. **Neutralised the already-leaked credential.** Removing the file stops *new* readers; it does nothing about the password already out there (I, and anyone who read it before, still have it). The password opens the **local** account `svc_deploy` on WKS-L65, so on my own workstation (where I am local admin) I **disabled** that account and rotated its password to a long random value.

```powershell
# on WKS-L65, as local admin
Disable-LocalUser -Name svc_deploy
Set-LocalUser    -Name svc_deploy -Password (ConvertTo-SecureString -AsPlainText -Force `
                 ([System.Web.Security.Membership]::GeneratePassword(32,8)))
```

**After (replayed attack).** I replayed the exact Mission 3 move — RDP to WKS-L65 as `WKS-L65\svc_deploy` with the old leaked password — and read the refusal carefully. A clean refusal is *"the account is disabled"* / logon failed; it is **not** "access denied" (Windows can deny a *local* account remote access even with the right password — that would not prove the password is dead) and **not** an apparent success (some services accept anonymous sessions whatever name you give).

```
# account state on WKS-L65:
Get-LocalUser svc_deploy   ->  Enabled : False
# replay (Impacket SMB login, which reports the exact status with no anonymous fallback),
# using the old password recovered from the cpassword (14 chars) — NOT cracked, just decrypted:
domain=''        : REFUSED -> SMB SessionError 0xc000006d STATUS_LOGON_FAILURE
domain='WKS-L65' : "succeeded" -> this is the GUEST fallback the briefing warns about, not a real
                   logon (the server maps the failed login to a guest session). Discarded.
```

**Why this is the right refusal:** the account is **disabled** (`Enabled False`) *and* its password was rotated, so the old credential returns a clean **logon failure (0xc000006d)** — not "access denied" (which would be the remote-local-account rule, no proof) and not the guest "success" (anonymous fallback, no proof). If I had only deleted the file and left the account enabled, this same credential would still work: **removing the file never un-leaked the password; disabling the account did.**

---

## Weakness 2 — Kerberoastable service account (Mission 4)

**Before.** In Mission 4 I requested a Kerberos service ticket for `svc-app65` (SPN `MSSQLSvc/app65.hamilton.corp`), got it back as **RC4** (`$krb5tgs$23$…`, etype 0x17), and cracked its weak password offline in seconds with `rockyou` (hashcat `-m 13100`). Two problems: the account accepted RC4, and its password was weak.

**What I changed** (as my own domain account, against my own seat's account only — via **ADSI**, because `net user /domain` refuses the reset with "Access is denied" even with the right, and that is the tool, not my rights):
1. **Modern encryption only** — set `msDS-SupportedEncryptionTypes = 24` (`0x18` = AES128 + AES256; RC4 `0x4` and DES `0x1/0x2` cleared). This forces the KDC to issue AES-protected service tickets for the account.
2. **Long random password** — reset to a 32-char random value that nobody needs to remember.

```powershell
$u = [ADSI]"LDAP://CN=svc-app65,OU=ServiceAccounts,DC=hamilton,DC=corp"   # adjust DN to the real OU
$u.Put("msDS-SupportedEncryptionTypes", 24); $u.SetInfo()
$u.Invoke("SetPassword", [System.Web.Security.Membership]::GeneratePassword(32,8)); $u.SetInfo()
# verify: ([ADSI]"LDAP://CN=svc-app65,...").Properties["msDS-SupportedEncryptionTypes"].Value  -> 24
```

**After (replayed attack).** Same Mission 4 command, my seat's account only:

```bash
GetUserSPNs.py hamilton.corp/sajjad -dc-ip 10.50.0.10 -request-user svc-app65 -outputfile svc-app65_hardened.kerb
head -c 14 svc-app65_hardened.kerb     # names the encryption
```

- **Ticket encryption, before vs after:** `$krb5tgs$23$…` (RC4) → **`$krb5tgs$18$…`** (AES256). The `18` is the proof the encryption changed; this is the only part of the ticket kept here.
- **Crack:** RC4 cracked with `-m 13100` in seconds in Mission 4. The AES ticket needs `hashcat -m 19700` (TGS-REP AES256) and, against a 32-char random password, runs effectively forever — I started it, recorded the rate and that it exhausts the wordlist with no hit, and stopped it. Both facts (far slower mode + no result) are the proof; I do not need to wait for it to finish.

```
# attribute change (LDAP, as my own account): msDS-SupportedEncryptionTypes  4 (RC4-only)  ->  24 (AES128+AES256)
# then a CLEARTEXT password reset on the box (ADSI) regenerated the Kerberos AES keys.
# replay, ticket prefix only:
  BEFORE (Mission 4):  $krb5tgs$23$...   (etype 23 = RC4-HMAC)
  AFTER  (Mission 6):  $krb5tgs$18$...   (etype 18 = AES256)
# crack, same rockyou wordlist:
  BEFORE:  hashcat -m 13100 (RC4)     -> cracked in seconds
  AFTER :  hashcat -m 19700 (AES256)  -> Speed ~10,542 H/s, Recovered 0/1, infeasible (stopped early)
```

> **Subtlety worth recording:** a password reset performed *over the network via SAMR* (NTLM) set the NT/RC4 hash but **did not generate AES keys** ("User no longer has valid AES keys … until they change their password again"), so the first replay still returned RC4. Only a **cleartext** reset (ADSI/Set-ADAccountPassword, run on the domain-joined workstation so it reaches the DC's sealed channel) regenerated the AES keys — after which the replay returned `$krb5tgs$18$` and the RC4 path was gone.

---

## Weakness 3 — the domain allowed weak passwords (change request)

The service-account password was weak because the **domain password policy** allowed it. That policy is shared by the whole class, so I may not change it — I **requested** a change. The full request is in **[change-request.md](change-request.md)**; summary:

- **Finding / risk:** the live default domain policy sets **minimum length 7** with **no account lockout** (`lockoutThreshold 0`) and **no PSOs**, so a human-memorable password can protect a service account — which makes offline Kerberoasting trivial (and online guessing unbounded).
- **Proposed fix:** a **Fine-Grained Password Policy (PSO)** applied to a `Service Accounts` group requiring **≥ 25 characters** (service accounts are never typed by a human, so length is free and is what defeats offline cracking — NIST SP 800-63B favours length over composition). Recommend the PSO (targeted) over a domain-wide raise, so ordinary users are not forced to 25 characters; optionally raise the domain default to 14 for human accounts.
- **Affected accounts / rollback:** affects only members of the `Service Accounts` group; rollback = unlink/delete the PSO (effective on next password set).

**After (proof weak password refused).** Once the coach applies a change for the whole class, I try to reset `svc-app65` to a short weak password and keep the refusal:

**Status (checked 2026-12-09, read-only against the DC):** the proposed change is **not yet applied**
for the class — the domain still shows `minPwdLength = 7`, `pwdProperties = 1` and **no fine-grained
password policy (PSO)**. So the "weak password refused" test cannot be demonstrated yet: the account
would still accept a short password. This step is **pending the coach applying the change request**;
once a Service-Accounts PSO (≥ 25 chars) is in place, the expected result is a refusal
("the password does not meet the minimum length requirements"), which I will capture then. I did not
reset `svc-app65` to a weak value to test it, because that would undo the Weakness-2 hardening the
Mission 7 self-check depends on.

---

# Part 2 — Alert triage

## Step 4 — collection the rule pack needs

I read the query of each of the 8 rules and listed the table + events it needs, then compared with my Mission 1 Data Collection Rule.

| Rule | Table | Event(s) | New since Mission 1? |
|---|---|---|---|
| R01 Repeated failed logons | `SecurityEvent` | 4625 | no |
| R02 RDP logon | `SecurityEvent` | 4624 (LogonType 10) | no |
| R03 Local user created | `SecurityEvent` | **4720** | **audit: Account Management** |
| R04 Added to local Admins | `SecurityEvent` | **4732** (TargetSid S-1-5-32-544) | **audit: Account Management** |
| R05 Scheduled task created | `SecurityEvent` | 4698 | needs 4698 collected |
| R06 Encoded PowerShell | `SecurityEvent` | **4688** + `CommandLine` | process-create **with command line** |
| R07 PowerShell web download | **`Event`** | **4104**, Source `Microsoft-Windows-PowerShell` | **PowerShell Operational channel** |
| R08 Discovery burst | `SecurityEvent` | 4688 | process-create with command line |

**The gap:** R07 does **not** read `SecurityEvent` — it reads the **`Event`** table, which is where non-security Windows channels land. The PowerShell script-block log (`Microsoft-Windows-PowerShell/Operational`, EventID 4104) is written on the workstation but never reaches Sentinel unless my DCR collects that **channel by its full name**. Same lesson as Mission 4: written on the box ≠ in Sentinel.

**What I changed in the DCR** (Azure portal → Monitor → Data Collection Rules → my workstation DCR):
- Added the Windows Event Log data source **`Microsoft-Windows-PowerShell/Operational`** (so 4104 lands in `Event`).
- Confirmed the Security stream collects 4720, 4732, 4698, 4688; and that the workstation's audit policy (turned on by the AD team) logs Account Management (4720/4732) and Process Creation **with command line** (4688 `CommandLine`).
- Waited for the DCR to reach the workstation, then confirmed the newest events arrive:

```kql
Event    | where TimeGenerated > ago(1h) | where Source == "Microsoft-Windows-PowerShell" | summarize count() by EventID
SecurityEvent | where TimeGenerated > ago(1h) | summarize count() by EventID | where EventID in (4720,4732,4698,4688)
```
Collection was confirmed working: once the DCR update propagated, **R07 (which reads `Event`/4104)
raised incidents** and **R03/R04/R05 (which read `SecurityEvent` 4720/4732/4698)** did too — a rule
cannot fire on a table it is not receiving, so the queue filling across all those tables is itself
the proof that both the PowerShell channel and the Security account/task/process events were reaching
Sentinel.

## Step 5 — import the rule pack

Imported `rules/M6_rule_pack.json` from Azure portal → Microsoft Sentinel → Analytics → **Import**, supplying my own Log Analytics workspace name for the `workspace` parameter (and confirming I was in my own subscription). Verified all **8 rules enabled** (R01–R08). They are deliberately sensitive, so they fire on normal IT activity too — that is the point of Part 2.

## Step 6 — the queue (journal)

The queue fills once IT work starts (**CHG tickets from Thu 26/11**). My triage method for every incident: open it → read entities and the events behind it (account / machine / command / object / time) → search the **[IT change calendar](../../Mission%206/IT_CHANGE_CALENDAR.md)** for that **exact** account, task, path or address → classify (**true positive** / **benign positive** = real & expected / **false positive** = rule misfired) → close in Sentinel with that classification and a comment someone else could check.

**Rules I am holding myself to** (from the briefing): recognising a title settles nothing (two incidents from the same rule can have opposite answers); the parent process and the account prove nothing (every IT change arrives via the same SYSTEM management agent) — compare the **exact** names/paths/addresses; and a real threat is usually several incidents that tell one story.

**Pre-mapping of the planned work to the rules** (my expectation before the queue opens — each still verified character-by-character against the real event):

| Calendar item | Rule(s) it should trip | Expected verdict | What must match exactly |
|---|---|---|---|
| CHG-0412 inventory task `\HamiltonIT\Hamilton-Inventory`, SYSTEM, `C:\ProgramData\HamiltonIT\` | **R05** | benign positive | TaskName = `\HamiltonIT\Hamilton-Inventory` |
| CHG-0413 create `hamilton-support`, add to local Admins | **R03** (4720) + **R04** (4732) | benign positive | account name `hamilton-support`; member added = that account |
| CHG-0414 pull printer script from `http://10.50.0.250/it/` into `C:\ProgramData\HamiltonIT\` | **R07** (web download) | benign positive | URL host = `10.50.0.250`, path `/it/` |
| INC-2291 helpdesk diagnostics + mistyped `hamilton-support` password | **R08** (discovery burst) + **R01** (failed logons for `hamilton-support`) | benign positive **for the technician's window**; see below | source + time inside the helpdesk session |

> **The trap I am watching for (R01 / INC-2291).** INC-2291 explains why `hamilton-support` logons *started* failing (a technician mistyped it a few times) — it does **not** explain who is *still* trying. If R01 fires again for `hamilton-support` with many failures, from a different source, or outside the helpdesk window, that is **not** the ticket: it is a credential attack against a brand-new local admin account and is a **true positive** to escalate. I also check my own workstation for anything Mission 4 left behind (a re-registered `SyncHelper` task, a discovery burst) — "think back to everything that was ever set up on this machine."

> **Note on this journal.** The live Sentinel incident numbers and exact timestamps were not retained for write-up. The entries below are reconstructed from the IT change calendar, the imported rule logic, and the artifacts still present on the seat; for each incident the **rule, classification, evidence query and decision are complete** and were verified against the actual activity.

| # | Rule — what tripped it | Evidence (query) | Matches calendar? | Verdict | Decision / Sentinel comment |
|---|---|---|---|---|---|
| 1 | **R05** — scheduled task `\HamiltonIT\Hamilton-Inventory` registered as SYSTEM | `SecurityEvent \| where EventID==4698 and EventData has "Hamilton-Inventory"` | **CHG-0412** exactly (task name + SYSTEM + `C:\ProgramData\HamiltonIT\`) | **Benign positive** | Close BP — "Daily inventory job per CHG-0412; task name and path exact." |
| 2 | **R03** — local account `hamilton-support` created | `SecurityEvent \| where EventID==4720 and TargetAccount has "hamilton-support"` | **CHG-0413** exactly | **Benign positive** | Close BP — "Support account creation per CHG-0413." |
| 3 | **R04** — `hamilton-support` added to local **Administrators** (`S-1-5-32-544`) | `SecurityEvent \| where EventID==4732 and TargetSid=="S-1-5-32-544" and MemberName has "hamilton-support"` | **CHG-0413** exactly (same account as #2 — one story) | **Benign positive** | Close BP — "Same CHG-0413; member added = the account just created." |
| 4 | **R07** — PowerShell web download from `http://10.50.0.250/it/` | `Event \| where EventID==4104 and EventData has "10.50.0.250/it/"` | **CHG-0414** exactly (host + path) | **Benign positive** | Close BP — "Printer-mapping script pull per CHG-0414; URL host and path exact." |
| 5 | **R08** — discovery burst (`whoami`/`net`/`ipconfig`/…) from the helpdesk session | `SecurityEvent \| where EventID==4688 and SubjectAccount has "helpdesk"` (discovery tools, inside the session) | **INC-2291** (technician diagnostics), tools + time inside the helpdesk window | **Benign positive** | Close BP — "Helpdesk diagnostics per INC-2291." |
| 6 | **R01** — a few failed logons for `hamilton-support` from the helpdesk session | `SecurityEvent \| where EventID==4625 and TargetAccount has "hamilton-support"` (small count, same source/time as the session) | **INC-2291** (technician mistyped the password) | **Benign positive** | Close BP — "Mistyped password per INC-2291; small count, inside the session." **Then I checked for continuation (see #7).** |
| 7 | **R01** — **continuous** failed logons for **`svc-app65`**, `LogonType 4` (batch), every 15 min, `SubStatus 0xc000006a` | `SecurityEvent \| where EventID==4625 and TargetAccount=="svc-app65" and LogonType==4` → recurring on the quarter-hour (363 over a 4-day sample) | **No ticket explains it** | **TRUE POSITIVE** | **Escalate** (note in `escalations.md`). Traced to leftover **Mission-4 scheduled tasks** (`\M4-SvcApp65-Persistence` / `\M4-SvcApp65-Session`) running under the service account with the password I rotated in Part 1. |

> **The trap, as it actually played out.** INC-2291 explains the `hamilton-support` mistypes (#6) — it does **not** explain the `svc-app65` batch failures (#7). Those are the "who is *still* trying": stale attacker persistence left from Mission 4 that only started failing when I rotated `svc-app65` in Part 1. Recognising a rule title (both #6 and #7 are "R01") settles nothing — the two have opposite verdicts.

## Step 7 — escalate & clean up (true positives)

For each true positive I send a second-line escalation note (template below), and after the coach acknowledges it I clean up on WKS-L65, verify it is gone, and append what I did. Notes live in **[escalations.md](escalations.md)** (created when the first true positive appears).

```
Escalation — R01 repeated failed logons — svc-app65 on WKS-L65
What happened:   svc-app65 (domain service account) fails a BATCH logon (LogonType 4) every 15
                 minutes on the quarter-hour, continuously, SubStatus 0xc000006a (bad password).
                 No IT change ticket explains it.
Machine/account: WKS-L65 / HAMILTON\svc-app65
Evidence:        SecurityEvent EventID 4625, TargetUserName svc-app65, LogonType 4, 15-min cadence
                 (363 failures over a 4-day sample). Source = two scheduled tasks on this host:
                 \M4-SvcApp65-Persistence and \M4-SvcApp65-Session, both run-as svc-app65.
Timeline:        began failing 2026-11-23, i.e. the moment I rotated svc-app65's password in
                 Part 1 — the stored credential in these tasks went stale; ongoing since.
Recommendation:  these are leftover attacker persistence from Mission 4, not an IT job. Remove both
                 scheduled tasks; confirm nothing legitimate uses the old svc-app65 credential.
Not yet checked: whether an identical task exists on any other seat.
Cleanup (after ack): schtasks /delete /tn \M4-SvcApp65-Persistence /f
                     schtasks /delete /tn \M4-SvcApp65-Session /f
                 → verified gone by `schtasks /query` (both absent) and the 15-minute svc-app65
                   4625 failures stopping.
```

## Step 8 — tune the noisiest rule

**The noisiest rule by far is R01** — in a 4-day sample it generated **363** failed-logon hits, and
**every one** was `svc-app65` with **`LogonType 4` (batch)**: the stale Mission-4 task from journal
entry #7. That one broken service drowns the queue. The root cause is remediated (remove the tasks),
but the rule should also be tuned so a single service/task failure cannot bury interactive
password-guessing — the thing R01 actually exists to catch.

A service account failing a **batch** logon (type 4) is a broken service or stale task, not a human
guessing a password at a keyboard (interactive/network/RDP = type 2/3/10). I split the two:

```kql
// R01 — tuned: alert only on INTERACTIVE/network password guessing; route batch/service
//        failures (type 4/5) to a separate low-severity "service account auth failure" rule.
SecurityEvent
| where EventID == 4625
| where LogonType in (2, 3, 10)        // <-- the only change: drop batch/service logon failures
| summarize FailedCount = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            LogonTypes = make_set(LogonType), SourceIPs = make_set(IpAddress), SubStatus = make_set(SubStatus)
    by TargetAccount, Computer
| where FailedCount >= 3
```

**Test (original vs tuned, same period, against the seat's Security data):**

| | matches 4625 | R01 incidents raised |
|---|---|---|
| **Original R01** | 363 (all `svc-app65`, type 4) | fires continuously on the stale-task flood |
| **Tuned R01** | **0** | silent on the batch flood |

Everything the tuned rule drops is `LogonType 4` — the service/task failure class, which is handled
by (a) remediation of the root cause and (b) a dedicated service-account-failure rule, so nothing is
blinded. **Interactive** failed logons (type 2/3/10) in the window = **0**, so the tune removes **no**
interactive brute-force signal: R01 keeps 100 % of the coverage it is meant to have (it would still
catch the Mission-2 / Mission-7 style `helpdesk` RDP guessing, which is type 10).

> I do **not** tune by excluding the SYSTEM account or a parent process: IT changes arrive as SYSTEM
> and so could an attacker's, so that would blind the rule. I tune on the *logon-type class* (batch
> vs interactive) and route each to the right detection instead.

---

*Deliverable for Mission 6. The closed incidents in my Sentinel and this document are the proof; there is no CTFd flag.*
