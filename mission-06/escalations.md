# Mission 6 — escalation notes (Part 2 true positives)

One true positive came out of the alert queue. Note below, written for a second-line analyst to act
on without redoing the triage.

---

## ESC-01 — R01 repeated failed logons — `svc-app65` on WKS-L65

- **What happened:** the domain service account `svc-app65` fails a **batch** logon (`LogonType 4`)
  **every 15 minutes** on the quarter-hour, continuously, with `SubStatus 0xc000006a` (bad password).
  No IT change ticket (CHG-0412/0413/0414, INC-2291) explains it.
- **Machine / account:** `WKS-L65` / `HAMILTON\svc-app65`
- **Evidence (own workspace):**
  ```kql
  SecurityEvent
  | where EventID == 4625 and TargetAccount == "svc-app65" and LogonType == 4
  | summarize count(), min(TimeGenerated), max(TimeGenerated) by bin(TimeGenerated, 15m)
  ```
  → a hit on (almost) every 15-minute bin; 363 failures over a 4-day sample. The source is two
  scheduled tasks on this host, both run-as `svc-app65`:
  `\M4-SvcApp65-Persistence` and `\M4-SvcApp65-Session`.
- **Timeline:** the failures begin **2026-11-23** — the moment I rotated `svc-app65`'s password in
  Part 1. The tasks still hold the old credential, so each run now fails authentication. Ongoing.
- **Assessment:** these tasks are **leftover attacker persistence from Mission 4**, not an IT job.
  They are the "who is *still* trying" that INC-2291 does not cover. Low immediate risk (they only
  fail), but they are attacker-planted persistence and must go.
- **Not yet checked:** whether an identically named task exists on any other seat (out of my scope —
  one cracked service-account pattern can repeat domain-wide).
- **Recommendation:** remove both scheduled tasks; confirm nothing legitimate uses the old
  `svc-app65` credential.

**Cleanup (after coach acknowledgement), on WKS-L65 as local admin:**
```cmd
schtasks /delete /tn "\M4-SvcApp65-Persistence" /f
schtasks /delete /tn "\M4-SvcApp65-Session" /f
```
**Proof it is gone:** `schtasks /query` lists neither task, and the 15-minute `svc-app65` `4625`
failures stop (the R01 incidents for this account cease).

> These are the same two tasks removed in the Mission 7 containment — by then they were still
> present and still firing, which confirms the finding.
