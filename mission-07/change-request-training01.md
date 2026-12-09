# Change request — reset and protect the domain account `training01`

**Requested by:** Sajjad (seat 65) · **Date:** 2026-12-09 · **Owner to approve/apply:** domain owner (coach)
**Type:** security change to a domain account · **Scope:** `hamilton.corp` → `CN=training01,OU=Accounts`

## 1. What I found
During the Mission 7 intrusion on WKS-L65 (2026-11-30, ~14:18–14:21 UTC), the intruder — operating
as the local account `helpdesk` — read a plain-text file left on the machine
(`C:\Users\Public\maintenance_notes.txt`) that contained the **password of the domain account
`training01`**, described as a "domain service account used by the appNN SQL service checks". They
then used `training01` to request a Kerberos service ticket for `svc-app65` (a Kerberoast attempt).

## 2. Risk (two sentences)
`training01`'s cleartext password is now known to the intruder, so the account is fully compromised
and can be used anywhere in the domain it has rights. Its password has not changed since
2026-10-14, so the exposed credential is still valid.

## 3. Why this is not mine to fix
`training01` is a **domain** account, not local to my seat. I have no rights to reset or disable a
domain account from WKS-L65 — exactly as with the shared password policy in Mission 6 — so I am
requesting the change rather than making it.

## 4. Proposed change
1. **Reset `training01`'s password** immediately to a new long random value (and, if the account is
   not needed, **disable** it). This invalidates the exposed credential.
2. **Review where else the old credential was used** (any service or task configured with it) before
   the reset, so the reset does not break a legitimate job.
3. **Stop storing credentials in readable files.** The root cause is a domain password written in
   clear text into a world-readable location (`C:\Users\Public`). Remove any such files across the
   fleet and move secrets to a managed store (or gMSA for service accounts).

## 5. Who is affected and how
Only `training01` and anything that authenticates as it. If a legitimate job uses `training01`,
that job must be updated with the new password (step 2 identifies them). No human interactive login
is expected to depend on it.

## 6. Rollback
A password reset is not destructive and needs no rollback; if a dependent job breaks, re-apply the
new password to that job's configuration (do **not** restore the old, exposed password). If the
account is disabled and later found to be required, re-enable it — with the new password, never the
exposed one.

## 7. Verification after apply
I will confirm (from the shared workspace) that `training01`'s `pwdLastSet` has advanced past
2026-12-09 and, if disabled, that `userAccountControl` shows the account disabled. On my seat I have
already removed the file that exposed it and confirmed no copy remains in `C:\Users\Public`.

**Requested action:** reset (or disable) `training01`, identify and update any dependent jobs, and
remove credential-bearing files from readable locations fleet-wide.
