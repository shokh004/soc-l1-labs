# NTFS Permissions and File Access Auditing (Windows)

**Type:** Home-lab exercise (SOC L1 practice) · **Date:** 2 Dec 2026

> This is a lab exercise in my own isolated environment, not a real security incident.

## Summary

I examined the NTFS permissions on `C:\LabNTFS\secret.txt` for the local test user `labuser2`. Initially the permissions were inherited from the parent folder, and `labuser2` could **modify** the file through the `Authenticated Users` group. After breaking inheritance and removing the extra groups, `labuser2` had read-only access. I then tested a Deny entry and the case where the user has no entry at all, and enabled file access auditing (events 4663, 4670, 4907). Successful accesses appeared in the Security log. A rejected write attempt did **not** appear as a failure event; the cause was not determined. A separate retest on 21 Dec 2026 confirmed that an explicit Deny entry takes precedence over Allow entries that come from group membership.

## Environment

- **System:** Windows (Russian-language interface), local test user `labuser2`
- **Object:** `C:\LabNTFS\secret.txt`
- **Test method:** `cmd` window opened as `labuser2` with `runas`
- **Tools:** `icacls`, `auditpol`, PowerShell (`Get-Acl`, `Get-WinEvent`), Event Viewer

## Timeline and evidence

| Step | Action | Result |
| --- | --- | --- |
| 1 | Read initial permissions with `icacls` | `Administrators (I)(F)`, `SYSTEM (I)(F)`, `Users (I)(RX)`, `Authenticated Users (I)(M)`; all inherited (I) |
| 2 | `/inheritance:d`, then remove `Users` and `Authenticated Users` by SID | File keeps `Administrators (F)` and `SYSTEM (F)` |
| 3 | `/grant labuser2:R` | `labuser2:(R)` added; read works, write returns Access is denied |
| 4 | `/deny labuser2:R` | ACL lists only `labuser2:(DENY)(R)`; read returns Access is denied |
| 5 | `/remove:d labuser2` | The `labuser2` entry disappears completely; Access is denied remains |
| 6 | `/grant labuser2:R` again | Read works again |
| 7 | Check file owner | Owner: `Administrators` group |
| 8 | Enable File System auditing and a watch rule (SACL) on the file | Events appear in the Security log |

![Initial icacls output](images/fig1-initial-acl.png)
*Figure 1. Initial permissions: all entries inherited; `Authenticated Users:(M)` gives modify access.*

![After breaking inheritance and removing groups](images/fig2-inheritance-removed.png)
*Figure 2. `/inheritance:d` turns inherited entries into the file's own entries; `Users` and `Authenticated Users` are then removed by SID (`*S-1-5-32-545`, `*S-1-5-11`).*

![Grant read to labuser2](images/fig3-grant-read.png)
*Figure 3. After `/grant labuser2:R`, the ACL contains `labuser2:(R)`, `Administrators:(F)` and `SYSTEM:(F)`.*

**Console transcript** (typed out from the `labuser2` window, not a screenshot):

```
runas /user:%COMPUTERNAME%\labuser2 cmd
> type C:\LabNTFS\secret.txt          (result: file content shown)
> echo test >> C:\LabNTFS\secret.txt  (result: Access is denied)
```

![Deny entry](images/fig4-deny-entry.png)
*Figure 4. After `/deny labuser2:R` the ACL shows only `labuser2:(DENY)(R)`; the earlier Allow entry is no longer listed.*

After the Deny entry was set, reading as `labuser2` also failed:

```
runas /user:%COMPUTERNAME%\labuser2 cmd
> type C:\LabNTFS\secret.txt          (result: Access is denied)
```

![Remove the Deny entry](images/fig5-remove-deny.png)
*Figure 5. After `/remove:d labuser2` there is no `labuser2` entry left in the ACL.*

![Grant read again](images/fig6-regrant-read.png)
*Figure 6. `labuser2:(R)` granted again; read access works again.*

## Key findings

1. **Permissions are the sum of group memberships.** At first `labuser2` got write access through `Authenticated Users`, not through its own entry. Granting only R was not enough: writing keeps working until the extra group is removed.
2. **`icacls /deny` replaced the Allow entry.** After `/deny labuser2:R` in the original session the ACL listed only the Deny entry (Figure 4); the earlier `labuser2:(R)` entry was gone. So that run shows that a Deny entry blocks access, but not that Deny takes precedence over Allow. Precedence was tested separately with an Allow that stays in place (see the retest section): an explicit Deny for the user overrides Allow entries that come from groups.
3. **No entry also means no access (implicit deny).** With only the Deny entry in the ACL, `/remove:d` left `labuser2` with no entry at all, and Access is denied remained (Figure 5). The message is identical to the Deny case but the cause is different; only reading the ACL shows the difference.
4. **Inheritance.** The `(I)` flag means the permission comes from the parent folder. `/inheritance:d` breaks inheritance and converts inherited permissions into the file's own permissions.

## Auditing and Windows events (Security log)

![Audit policy and SACL](images/fig7-audit-policy-and-sacl.png)
*Figure 7. File System audit subcategory set to Success and Failure (by GUID), and the file's audit entry (SACL): Everyone, FullControl, Success and Failure.*

| ID | Meaning | Observed in the lab |
| --- | --- | --- |
| 4907 | Auditing settings on an object were changed | When the watch rule was added (10:31:46) |
| 4663 | An attempt was made to access an object | `labuser2` read `secret.txt` (10:31:56, 10:32:50, 10:40:33); ProcessName: `cmd.exe`, AccessMask: `0x1` (ReadData) |
| 4670 | Permissions on an object were changed | Three events (10:44:50, 10:47:16, 10:47:23), matching the `icacls` permission changes |

![Get-WinEvent output](images/fig8-get-winevent.png)
*Figure 8. `Get-WinEvent` output (two queries) listing events 4907, 4663 and 4670 on 2 Dec 2026.*

Many 4663 events around the 4670 events were **not** produced by `labuser2`: they come from `icacls.exe` run from my administrator session, accessing the file with AccessMask `0x20000` (READ_CONTROL). Administrative tools generate their own audit entries when they read or change an ACL, so the process name and account must be checked before treating a 4663 event as user activity.

![Event 4663 from icacls.exe](images/fig9-event-4663-icacls.png)
*Figure 9. Event 4663 generated by `icacls.exe` (AccessMask 0x20000, READ_CONTROL) during a permission change.*

## Retest: Deny takes precedence over Allow (21 Dec 2026)

**Why a retest:** in the original session `icacls /deny` replaced the user's Allow entry, so precedence was not demonstrated. The test account and file had been removed after the exercise, so I recreated `labuser2` and `C:\LabNTFS\secret.txt` on 21 Dec 2026 with default (inherited) permissions. This time the Allow permissions come from groups, and `/deny` only touches the user's own entry.

![Initial ACL in the retest](images/fig10-retest-initial-acl.png)
*Figure 10. Retest, initial ACL: inherited `Users:(I)(RX)` and `Authenticated Users:(I)(M)` give `labuser2` access through groups.*

As `labuser2` (window title shows `running as ...\labuser2`), `type C:\LabNTFS\secret.txt` returned the file content. Then, from the administrator session:

```
icacls C:\LabNTFS\secret.txt /deny labuser2:R
```

![ACL with Deny and group Allow entries together](images/fig11-retest-deny-with-groups.png)
*Figure 11. The ACL now holds `labuser2:(DENY)(R)` **together with** the inherited group entries `Users:(I)(RX)` and `Authenticated Users:(I)(M)`.*

![labuser2 before and after the Deny entry](images/fig12-retest-labuser2-before-after.png)
*Figure 12. Same `labuser2` window: `type` worked before the Deny entry (first output) and returned Access is denied after it, although the groups still allow read and modify. (The `whomai` typo in the middle is a mistyped `whoami`; it changed nothing.)*

**Result:** an explicit Deny entry for the user overrides Allow entries that come from group memberships. Windows evaluates explicit entries before inherited ones, so a Deny on the user comes first. An inherited Deny would not override an explicit Allow.

## Open question

The rejected write attempt (Access is denied) did **not** appear as a failure event in the Security log; no 4656 (Audit Failure) was seen. Figure 7 shows that Failure auditing is enabled both for the File System subcategory and in the file's SACL, so a simple "failure auditing is off" explanation is not confirmed. The cause was not determined.

Note: the `Get-WinEvent` queries in Figure 8 filtered on IDs 4907, 4663 and 4670 only, so they could not show 4656. Next step: repeat the denied write as `labuser2` with both settings enabled and query `Id=4656` explicitly. Lesson: no log entry does not prove that nothing happened.

## Environment-specific issues

In the Russian-language Windows, group and audit category names are localized, so commands using names failed:

- `auditpol` with a category name returned an error (0x57); it worked with the category GUID.
- The name `Everyone` was not recognized (`IdentityNotMappedException`); it worked with the SID `S-1-1-0`.

General rule: language-independent identifiers (SIDs, GUIDs) are more reliable.

## Recommendations

1. When a user cannot (or can) access a file, check the ACL for **Deny** entries first, then group membership, then inheritance and missing permissions.
2. When removing permissions, distinguish `/remove:d` from `/remove:g`, and check the ACL after every change.
3. Sensitive files should not carry broad groups such as `Authenticated Users` or `Everyone`.
4. Monitor 4663, 4670 and 4907. Changes to audit settings (4907) deserve attention because they can be an attempt to hide traces.
5. Before concluding from a missing log entry, verify the audit settings and the exact event IDs being queried.

## Tools used

`icacls`, `auditpol`, `runas`, PowerShell (`Get-Acl`, `Get-WinEvent`), Event Viewer

## Skills demonstrated

NTFS permission analysis, ACL reading, Windows file access auditing (4663/4670/4907), Security log analysis with PowerShell, testing and proving Deny/Allow precedence, correcting my own earlier conclusion after checking the evidence, documenting what is still unexplained.
