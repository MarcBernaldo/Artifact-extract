# Allowing the collector on an EDR

The collector reads SAM and SECURITY, creates a shadow copy and opens the volume raw. Those
are also the steps of credential theft, so an EDR blocking or killing it is the EDR doing its
job. This is the process for having it allowed, agreed on **before** an incident.

## 1. Compute the hash

On the analyst's machine, from the release that will be deployed:

```powershell
.\tools\Get-ScriptHash.ps1                   # version, SHA-256, SHA-1, MD5, matches SHA256SUMS?
.\tools\Get-ScriptHash.ps1 -Csv hashes.csv   # to attach to the request
```

Without the repository at hand:

```powershell
Get-FileHash .\artifact-extract.ps1 -Algorithm SHA256
```
```sh
sha256sum artifact-extract.sh
```

Compare it with [`SHA256SUMS`](../SHA256SUMS) from the repository, not with a copy that
travelled along with the script. `MISMATCH` means the file was changed or its line endings
were converted (an editor, a mail gateway, a copy and paste). Get it again; do not allowlist it.

## 2. Request the exception

What to give the team that runs the EDR:

| Field | Value |
|---|---|
| File and version | `artifact-extract.ps1`, version printed in step 1 |
| SHA-256 | from step 1 |
| Runs as | Administrator / root, launched by an analyst, never scheduled |
| Command line | `powershell.exe -ExecutionPolicy Bypass -File artifact-extract.ps1 ...` |
| Child processes | `reg.exe`, `wevtutil.exe`, `esentutl.exe`, `systeminfo.exe`, `schtasks.exe`, `net.exe`, `query.exe`, `driverquery.exe`, `ipconfig.exe`, `arp.exe`, `route.exe`, `cmd.exe` |
| Expected alerts | SAM/SECURITY export, shadow copy creation and deletion, raw read of `C:` and any other local NTFS volume |
| Scope | only the hosts being collected from |
| Expiry | the length of the case, or the next version |

## 3. Know what a hash covers

- **Application control** (WDAC, AppLocker, script control in an EDR) decides by script hash.
  An allowed hash is enough, and it is also what takes PowerShell out of the restricted mode
  that makes the collector exit with code `3`.
- **Behavioural detection** often looks at the process, which is `powershell.exe` or `sh`, not
  at the script. There a hash alone may not stop the block, and the exception has to be made on
  the command line or the folder, or the host put in detect-only mode while it runs. Ask which
  of the two the product does; it varies by vendor and by policy.

**Never** exclude `powershell.exe`, `reg.exe` or `sh` as such, nor a folder ordinary users can
write to: that opens the door to everything else.

An AppLocker rule by hash, for a policy that is already in place:

```powershell
Get-AppLockerFileInformation -Path .\artifact-extract.ps1 |
  New-AppLockerPolicy -RuleType Hash -User Administrators -Xml > artifact-extract-applocker.xml
```

## 4. Try it, then check

Run it once on a test machine carrying the same policy. A block does not abort the
collection; it leaves a trace, so look at what is missing:

```powershell
Get-Content collection_manifest.ndjson | ConvertFrom-Json |
  Where-Object status -in 'error', 'degraded' | Format-Table action, command, message
```

If the shadow copy is blocked, the hives come from `reg.exe` instead, and the other locked files
from `esentutl.exe`; `vss_snapshot` in the manifest says so. If those are blocked too, each
missing hive has its own error. If the EDR kills the process, the folder stays unsealed and `outcome` in
`metadata.json` is still `null`.

## 5. Afterwards

- `collector_sha256` in each collection's `metadata.json` is the hash of the script that
  actually ran. It must be the one that was approved.
- Remove the exception when the case closes.
- **Every new version has a new hash**: repeat from step 1.

## For whoever changes the scripts

```powershell
.\tools\Get-ScriptHash.ps1 -Update
```

Run it last, after the final edit, and commit `SHA256SUMS` with the change. CI fails if they
do not agree, and prints the hashes of each build in its summary.
