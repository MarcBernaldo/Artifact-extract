# Artifact-extract

Native, dependency-free DFIR artifact collector. Two self-contained scripts —
PowerShell for Windows, POSIX `sh` for Linux, macOS and FreeBSD — that copies to the target host, runs with
elevated privileges, and produces a self-describing collection with a full chain of
custody. **No installation, no third-party binaries.**

The output layout reproduces the source volume (Windows) and filesystem (everything else) at their
original paths, the layout [Artifact Engine](https://github.com/MarcBernaldo/Artifact-Engine)
parses. Linux live captures carry the names it looks for. It needs the two detection profiles in
[`contrib/artifact-engine`](contrib/artifact-engine) until they ship with it: without them a
Linux collection is not detected. The Windows live captures have no parser there yet, and it does not know macOS
or FreeBSD: those collections are for reading by hand or with other tools.

> Status: **triage collector**. Locked files (registry hives + transaction logs, Amcache,
> SRUM, NTUSER/UsrClass, browser history, timeline, WMI repository) and the NTFS metafiles
> (`$MFT`, `$UsnJrnl:$J`, `$LogFile`...) are acquired on Windows from a Volume Shadow Copy when elevated.
> On Linux, macOS and FreeBSD a bodyfile of the whole filesystem allows a timeline.
> `$UsnJrnl:$J` and memory acquisition remain out of scope.

## Usage

Windows (elevated PowerShell):

```powershell
.\artifact-extract.ps1                 # default: volatile, then disk
.\artifact-extract.ps1 -Volatile       # volatile captures only
.\artifact-extract.ps1 -All            # disk + volatile + memory
.\artifact-extract.ps1 -Disk -Profile full -Output D:\collections
```

Linux, macOS or FreeBSD (root shell):

```sh
sh artifact-extract.sh                 # default: volatile, then disk
sh artifact-extract.sh --volatile
sh artifact-extract.sh --all --profile full --output /mnt/collections
```

Up to 0.3 the default was disk only; since 0.4 that is `-Disk` / `--disk`.

### Flags (default = volatile + disk; naming categories selects only those)

| Windows        | Linux, macOS, FreeBSD | Collects                                      | Folder            |
|----------------|---------------|-----------------------------------------------|-------------------|
| *(none)*       | *(none)*      | live captures, then disk artifacts            | both of the below |
| `-Disk`        | `--disk`      | disk artifacts at their original paths        | `C/`, `D/`… · `[root]/`, `bodyfile/` |
| `-Volatile`    | `--volatile`  | live captures (processes, network, sessions)  | `volatile/` · `live_response/` |
| `-Memory`      | `--memory`    | memory image *(stub in v1)*                    | `memory/`         |
| `-All`         | `--all`       | disk + volatile + memory                      | all               |
| `-Profile <p>` | `--profile <p>` | `quick` (default), `full`, or on Windows a scenario: `ransomware`, `web`, `dc` | — |
| `-Output <p>`  | `--output <p>`| destination root (default: `result/` beside the script) | —       |
| `-Case <id>`, `-Operator <name>` | `--case`, `--operator` | recorded in `metadata.json` | — |
| `-KeepFolder`  | `--keep-folder`| keep the uncompressed folder next to the archive | —              |
| `-Vss`         | *(Windows only)* | also collect the key forensic set from every existing shadow copy | `VSS1/`, `VSS2/`… |

Only the folders for selected categories are created.

[**What is collected**](docs/ARTIFACTS.md) lists every file taken from the disk, the question it
answers, and the Artifact Engine table that reads it. A scenario is `quick` plus what that kind of
incident needs: `ransomware` adds server access records, the WMI repository and error reports;
`web`, the IIS logs; `dc`, server access records. Whatever a scenario takes, `full` takes too.

### Final output — a single compressed file

The collection folder is packed into one archive in the destination root and the working
folder is removed (pass `-KeepFolder` / `--keep-folder` to retain it). The destination root
defaults to a **`result/` folder next to the script**, so the collection lands with the tool
wherever it was copied to:

- **Windows** → `<host>_windows_<UTC>.zip` (built with .NET; file times inside a zip are local
  and rounded to 2 s, so take them from `$MFT`)
- **Linux, macOS, FreeBSD** → `<host>_<os>_<UTC>.tar.gz` (built with `tar | gzip`)

Each archive is accompanied by a `<archive>.sha256` — the outer seal of the chain of
custody. **Copy that hash off the host**: a seal that only exists next to the file it seals
proves nothing to anyone who could have replaced both.

The archive is read back and compared with the collection before the working folder is
deleted. If it does not match, cannot be written, or there is not enough free space for it,
the folder is kept and the exit code says so. Output is restricted to root on Unix, and to
Administrators and SYSTEM on Windows (plus the operator when not elevated).

### Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Completed; no step failed |
| `1`  | Could not start (destination not writable) |
| `2`  | Completed with gaps, interrupted, or run without elevation — read the manifest |
| `3`  | Windows only: PowerShell is in a restricted language mode; nothing was collected |
| `64` | Not on Windows: wrong usage |

## Output layout

```
<host>_<os>_<UTCtimestamp>/
├── C/  ·  [root]/              disk artifacts at their original paths
├── bodyfile/                  every file with its times, mactime format (not on Windows)
├── volatile/  ·  live_response/   live command captures
├── memory/                     memory image (when -Memory)
├── collection_manifest.ndjson  one JSON object per action (see below)
├── metadata.json               host, OS, privileges, clock, script hash, case, outcome
├── collection.log              human-readable transcript
└── manifest.sha256             SHA-256 of collection_manifest.ndjson (seals the chain)
```

`C/` reproduces the source volume under its drive letter (`C\Windows\System32\config\SYSTEM`, …),
and any other local NTFS volume has its own folder beside it;
`[root]/` mirrors the filesystem root elsewhere (`[root]/etc/hostname`, …). Files in
`live_response/` are named after the command that produced them, as UAC does. `volatile/` / `live_response/` and `memory/` are additive
siblings alongside the disk tree.

## Manifest schema (`collection_manifest.ndjson`)

Newline-delimited JSON — one object per action, so a mid-run interruption never corrupts
the log. All timestamps are **UTC ISO-8601**; the local offset is recorded once in
`metadata.json`.

```json
{"ts_utc":"2026-07-19T14:03:22Z","start_utc":"2026-07-19T14:03:21Z","action":"vss_copy","command":"vss copy \"C:\\Windows\\System32\\config\\SYSTEM\"","target":"C/Windows/System32/config/SYSTEM","category":"disk","exit_code":0,"bytes":262144,"sha256":"e3b0c442...","duration_ms":412,"status":"ok","source_created_utc":"2025-01-10T09:00:00.0000000Z","source_modified_utc":"2026-07-19T13:58:02.1234567Z","source_accessed_utc":"2026-07-19T13:58:02.1234567Z"}
```

| Field         | Meaning                                                      |
|---------------|-------------------------------------------------------------|
| `ts_utc`      | When the entry was written (end of the action), UTC ISO-8601 |
| `start_utc`   | When the action began, UTC ISO-8601                         |
| `action`      | Stable step identifier                                       |
| `command`     | Exact command / operation performed                         |
| `target`      | Output path, relative to the collection root                |
| `category`    | `disk` \| `volatile` \| `memory` \| `meta`                  |
| `exit_code`   | Process exit code (or `null` for internal steps)            |
| `bytes`       | Size of the produced artifact                               |
| `sha256`      | SHA-256 of the produced artifact, `null` if there is none   |
| `duration_ms` | Duration, by a timer that changes of the clock do not affect |
| `status`      | `ok` \| `error` \| `skipped` \| `degraded`                  |
| `message`     | Reason, when status ≠ `ok`; details otherwise                |
| `source_*_utc`| On file copies, the times of the original: created, modified and accessed on Windows; modified, accessed and changed elsewhere, and created too on macOS and FreeBSD |

A `clock_change` line means the system clock was moved during the collection, and by how much:
times before and after it cannot be compared.

The last line, `collection_end`, carries the hash of `metadata.json`, so sealing the manifest
seals both. `schema_version` in `metadata.json` changes when either file changes in a way a
reader would notice. `outcome` is `complete`, `failed` or `interrupted`, and `null` if the
collector was killed before it could close.

`live_response/process/proc/` holds a folder per process with what the kernel says about it. Those
small files have no lines of their own: `proc.sha256` and `proc_internals.sha256` list their hashes,
and the manifest has the hash of each list.

On Linux, a program that runs from a deleted file or only from memory (`memfd`) is copied there as
`recovered_exe`, and deleted programs or libraries a process still uses as `recovered_fd_*` and
`recovered_map_*`. An update of the system leaves many of those, so being there proves nothing. But
**they may be malware**: an antivirus may remove them when the archive is unpacked. With
`--profile full`, deleted files of any kind that are still open are kept too, and also the whole
environment of each process, which may hold passwords; `quick` keeps only variables such as
`LD_PRELOAD`. `hash_running_processes.sha256` has the hash of every running program, and
`hash_executables/` (only `full`) of every executable on the disk, the last changed first and for
ten minutes at most.

## Remote access and copies to the outside

What the usual remote support tools, tunnels and copying programs write is collected on every
system, with the profile of each user and, on Windows, of the accounts that services run as:
AnyDesk, TeamViewer, ScreenConnect, RustDesk, MeshAgent, ngrok, cloudflared, rclone, MEGA,
FileZilla, WinSCP and others. [`ARTIFACTS.md`](docs/ARTIFACTS.md) has them all. Many are also used
honestly. **Some of these files hold saved passwords and tokens**, one more reason to keep the
archive as what it is.

## Order of collection

What disappears first is taken first, and nothing is done early that destroys something
collected later:

1. Live captures.
2. Windows, with `-Vss`: the shadow copies already on the volume. Making a new one can push
   the oldest out.
3. Not on Windows: the bodyfile, before copying changes any access time.
4. Windows: one shadow copy per volume with user profiles, and every file from it. A hive and
   its logs, or a database and its journal, are from the same instant.
5. `$MFT`, `$UsnJrnl:$J`, `$LogFile`, `$Boot` and `$SDS`, from that same shadow copy.

Without a shadow copy, `reg save`, `wevtutil` and `esentutl` take over, for the same list of
files. `reg save` writes a new hive without its deleted cells, which is why it is not used first.

## Design principles

- **Native only.** Windows uses PowerShell 5.1 built-ins (`reg save`, `wevtutil`,
  `Get-CimInstance`, `Get-FileHash`). Elsewhere, POSIX `sh` and the tools of the system
  with fallback chains (`ss`→`netstat`, `ip`→`ifconfig`, `sha256sum`→`shasum`→`openssl`).
- **Minimal footprint, stated plainly.** See below for what running it changes.
- **Nothing is lost silently.** A file or folder that exists but could not be read, was
  skipped or was cut short has its own line in the manifest.
- **Graceful degradation.** Without admin/root the collector gathers what it can and marks
  the rest `degraded` in the manifest — it never aborts.
- **Chain-of-custody first.** Every artifact is hashed on capture; the final
  `manifest.sha256` seals the manifest.

## macOS and FreeBSD

The same script, with a list of its own for each: launch agents and daemons, login items, the
quarantine database, application usage, browser history, FSEvents and the unified logs on macOS;
`rc.conf`, `rc.d`, periodic jobs, jails and package data on FreeBSD. It is triage, and covers
less than it does on Linux or than UAC does on these systems.

- **macOS keeps some folders from root itself.** Give Full Disk Access to the program it is
  launched from (System Settings > Privacy & Security), or `TCC.db`, Safari, Mail and others will
  be missing. The collector checks, and says so in the manifest.
- The unified logs are exported with `log collect`: the last 3 days, or 30 with `--profile full`.
- There is no clock there that ignores changes of the time, so `clock_change` is only for Linux,
  and durations are to the second.
- Any other Unix is tried with what is common to all of them, with a warning that nobody has
  tested it.

## What it changes on the host

Files are written only under the output root, but a live collection is never free of traces:

- The default output is beside the script. On the system disk that overwrites unallocated
  space, where deleted evidence lives. Prefer `-Output` / `--output` on external media.
- Windows, elevated: a shadow copy of `C:`, and of any other volume with user profiles, is created and removed, which starts the VSS
  service and may make Windows discard the oldest existing shadow copy; a temporary link is
  created in `%TEMP%`.
- Both: running programs leaves its own execution traces, and reading files may update their
  access times. On Linux `--profile full` reads every executable on the disk to hash it, always
  after the bodyfile has written the times down.
- On a host with a rootkit, the native tools this relies on can be made to lie. Take memory
  or a disk image as well when that is a possibility.

The bodyfile walks every local filesystem: about a minute per million files, 30 at most.
Every external command has a time limit. On Unix, network mounts that do not answer are
skipped, sparse giants such as `lastlog` are not read, and the `quick` profile keeps the
newest 1 GB of the systemd journal; each of those is recorded in the manifest.

## Integrity & EDR allowlisting

The SHA-256 of each script is published in [`SHA256SUMS`](SHA256SUMS). Check it before
deploying, and use it wherever the script has to be allowed by hash:

```powershell
.\tools\Get-ScriptHash.ps1      # hashes of both scripts, and whether they match
```
```sh
sha256sum -c SHA256SUMS
```

An EDR blocking this collector is normal: exporting SAM and creating shadow copies is what
credential theft looks like. [**Allowing the collector on an EDR**](docs/EDR_ALLOWLIST.md) is the
process, from computing the hash to removing the exception, including what a hash does *not*
cover. The hash of the script that actually ran is kept in each collection's `metadata.json`
(`collector_sha256`), to be compared with the approved one afterwards.

## Adding an artifact

What is collected is defined in [`artifacts/`](artifacts), one entry per artifact, and generated
into both scripts, which stay self-contained:

```yaml
- id: win_prefetch
  question: Which programs ran, when and how many times?
  paths: ['%systemroot%\Prefetch\']      # ends in a separator: a folder, whole
  filter: ['*.pf']
  attack: [T1204]
  parser: [art_prefetch]                 # null if nothing reads it yet
```
```sh
python tools/build_catalog.py            # needs PyYAML; only where the tool is developed
```

Then run `tools/Get-ScriptHash.ps1 -Update`, since both scripts have changed. The fields are at the
top of [`tools/build_catalog.py`](tools/build_catalog.py), which refuses what it does not understand.

## Tests

[**How to test it**](docs/TESTING.md) has every test, including the ones that need a real machine,
with what to expect and how to report it. In short:

The suites run without elevation and collect nothing from the machine:

```powershell
powershell -File tests\Test-Collector.ps1
powershell -File tests\Test-Catalog.ps1      # nothing collected before has been lost
```
```sh
sh tests/test-collector.sh dash
```

They cover what decides whether evidence survives: unreadable folders, hidden and non-Latin
file names, FIFOs and devices, hung commands, a full disk, archive verification, sealing and
interruption. CI runs them on both PowerShell editions, on dash, bash and busybox, and on macOS and FreeBSD.
It also runs both collectors for real, as administrator and as root, on disposable machines,
and checks what comes out.

The raw NTFS reader is the one component that cannot be checked by reading its output, so
it has a regression test that runs against a synthetic volume image — no elevation, no
disk required:

```powershell
powershell -File tests\Test-NtfsReader.ps1
```

It covers the boot-sector geometry, the update sequence array, fragmented and sparse data
runs, negative relative cluster offsets, the trailing partial cluster, an `$MFT` in
pieces described by other records, and the 64-bit bounds a multi-gigabyte one depends on.

The privileged paths — shadow copy creation, raw volume reads, hive export — cannot be
exercised from an ordinary session, so they are validated against a disposable VMware
guest instead. [`tests/Invoke-VmValidation.ps1`](tests/Invoke-VmValidation.ps1) snapshots
the guest, pushes the collector in, runs it, retrieves the archive, and rolls the guest
back:

```powershell
.\tests\Invoke-VmValidation.ps1 -Vmx 'E:\VM\Lab\Lab.vmx' -Mode probe
.\tests\Invoke-VmValidation.ps1 -Vmx 'E:\VM\Lab\Lab.vmx' -Mode collect -CollectorArgs '-Vss' -Revert
```

`-Mode probe` reports what the guest actually grants — token elevation, raw volume access,
shadow copy service state — before any collection is attempted.

## Scope & honest limitations

- Locked files (Amcache, SRUM, NTUSER.DAT/UsrClass.dat, hive `.LOG1/.LOG2`, browser
  history, WMI repository) — acquired on Windows via a Volume Shadow Copy created for
  the purpose, **elevated only**; they land in `C/` at their original paths, not in a separate
  folder. Without elevation they are marked `skipped` in the manifest.
- `-Vss` additionally collects **historical** versions of the key artifacts (hives +
  transaction logs, Amcache, SRUM, NTUSER/UsrClass, event logs) from every shadow copy
  already present on the volume, one `VSS<N>/` folder per snapshot. This is what recovers
  artifacts an attacker altered or deleted; it can add a lot of data, so it is opt-in.
- `$MFT`, `$UsnJrnl:$J`, `$LogFile`, `$Boot` and `$Secure:$SDS` — extracted by reading the volume raw and following the metafile's
  own data runs, **elevated only**. The read is taken from the same shadow copy as the
  locked files above, so the metafiles are consistent with the rest of the collection and
  nothing shifts underneath a multi-gigabyte read. Taken from every local NTFS volume,
  except the one the collection is being written to. Heavily fragmented ones are followed
  through `$ATTRIBUTE_LIST`.
- Volumes locked by BitLocker or not in NTFS are recorded as skipped.
- `$UsnJrnl:$J` is saved as `$Extend/$J`, without the part that Windows already freed: those
  gigabytes of zeros are not on the disk either. A volume with no journal is noted as such.
- On Linux, `/tmp`, `/var/tmp` and `/dev/shm` are copied, up to 20 MB per file and 5,000 files
  each. What is left out is in the manifest. **There may be malware in them.**
- `process_details.csv` checks signatures for 30 seconds at most, starting outside the Windows
  folder. The hash and the rest are there for every program.
- The `$I` index entries in `$Recycle.Bin` are collected (original path, size, delete
  time); the `$R` payloads — the deleted content itself — are not.
- Memory acquisition — **stubbed**; no reliable native-only path, documented as such.
- Several disk steps use LOLBin techniques (`reg save HKLM\SAM`, …) that some EDR/AV flag.
  In authorized DFIR this is expected; failing steps are logged and never abort the run.

## License

[PolyForm Noncommercial License 1.0.0](LICENSE) (source-available, non-commercial).
