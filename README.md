# Artifact-extract

Native DFIR triage collector: one PowerShell script for Windows, one POSIX `sh` script for Linux,
macOS and FreeBSD. Nothing to install, no third-party binaries. The result is a single archive with
the files at their original paths and a hash for every one, laid out for
[Artifact Engine](https://github.com/MarcBernaldo/Artifact-Engine).

## Usage

```powershell
.\artifact-extract.ps1 -Output E:\out                        # elevated; live captures, then disk
.\artifact-extract.ps1 -Output E:\out -Profile full -Vss     # everything, older shadow copies too
```
```sh
sudo sh artifact-extract.sh --output /mnt/usb                # live captures, then disk
sudo sh artifact-extract.sh --output /mnt/usb --profile full
```

| Windows | Unix | |
|---|---|---|
| `-Volatile`, `-Disk` | `--volatile`, `--disk` | only the live captures, or only the disk |
| `-All` | `--all` | both, plus memory (not implemented: it only leaves a note) |
| `-Profile` | `--profile` | `quick` (default) or `full`; on Windows also `ransomware`, `web`, `dc` |
| `-Output` | `--output` | where to write; by default `result/`, beside the script |
| `-Case`, `-Operator` | `--case`, `--operator` | recorded in `metadata.json` |
| `-KeepFolder` | `--keep-folder` | keep the folder as well as the archive |
| `-Vss` | | also the main artifacts from each existing shadow copy |

Write to external media: on the system disk, the output overwrites free space where deleted
evidence may be. Without elevation it collects what it can and records the rest.

| Exit code | |
|---|---|
| `0` | complete |
| `1` | could not start |
| `2` | finished with gaps, interrupted or not elevated: read the manifest |
| `3` | PowerShell is in a restricted language mode; nothing was collected |
| `64` | wrong usage (Unix) |

## What it collects

[**docs/ARTIFACTS.md**](docs/ARTIFACTS.md) has every path, the question it answers and the parser
that reads it.

- **Windows, live:** processes with owner, hash and signature, network, named pipes, services,
  tasks, WMI subscriptions, sessions, autoruns.
- **Windows, disk:** registry, event logs, `$MFT`, `$J`, `$LogFile`, execution and user activity,
  persistence, browsers, remote access tools.
- **Linux, live:** `/proc`, deleted and in-memory programs, network, sessions, services, kernel,
  packages, containers.
- **Linux, disk:** a timeline of every file (bodyfile), logs and journal, accounts, persistence,
  histories, `/tmp` and similar, remote access tools.
- **macOS and FreeBSD:** a shorter list. On macOS, give Full Disk Access to the terminal.

Live captures go first. Windows files are read from a shadow copy made for the purpose and removed
at the end; without one, `reg save`, `wevtutil` and `esentutl` take over.

## The result

`<host>_<os>_<UTC>.zip` or `.tar.gz`, with its `.sha256`. **Copy that hash off the host.**

```
C/  or  [root]/                 files at their original paths
volatile/  or  live_response/   live captures
bodyfile/                       every file with its times (Unix)
collection_manifest.ndjson      one line per action: command, times, size, SHA-256, status, reason
metadata.json                   host, clock, privileges, hash of the script, outcome
manifest.sha256                 seals the manifest
```

`status` is `ok`, `degraded` (in part), `skipped` (not tried) or `error`. Whatever exists and was
not collected has a line that says why. The folder is deleted only once the archive is verified.

## Before using it

- **The archive is sensitive**: password hashes, saved credentials, tokens. It may also hold
  **malware**, from `/tmp` or recovered from memory.
- **An EDR may block it**, since reading SAM looks like credential theft. Agree on an exception
  beforehand: [docs/EDR_ALLOWLIST.md](docs/EDR_ALLOWLIST.md). Hashes are in [`SHA256SUMS`](SHA256SUMS).
- **It leaves traces**: execution, access times, and on Windows a temporary shadow copy that may
  push out the oldest one.
- **It has limits**: bodyfile 30 min, hashes of the disk 10 min (`full`), signatures 30 s, 20 MB per
  file in `/tmp`. What is cut short is in the manifest.
- **It does not collect** memory, `NTDS.dit`, the content of the recycle bin, or volumes that
  BitLocker has locked. With a rootkit, take memory or a disk image as well.
- **Artifact Engine** needs the profiles in [`contrib/artifact-engine`](contrib/artifact-engine). It
  does not read macOS or FreeBSD, nor the Windows live captures yet.

## Changing it

What is collected is in [`artifacts/`](artifacts), and goes into the scripts with:

```sh
python tools/build_catalog.py
pwsh -File tools/Get-ScriptHash.ps1 -Update
```

[docs/TESTING.md](docs/TESTING.md) has the tests.

**Next:** try it on real machines against KAPE and UAC; integrity of Linux packages; server roles
(web, containers, IIS, Exchange, SQL Server); [ESXi](docs/TESTING_ESXI.md).

## License

[PolyForm Noncommercial License 1.0.0](LICENSE) (source-available, non-commercial).
