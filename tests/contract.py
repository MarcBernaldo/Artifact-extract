"""Does Artifact Engine read what the collector writes?

    python tests/contract.py <Artifact-Engine checkout> <folder holding one extracted collection>

Detects the collection with the engine's own detector and the profiles in contrib/, then, on a
Linux one, runs the engine's own handlers and checks two things: the tables that every host
should fill have rows, and every live capture was opened by some handler or is listed below as
known to have no reader. Needs the engine's Python dependencies, none of its external tools.
"""
import csv
import importlib
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import yaml

engine, holder = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
sys.path.insert(0, str(engine / "src"))
from artifact_engine.core.detector import detect_machines  # noqa: E402
from artifact_engine.core.runner import HandlerSkip  # noqa: E402
from artifact_engine.models import ProfileManifest  # noqa: E402

HANDLERS = ("process_network firewall kernel logins machineinfo packages services sessions storage "
            "proc_identity proc_anomalies recovered_exe hashes tasks containers ebpf exfil_commands bodyfile").split()
# Every host has these, whatever it runs.
MUST_HAVE_ROWS = ("art_process_network art_process_identity art_routes art_machine_info "
                  "art_packages art_services art_storage art_tasks art_kernel_modules art_bodyfile").split()
# Collected for the analyst; Artifact Engine has no reader for them yet.
NO_READER = {
    "network/ip_route_show_table_all.txt", "process/ps_-ef.txt", "process/ps_auxwww.txt",
    "process/proc.sha256", "process/proc_internals.sha256", "process/hash_running_processes.sha256",
    "process/lsof_-nPl.txt", "system/date_utc.txt", "system/uname_-a.txt",
    "system/uptime.txt", "system/last_-a_-F.txt", "system/uid0_accounts.txt",
    "system/crontabs.txt", "system/systemctl_list-unit-files.txt", "system/journal.json",
    "system/auditd.txt", "system/staging_recent.txt", "packages/apk_info_-v.txt",
    "containers/docker_container_ls_--all_--size.txt", "containers/docker_image_ls_--all.txt",
    "containers/podman_container_ls_--all_--size.txt", "containers/podman_image_ls_--all.txt",
}

failures = []


def check(ok, what, detail=""):
    print(f"  {'PASS' if ok else 'FAIL'}  {what} {'' if ok else detail}")
    if not ok:
        failures.append(what)
        if os.environ.get("GITHUB_ACTIONS"):
            print(f"::error::{what} {detail}")


# In the order the engine tries them: by file name.
files = {p.name: p for d in (engine / "src/artifact_engine/data/profiles",
                             Path(__file__).resolve().parents[1] / "contrib/artifact-engine")
         for p in d.glob("*.yaml")}
profiles = [ProfileManifest(**yaml.safe_load(files[n].read_text(encoding="utf-8"))) for n in sorted(files)]
machines = detect_machines(holder, profiles)
check(len(machines) == 1, "one machine detected", str([(m.name, m.profile_id) for m in machines]))
if len(machines) != 1:
    sys.exit(1)
m = machines[0]
folder = next(p for p in holder.iterdir() if p.is_dir()).name
host = folder.rsplit(f"_{m.os}_", 1)[0]
check(m.profile_id == f"artifact_extract_{m.os}", "by its own profile", m.profile_id)
check(m.name == host, "with its clean host name", f"{m.name!r}, expected {host!r}")

if m.os == "linux":
    if (m.path / "hash_executables").is_dir():
        MUST_HAVE_ROWS.append("art_executable_hashes")
    if any(m.path.glob("live_response/process/proc/*/recovered_exe")):
        MUST_HAVE_ROWS += ["art_recovered_exe", "alert_process_anomalies"]
    lr = m.path / "live_response"
    opened = set()

    def audit(event, args):
        if event == "open" and isinstance(args[0], (str, os.PathLike)):
            opened.add(os.path.abspath(os.fspath(args[0])))

    sys.addaudithook(audit)
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        for name in HANDLERS:
            ctx = SimpleNamespace(evidence=m.path, out=out, internal_networks=(), params={}, machine=m,
                                  assets=engine / "src/artifact_engine/data/assets")
            try:
                importlib.import_module(f"artifact_engine.handlers.lin_{name}").run(ctx)
            except HandlerSkip as why:
                print(f"        lin_{name}: skipped, {why}")
            except Exception as error:  # one broken handler must not hide the others
                check(False, f"lin_{name} runs", repr(error))
        for table in MUST_HAVE_ROWS:
            f, rows = out / f"{table}.csv", 0
            if f.is_file():
                with f.open(encoding="utf-8-sig", newline="") as h:
                    rows = max(sum(1 for _ in csv.reader(h)) - 1, 0)
            check(rows > 0, f"{table} has rows", str(rows))
            if rows:
                print(f"        {rows}")
        for f in sorted(out.iterdir()):
            print(f"        {f.name}")
    captures = {p.relative_to(lr).as_posix(): p for p in lr.rglob("*") if p.is_file()
                and "process/proc/" not in p.as_posix()}
    unread = {rel for rel, p in captures.items() if os.path.abspath(p) not in opened} - NO_READER
    check(not unread, "every live capture has a reader or is listed as having none", str(sorted(unread)))

print(f"\n{len(failures)} failure(s)" if failures else "\nAll tests passed")
sys.exit(bool(failures))
