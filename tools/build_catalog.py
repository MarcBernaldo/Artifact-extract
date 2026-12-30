"""Writes the artifact catalog (artifacts/<os>/*.yaml) into both collectors.

    python tools/build_catalog.py                       # after editing a definition
    python tools/build_catalog.py --check               # is everything up to date? (CI)
    python tools/build_catalog.py --engine <checkout>   # do the parsers named exist there?

The collectors stay self-contained: the list goes inside each script, between two markers,
and docs/ARTIFACTS.md is written from the same source. This runs where the tool is developed,
never on the host. Needs PyYAML. Run tools/Get-ScriptHash.ps1 -Update afterwards.
"""
import argparse
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PS1, SH = ROOT / "artifact-extract.ps1", ROOT / "artifact-extract.sh"
# Folder under artifacts/ -> how its ids begin. 'unix' is what the other three have in common.
SYSTEMS = {"windows": "win", "unix": "nix", "linux": "lin", "macos": "mac", "freebsd": "bsd"}
TITLES = {"windows": "Windows", "unix": "Every Unix", "linux": "Linux only", "macos": "macOS only", "freebsd": "FreeBSD only"}
TABLE = ROOT / "docs" / "ARTIFACTS.md"
BEGIN, END = "# >>> artifact catalog", "# <<< artifact catalog"
KINDS = {"windows": {"files", "hive", "system_hive", "event_logs", "builtin"}, "unix": {"files", "builtin"}}
# 'quick' is what every profile includes; the others add to it.
PROFILES = {"windows": ["quick", "full", "ransomware", "web", "dc"], "unix": ["quick", "full"]}
TOKENS = {"windows": ("%system32%", "%systemroot%", "%systemdrive%", "%programdata%", "%programfiles%", "%user%", "%services%",
                      "%volume%"),
          "unix": ("%user%", "/")}
KEYS = {"id", "question", "kind", "profiles", "admin", "history", "paths", "filter", "depth", "exclude", "max_mb", "attack", "parser"}
REQUIRED = {"id", "question", "paths", "attack", "parser"}


def load(system):
    """Every artifact of one system, with its defaults filled in; the list of mistakes."""
    items, wrong, seen = [], [], set()
    for path in sorted((ROOT / "artifacts" / system).glob("*.yaml")):
        for a in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
            where = f"{path.name}: {a.get('id', '?')}"
            problems = validate(a, system)
            if a.get("id") in seen:
                problems.append("repeated id")
            seen.add(a.get("id"))
            wrong += [f"{where}: {p}" for p in problems]
            items.append({"kind": "files", "profiles": ["quick"], "admin": False, "history": False,
                          "filter": [], "depth": 6, "exclude": "", "max_mb": "", **a})
    return items, wrong


def validate(a, system):
    out = []
    prefix = SYSTEMS[system]
    system = "windows" if system == "windows" else "unix"
    if set(a) - KEYS:
        out.append(f"unknown keys {sorted(set(a) - KEYS)}")
    if REQUIRED - set(a):
        return out + [f"missing {sorted(REQUIRED - set(a))}"]
    if not re.fullmatch(prefix + r"_[a-z0-9_]+", a["id"]):
        out.append(f"the id must be {prefix}_..., in lower case")
    if not str(a["question"]).strip():
        out.append("it answers no question")
    if not all(str(x).isascii() for x in [a["question"], *a["paths"], *a.get("filter", [])]):
        out.append("only ASCII: Windows PowerShell reads the script in the local code page")
    if a.get("kind", "files") not in KINDS[system]:
        out.append(f"unknown kind {a['kind']}")
    for p in a.get("profiles", []):
        if p not in PROFILES[system]:
            out.append(f"unknown profile {p}")
    if a.get("history") and system != "windows":
        out.append("only Windows has shadow copies")
    if {"depth", "exclude", "max_mb"} & set(a) and system != "unix":
        out.append("depth, exclude and max_mb are only honoured outside Windows")
    if "max_mb" in a and not (isinstance(a["max_mb"], int) and all(p.endswith("/") for p in a["paths"])):
        out.append("max_mb is a whole number, and for folders only")
    if not a["paths"]:
        out.append("no paths")
    sep = "\\" if system == "windows" else "/"
    for p in a["paths"]:
        if not p.startswith(TOKENS[system]):
            out.append(f"{p}: must start with one of {TOKENS[system]}")
        if system == "windows" and "*" in p and not re.fullmatch(r"%program(data|files)%\\[^*\\]*\*\\", p):
            out.append(f"{p}: a wildcard can only end the name of a folder of %programdata% or %programfiles%; others go in filter")
        if system == "unix" and re.search(r"[|'\"`$\\\n]" if "*" not in p else r"[\s|'\"`$\\]", p):
            out.append(f"{p}: character the shell would interpret")
        if a.get("filter") and not p.endswith(sep):
            out.append(f"{p}: a filter needs a folder, ending in {sep}")
    for f in [*a.get("filter", []), a.get("exclude", "")]:
        if system == "unix" and re.search(r"[\s|'\"`$\\]", f):
            out.append(f"{f}: character the shell would interpret")
    for t in a["attack"]:
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", t):
            out.append(f"{t} is not an ATT&CK technique")
    return out


def quote(text):
    return "'" + text.replace("'", "''") + "'"


def render_windows(items):
    lines = ["$script:Catalog = @("]
    for a in items:
        lines.append(f"    # {a['id']}: {a['question']}")
        for p in a["paths"]:
            kind = a["kind"] if a["kind"] != "files" else "tree" if p.endswith("\\") else "file"
            entry = [f"Id = {quote(a['id'])}", f"Kind = {quote(kind)}", f"Path = {quote(p.rstrip(chr(92)))}"]
            if a["filter"]:
                entry.append("Filter = " + ", ".join(quote(f) for f in a["filter"]))
            if a["profiles"] != ["quick"]:
                entry.append("Profiles = " + ", ".join(quote(f) for f in a["profiles"]))
            entry += [f"{k} = $true" for k, v in (("Admin", a["admin"]), ("History", a["history"])) if v]
            lines.append("    @{ " + "; ".join(entry) + " }")
    return lines + [")"]


def render_unix(catalogs):
    # system|kind|admin|profiles|depth|filter|exclude|max_mb|path
    lines = ["catalog() {", "    cat <<'EOF_CATALOG'"]
    for system, a in [(system, a) for system, items in catalogs.items() for a in items]:
        lines.append(f"# {a['id']}: {a['question']}")
        for p in a["paths"]:
            tree = p.endswith("/")
            lines.append("|".join([system, "tree" if tree else "file", "1" if a["admin"] else "0", ",".join(a["profiles"]),
                                   str(a["depth"]) if tree else "", " ".join(a["filter"]), a["exclude"], str(a["max_mb"]), p.rstrip("/")]))
    return lines + ["EOF_CATALOG", "}"]


def embed(text, block):
    pattern = re.compile(rf"^{re.escape(BEGIN)}.*?\n.*?^{re.escape(END)}$", re.S | re.M)
    if len(pattern.findall(text)) != 1:
        sys.exit("the catalog markers are missing or repeated")
    body = "\n".join([f"{BEGIN} (generated by tools/build_catalog.py from artifacts/ - do not edit here)", *block, END])
    return pattern.sub(lambda _: body, text)


def table(catalogs):
    out = ["# What is collected", "",
           "Generated by `tools/build_catalog.py` from [`artifacts/`](../artifacts). Do not edit.", "",
           "This is the disk side. The live captures are commands, not files, and are in the scripts.", "",
           "**Profile** `quick` is part of every profile. **Admin** is what is only tried with",
           "administrator or root rights. **History** is also taken from each existing shadow copy with",
           "`-Vss`. **Parser** is the Artifact Engine table that reads it; an empty one is collected but",
           "nobody reads it yet.", ""]
    for system, items in catalogs.items():
        gaps = sum(1 for a in items if not a["parser"])
        out += [f"## {TITLES[system]}", "", f"{len(items)} artifacts, {gaps} without a parser.", "",
                "| Artifact | Question | Paths | Profile | Admin | " + ("History | " if system == "windows" else "") + "ATT&CK | Parser |",
                "|---|---|---|---|---|" + ("---|" if system == "windows" else "") + "---|---|"]
        for a in items:
            what = "<br>".join(f"`{p}`" for p in a["paths"])
            if a["filter"]:
                what += "<br>only " + ", ".join(f"`{f}`" for f in a["filter"])
            if a["exclude"]:
                what += f"<br>except `{a['exclude']}`"
            if a["max_mb"]:
                what += f"<br>files up to {a['max_mb']} MB"
            row = [f"`{a['id']}`", a["question"], what, ", ".join(a["profiles"]), "yes" if a["admin"] else ""]
            if system == "windows":
                row.append("yes" if a["history"] else "")
            row += [", ".join(a["attack"]), ", ".join(a["parser"] or [])]
            out.append("| " + " | ".join(row) + " |")
        out.append("")
    return "\n".join(out)


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--check", action="store_true")
    args.add_argument("--engine", type=Path)
    args = args.parse_args()

    catalogs, wrong = {}, []
    for system in SYSTEMS:
        catalogs[system], problems = load(system)
        wrong += problems
    # Every profile offered must do something, and the scripts must accept exactly these.
    used = {p for a in catalogs["windows"] for p in a["profiles"]}
    wrong += [f"profile {p} adds nothing" for p in PROFILES["windows"] if p not in used]
    ps1, sh = (p.read_text(encoding="utf-8") for p in (PS1, SH))
    if "[ValidateSet(" + ", ".join(map(quote, PROFILES["windows"])) + ")]" not in ps1:
        wrong.append("the -Profile values in artifact-extract.ps1 are not the ones here")
    if 'case "$PROFILE" in ' + "|".join(PROFILES["unix"]) + ")" not in sh:
        wrong.append("the --profile values in artifact-extract.sh are not the ones here")
    if args.engine:
        known = {p.stem for p in args.engine.glob("src/artifact_engine/data/parsers/*/*.yaml")}
        wrong += [f"{a['id']}: Artifact Engine has no parser {p}" for items in catalogs.values()
                  for a in items for p in a["parser"] or [] if p not in known]
    if wrong:
        sys.exit("\n".join(wrong))

    active = {system: [a for a in items if a["kind"] != "builtin"] for system, items in catalogs.items()}
    outputs = {PS1: embed(ps1, render_windows(active.pop("windows"))),
               SH: embed(sh, render_unix(active)),
               TABLE: table(catalogs)}
    stale = [p for p, text in outputs.items() if not p.is_file() or p.read_text(encoding="utf-8") != text]
    if args.check and stale:
        sys.exit("out of date, run tools/build_catalog.py: " + ", ".join(p.name for p in stale))
    for p in stale:
        p.write_text(outputs[p], encoding="utf-8", newline="\n")
        print(f"written {p.relative_to(ROOT)}")
    print("catalog: " + ", ".join(f"{len(items)} {system}" for system, items in catalogs.items()))


if __name__ == "__main__":
    main()
