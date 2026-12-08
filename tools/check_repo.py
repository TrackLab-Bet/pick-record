#!/usr/bin/env python3
"""Byte checks for the TrackLab pick record repo (team#532). Python 3 standard library and git only.

    python3 tools/check_repo.py                  # from the repo root; exit 0 = OK, 1 = a problem (listed)
    python3 tools/check_repo.py --from BEFORE    # also check every commit in BEFORE..HEAD (CI: the pushed range)

* ``.gitattributes`` is exactly ``* -text`` (no eol, no LFS filter, no export-subst, no ident);
* ``git check-attr`` shows ``text: unset`` and no ``filter`` for every tracked file, and no file is an LFS pointer;
* ``manifest.csv`` has exactly the columns seq,path,sha256,prev,kind,race,race_date,course,off_time,frozen_at,
  key_fingerprint,ots_status,ots_block,ots_block_time;
* every row's file, in the working tree and in HEAD, has that SHA-256; seq runs 1, 2, 3 ... and each prev is the
  previous row's sha256 (64 zeros for seq 1);
* ``ots_status`` is empty or pending, anchored, late or failed; anchored and late rows have ``ots_block``,
  ``ots_block_time`` and a ``.ots`` file (team#533);
* once seq 2 (the ``rules`` file) is lodged, ``RULES.md`` in the working tree and in HEAD has its ``rules_sha256``;
* append-only (team#532): compared with each parent commit, HEAD (or each commit in BEFORE..HEAD) keeps every manifest
  row, never lowers the top seq, changes no column of an existing row except ots_status, ots_block and
  ots_block_time, and never changes a final (anchored, late, failed) ots_status. Git cannot show a rewrite of the
  whole history. Neither verify.py nor OpenTimestamps can detect that the newest files were cut if the whole
  history was rewritten; catching that needs an earlier clone, or a .ots proof saved earlier, to compare against.

Signatures, key rules and OpenTimestamps proofs are checked by verify.py (team#537).
"""

import csv
import io
import json
import hashlib
import subprocess
import sys
from pathlib import Path

COLUMNS = ["seq", "path", "sha256", "prev", "kind", "race", "race_date", "course", "off_time", "frozen_at",
           "key_fingerprint", "ots_status", "ots_block", "ots_block_time"]
GENESIS = "0" * 64
MUTABLE = ("ots_status", "ots_block", "ots_block_time")
FINAL = ("anchored", "late", "failed")


def git(*args) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def git_try(*args):
    """git's stdout, or None when the command fails (a path that is not in a commit, a bad ref)."""
    out = subprocess.run(["git", *args], capture_output=True)
    return out.stdout if out.returncode == 0 else None


def manifest_at(commit):
    data = git_try("show", f"{commit}:manifest.csv")
    return list(csv.DictReader(io.StringIO(data.decode("utf-8")))) if data is not None else []


def top_seq(rows):
    seqs = [int(r["seq"]) for r in rows if str(r.get("seq", "")).isdigit()]
    return max(seqs) if seqs else 0


def append_only(old, new, where):
    """The record is append-only (team#532): same rules as racing/pick_record/history.py on the site."""
    problems = []
    if len(new) < len(old):
        problems.append(f"{where}: manifest.csv lost {len(old) - len(new)} row(s) ({len(old)} -> {len(new)}); "
                        "the record is append-only")
    if top_seq(new) < top_seq(old):
        problems.append(f"{where}: top seq went down from {top_seq(old)} to {top_seq(new)}; the record is append-only")
    for before, after in zip(old, new):
        changed = sorted(k for k in set(before) | set(after) if k not in MUTABLE and before.get(k) != after.get(k))
        if changed:
            problems.append(f"{where}: seq {before.get('seq')}: an existing manifest row changed ({', '.join(changed)})")
        if before.get("ots_status") in FINAL and after.get("ots_status") != before.get("ots_status"):
            problems.append(f"{where}: seq {before.get('seq')}: ots_status {before['ots_status']} is final but became "
                            f"{after.get('ots_status')!r}")
    return problems


def history_problems(since=None):
    if since:
        listed = git_try("rev-list", f"{since}..HEAD")
        if listed is None:
            return [f"cannot list commits {since}..HEAD"]
        commits = listed.decode().split()
    else:
        commits = [git("rev-parse", "HEAD").decode().strip()]
    problems = []
    for commit in commits:
        parents = git("rev-list", "--parents", "-n", "1", commit).decode().split()[1:]
        new = manifest_at(commit)
        for parent in parents:
            problems += append_only(manifest_at(parent), new, f"commit {commit[:12]} vs {parent[:12]}")
    return problems


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    since = None
    if argv[:1] == ["--from"] and len(argv) == 2:
        since = argv[1]
    elif argv:
        print("usage: python3 tools/check_repo.py [--from BEFORE]")
        return 2
    problems = []
    attrs = Path(".gitattributes")
    if not attrs.is_file() or attrs.read_bytes() != b"* -text\n":
        problems.append(".gitattributes must be exactly '* -text' followed by one newline")
    files = [f for f in git("ls-files", "-z").decode().split("\0") if f]
    for line in git("check-attr", "text", "filter", "--", *files).decode().splitlines():
        path, attr, value = line.rsplit(": ", 2)
        if attr == "text" and value.strip() != "unset":
            problems.append(f"{path}: text is {value.strip()}, must be unset")
        if attr == "filter" and value.strip() != "unspecified":
            problems.append(f"{path}: filter {value.strip()} is not allowed (no LFS)")
    for f in files:
        p = Path(f)
        if p.is_file() and p.read_bytes()[:40].startswith(b"version https://git-lfs"):
            problems.append(f"{f}: is a Git LFS pointer")
    rows = []
    if not Path("manifest.csv").is_file():
        problems.append("manifest.csv is missing")
    else:
        with open("manifest.csv", newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames != COLUMNS:
                problems.append(f"manifest.csv columns {reader.fieldnames} must be exactly {COLUMNS}")
            else:
                rows = list(reader)
    prev = GENESIS
    for n, row in enumerate(rows, start=1):
        if row["seq"] != str(n):
            problems.append(f"manifest row {n}: seq {row['seq']}, expected {n}")
        if row["prev"] != prev:
            problems.append(f"seq {row['seq']}: prev is not the sha256 of seq {n - 1}")
        work = hashlib.sha256(Path(row["path"]).read_bytes()).hexdigest() if Path(row["path"]).is_file() else None
        in_head = git_try("show", f"HEAD:{row['path']}")
        head = hashlib.sha256(in_head).hexdigest() if in_head is not None else None
        if work is None:
            problems.append(f"seq {row['seq']}: {row['path']} is missing from the working tree")
        elif work != row["sha256"]:
            problems.append(f"seq {row['seq']}: {row['path']} in the working tree does not match its sha256")
        if head is None:
            problems.append(f"seq {row['seq']}: {row['path']} is missing from HEAD")
        elif head != row["sha256"]:
            problems.append(f"seq {row['seq']}: {row['path']} in HEAD does not match its sha256")
        prev = row["sha256"]
        status = row["ots_status"]
        if status not in ("", "pending", "anchored", "late", "failed"):
            problems.append(f"seq {row['seq']}: ots_status {status!r} is not pending, anchored, late or failed")
        if status in ("anchored", "late") and not (row["ots_block"].isdigit() and row["ots_block_time"]
                                                   and Path(row["path"] + ".ots").is_file()):
            problems.append(f"seq {row['seq']}: {status} needs ots_block, ots_block_time and {row['path']}.ots")
        if row["kind"] == "rules" and Path(row["path"]).is_file():
            want = json.loads(Path(row["path"]).read_bytes()).get("rules_sha256")
            for where, data in (("working tree", Path("RULES.md").read_bytes() if Path("RULES.md").is_file() else b""),
                                ("HEAD", git_try("show", "HEAD:RULES.md") or b"")):
                if hashlib.sha256(data).hexdigest() != want:
                    problems.append(f"RULES.md in the {where} is not the one seq {row['seq']} hashes")
    problems += history_problems(since)
    for p in problems:
        print(f"FAIL {p}")
    print("REPO OK" if not problems else f"REPO FAILED: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
