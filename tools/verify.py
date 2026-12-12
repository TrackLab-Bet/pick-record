#!/usr/bin/env python3
"""verify.py: an independent check of the TrackLab pick record (team#537, part of team#530).

Public tools only: the Python 3 standard library and `ssh-keygen` (signatures). It reads the `.ots` proofs itself
and checks Bitcoin block headers against blockstream.info and mempool.space; it does not call git or `ots`. Network:
only with --live (the two explorers) and, by default, to read the public race list from the site's /results/<date>/
pages (offline: give --race-list FILE, or --recorded-results DIR with saved pages, or --no-race-list).

    python3 tools/verify.py [--repo .] [--race-list FILE | --recorded-results DIR | --no-race-list]
                            [--site-base URL] [--recorded-explorers FILE] [--live] [--counts-out FILE]
                            [--no-ots] [--expect-counts FILE]

What it checks, from the working tree of a clone:
  * bytes: every lodged file is canonical JSON (no CR, no BOM, one line, one final newline), its SHA-256 matches
    manifest.csv, and every key is on the public allowlist;
  * chain: seq runs 1, 2, 3 ... with no gap and no fork (two files with the same seq or prev), and each prev is the
    hash of the file before (64 zeros for seq 1);
  * signatures: each .sig is checked with `ssh-keygen -Y verify -n tracklab-card` against the key declared in the
    chain at that point (seq 1 is the key declaration, seq 2 the rules file; rotations and revocations follow);
  * timestamps: each .ots is parsed, must be for that file's SHA-256 and must be completed in a Bitcoin block; the
    block's merkle root must match the one the proof commits to. The block comes from --recorded-explorers (offline)
    or, with --live, from blockstream.info and mempool.space, which must agree. A card whose block time is at or
    after its off (the earlier of frozen_at + 140 minutes and off_time) is late;
  * race list: every race on the public race list must have a card (or a lodged race_void result). By default the
    list is read from the site's /results/<date>/ page for each logged day (the race cards' data-course, data-venue
    and data-time); --race-list FILE (JSON rows of date, course, off_time) and --recorded-results DIR (saved pages)
    are for tests and fixtures. A race without a card is listed as not lodged.
  * a results page that was read but gave no race cards (QA's #537 follow-up): if the page is not one of the
    site's recognised states, the check fails ("no race cards recognised"); if the page is the site's "No results
    yet" state, or lists only races waiting for a result as compact rows (UI-library page), a WARNING says the
    race-list check is incomplete for that day and the exit code is unchanged.
  * git history (QA's #537 follow-up): this check reads the working tree only. On VERIFY OK a note says that
    detecting the newest files being deleted together with their manifest rows needs the full git history, and
    gives the command (tools/check_repo.py --from the root commit).
  * forks: two files with the same seq or prev. The check fails, naming the fork, and every race on which the two
    sides differ counts as a miss (RULES.md 9; Ed, team#530 7495035788).

It prints a counts object as JSON (fixed key order, 2-space indent, one final newline). Exit 0 = no problem, 1 = a
problem (each one is printed on stderr as "FAIL <file>: <what>").
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import html.parser
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
import unicodedata
import urllib.request
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from pathlib import Path

FORMAT = "tracklab-card/1"
GENESIS = "0" * 64
NAMESPACE = "tracklab-card"
PRINCIPAL = "tracklab"
MANIFEST_COLUMNS = ["seq", "path", "sha256", "prev", "kind", "race", "race_date", "course", "off_time", "frozen_at",
                    "key_fingerprint", "ots_status", "ots_block", "ots_block_time"]
CHAIN_KEYS = {"format", "kind", "seq", "prev"}
ALLOWED_KEYS = {
    "card": CHAIN_KEYS | {"race", "race_date", "course", "off_time", "frozen_at", "model", "status", "grade",
                          "pick", "runners"},
    "day": CHAIN_KEYS | {"race_date", "races"},
    "result": CHAIN_KEYS | {"race", "card", "outcome"},
    "key": CHAIN_KEYS | {"algorithm", "public_key", "fingerprint", "valid_from", "replaces"},
    "revoke": CHAIN_KEYS | {"fingerprint", "revoked_from"},
    "rules": CHAIN_KEYS | {"rules_sha256"},
}
RUNNER_KEYS = {"runner", "horse", "score", "nr"}
DAY_RACE_KEYS = {"race", "course", "off_time"}
# team#537 (Product 7501420036): result files will carry date, course and off_time (a #531 follow-up to the writer).
# They are optional here: a result without them is still valid, and is matched by race id or the day-file listing.
RESULT_OPTIONAL_KEYS = {"date", "race_date", "course", "off_time"}
SITE_BASE = "https://tracklab.bet"
OUTCOMES = ("won", "placed", "missed", "nr_void", "race_void", "moved")
FILE_RE = re.compile(r"^log/\d{4}-\d{2}-\d{2}/(\d{6})-([a-z]+)\.json$")
EXPLORERS = ("https://blockstream.info/api", "https://mempool.space/api")
FREEZE_LEAD = timedelta(minutes=140)  # standalone on purpose; a test keeps it equal to the site's lead
COUNTS_VERSION = 1


class Problem(Exception):
    pass


# --- canonical bytes ---------------------------------------------------------------------------------------------

def _no_float(text):
    raise Problem(f"float: number {text} is a float; only integers are allowed")


def _sorted_pairs(pairs):
    keys = [k for k, _ in pairs]
    if keys != sorted(keys):
        raise Problem("unsorted-keys: keys are not in sorted order")
    if len(set(keys)) != len(keys):
        raise Problem("duplicate-key: a key repeats")
    return dict(pairs)


def _check_value(v, path):
    if isinstance(v, float):
        raise Problem(f"float: {path} is a float")
    if isinstance(v, str) and unicodedata.normalize("NFC", v) != v:
        raise Problem(f"nfc: {path} is not in Unicode NFC")
    if isinstance(v, list):
        for i, x in enumerate(v):
            _check_value(x, f"{path}[{i}]")
    if isinstance(v, dict):
        for k, x in v.items():
            _check_value(x, f"{path}.{k}")


def canonical_bytes(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode()


def parse_canonical(data: bytes) -> dict:
    if data.startswith(b"\xef\xbb\xbf"):
        raise Problem("bom: the file starts with a UTF-8 byte order mark")
    if b"\r" in data:
        raise Problem("crlf: the file has a carriage return (CRLF copy)")
    if not data.endswith(b"\n") or data.endswith(b"\n\n"):
        raise Problem("final-newline: the file must end with exactly one newline")
    if b"\n" in data[:-1]:
        raise Problem("one-line: the JSON object must be on one line")
    try:
        obj = json.loads(data.decode("utf-8"), parse_float=_no_float, parse_constant=_no_float,
                         object_pairs_hook=_sorted_pairs)
    except Problem:
        raise
    except (ValueError, UnicodeDecodeError) as exc:
        raise Problem(f"json: not valid JSON ({exc})") from None
    if not isinstance(obj, dict):
        raise Problem("object: a file is one JSON object")
    _check_value(obj, "$")
    if canonical_bytes(obj) != data:
        raise Problem("canonical: the bytes are not the canonical serialisation")
    return obj


def check_allowlist(obj: dict) -> None:
    kind = obj.get("kind")
    if kind not in ALLOWED_KEYS:
        raise Problem(f"kind: {kind!r} has no allowlist")
    allowed = ALLOWED_KEYS[kind] | (RESULT_OPTIONAL_KEYS if kind == "result" else set())
    extra = sorted(set(obj) - allowed)
    if extra:
        raise Problem(f"allowlist: key(s) {extra} are not allowed in a {kind} file")
    missing = sorted(ALLOWED_KEYS[kind] - set(obj))
    if missing:
        raise Problem(f"fields: a {kind} file needs {missing}")
    nested = {"card": ("runners", RUNNER_KEYS), "day": ("races", DAY_RACE_KEYS)}.get(kind)
    if nested:
        field, allowed = nested
        for i, item in enumerate(obj[field] if isinstance(obj[field], list) else []):
            if not isinstance(item, dict):
                raise Problem(f"fields: {field}[{i}] must be an object")
            extra = sorted(set(item) - allowed)
            if extra:
                raise Problem(f"allowlist: {field}[{i}]: key(s) {extra} are not allowed")
    if kind == "result" and obj["outcome"] not in OUTCOMES:
        raise Problem(f"outcome: {obj['outcome']!r} is not one of {OUTCOMES}")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(public_key: str) -> str:
    blob = base64.b64decode(public_key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


# --- signatures --------------------------------------------------------------------------------------------------

def ssh_verify(data: bytes, sig: bytes, public_key: str) -> bool:
    with tempfile.TemporaryDirectory(prefix="verify-") as tmp:
        signers = Path(tmp) / "allowed_signers"
        signers.write_text(f'{PRINCIPAL} namespaces="{NAMESPACE}" {public_key}\n', encoding="ascii")
        sig_path = Path(tmp) / "file.sig"
        sig_path.write_bytes(sig)
        out = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", PRINCIPAL, "-n", NAMESPACE,
                              "-s", str(sig_path)], input=data, capture_output=True, timeout=30, check=False)
        return out.returncode == 0


def signature_public_key(sig: bytes) -> str | None:
    try:
        lines = sig.decode("ascii").strip().splitlines()
        if lines[0] != "-----BEGIN SSH SIGNATURE-----" or lines[-1] != "-----END SSH SIGNATURE-----":
            return None
        blob = base64.b64decode("".join(lines[1:-1]))
        if blob[:6] != b"SSHSIG":
            return None
        (n,) = struct.unpack(">I", blob[10:14])
        key_blob = blob[14:14 + n]
        (m,) = struct.unpack(">I", key_blob[:4])
        return f"{key_blob[4:4 + m].decode()} {base64.b64encode(key_blob).decode()}"
    except (ValueError, IndexError, struct.error, UnicodeDecodeError):
        return None


# --- OpenTimestamps ----------------------------------------------------------------------------------------------

OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
PENDING_TAG = bytes.fromhex("83dfe30d2ef90c8e")
BITCOIN_TAG = bytes.fromhex("0588960d73d71901")


class Reader:
    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def read(self, n: int) -> bytes:
        if self.at + n > len(self.data):
            raise Problem("ots: the proof ends early")
        out = self.data[self.at:self.at + n]
        self.at += n
        return out

    def varuint(self) -> int:
        value, shift = 0, 0
        while True:
            b = self.read(1)[0]
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7

    def varbytes(self) -> bytes:
        return self.read(self.varuint())


def ots_parse(data: bytes) -> dict:
    """{'digest': hex, 'bitcoin': [(height, merkle root hex as explorers print it)], 'pending': [calendar uri]}."""
    r = Reader(data)
    if r.read(len(OTS_MAGIC)) != OTS_MAGIC:
        raise Problem("ots: not an OpenTimestamps proof")
    if r.read(1) != b"\x01":
        raise Problem("ots: unsupported proof version")
    op = r.read(1)
    if op != b"\x08":
        raise Problem("ots: the file digest is not SHA-256")
    digest = r.read(32)
    bitcoin, pending = [], []

    def stamp(msg: bytes, depth: int = 0) -> None:
        if depth > 256:
            raise Problem("ots: the proof is too deep")

        def one(tag: bytes) -> None:
            if tag == b"\x00":
                att = r.read(8)
                payload = r.varbytes()
                if att == BITCOIN_TAG:
                    bitcoin.append((Reader(payload).varuint(), msg[::-1].hex()))
                elif att == PENDING_TAG:
                    pending.append(Reader(payload).varbytes().decode("utf-8", "replace"))
                return
            if tag == b"\xf0":
                result = msg + r.varbytes()
            elif tag == b"\xf1":
                result = r.varbytes() + msg
            elif tag == b"\xf2":
                result = msg[::-1]
            elif tag == b"\xf3":
                result = msg.hex().encode()
            elif tag == b"\x08":
                result = hashlib.sha256(msg).digest()
            elif tag == b"\x02":
                result = hashlib.sha1(msg).digest()
            elif tag == b"\x03":
                result = hashlib.new("ripemd160", msg).digest()
            else:
                raise Problem(f"ots: unknown operation 0x{tag.hex()}")
            stamp(result, depth + 1)

        tag = r.read(1)
        while tag == b"\xff":
            one(r.read(1))
            tag = r.read(1)
        one(tag)

    stamp(digest)
    if r.at != len(data):
        raise Problem("ots: trailing bytes after the proof")
    return {"digest": digest.hex(), "bitcoin": sorted(set(bitcoin)), "pending": sorted(set(pending))}


def utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")


class Blocks:
    def __init__(self, recorded: dict | None, live: bool):
        self.recorded = recorded
        self.live = live
        self.cache: dict[int, dict] = {}

    @staticmethod
    def _get(url: str):
        req = urllib.request.Request(url, headers={"User-Agent": "tracklab-verify/1"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = resp.read().decode()
        try:
            return json.loads(body)
        except ValueError:
            return body.strip()

    def block(self, height: int) -> dict:
        """{'merkle_root', 'time' (UTC naive)} for a block, from the recorded answers or two live explorers."""
        if height in self.cache:
            return self.cache[height]
        if self.recorded is not None and str(height) in self.recorded:
            rec = self.recorded[str(height)]
            answers = []
            for base in EXPLORERS:
                h = rec.get(f"{base}/block-height/{height}")
                info = rec.get(f"{base}/block/{h}") if h else None
                if not isinstance(info, dict) or info.get("height") != height:
                    raise Problem(f"ots: recorded explorers have no usable answer for block {height} from {base}")
                answers.append(info)
        elif self.live:
            answers = []
            for base in EXPLORERS:
                h = self._get(f"{base}/block-height/{height}")
                answers.append(self._get(f"{base}/block/{h}"))
        else:
            raise Problem(f"ots: no recorded Bitcoin block {height}; give --recorded-explorers or --live")
        seen = {(a["merkle_root"], int(a["timestamp"])) for a in answers}
        if len(answers) < 2:
            raise Problem(f"ots: block {height} needs two explorers")
        if len(seen) != 1:
            raise Problem(f"ots: the explorers disagree about block {height}")
        root, ts = seen.pop()
        out = {"merkle_root": root, "time": datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)}
        self.cache[height] = out
        return out


# --- the public race list ----------------------------------------------------------------------------------------

def course_key(text: str) -> str:
    """A course as a slug, so the site's data-course (course_norm, e.g. ffos_las) and the lodged course ("Ffos Las")
    compare equal."""
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "_", text).strip("_")


def uk_zone():
    try:
        return ZoneInfo("Europe/London")
    except ZoneInfoNotFoundError:
        raise Problem("race list: the Europe/London time zone data is missing (install tzdata)") from None


def uk_hhmm_to_utc(day: str, hhmm: str) -> str:
    """A UK local off time (HHMM, as the results page shows it) on a UK date -> YYYY-MM-DDTHH:MM:SSZ."""
    local = datetime.strptime(day + hhmm, "%Y-%m-%d%H%M").replace(tzinfo=uk_zone())
    return local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Races the site lists on its results page but not as race cards: the current page's "Waiting for results"
# entries are cards too (awaiting), but the UI-library page lists them as compact `ui-result-row`s, which carry no
# course or off time. With no race cards and only these rows, the page is recognised but the race list is incomplete.
WAITING_ROWS = re.compile(r'class="[^"]*\bui-result-row\b')
# Printed after VERIFY OK (QA's #537 follow-up): this check reads the working tree only.
HISTORY_NOTE = (
    "NOTE: this check reads the files in this working tree only. If the newest files were deleted together with",
    "their manifest rows, the remaining record is still consistent, so this check cannot see it. Detecting that",
    "needs the full git history: use a full clone, not --depth (a shallow clone: git fetch --unshallow), then from",
    "the repo root run  python3 tools/check_repo.py --from $(git rev-list --max-parents=0 HEAD)",
    "which compares manifest.csv in every commit with its parent. Git cannot show a rewrite of the whole history.",
    "Neither verify.py nor OpenTimestamps can detect that the newest files were cut if the whole history was",
    "rewritten. Catching that needs an earlier clone, or a .ots proof saved earlier, to compare against.",
    "An offline verify must use --recorded-explorers (or --live) for the Bitcoin anchor check. With --no-ots, a",
    "copy whose anchor came late still passes.",
)

# The site's results page with no races at all shows its empty-state element (QA's #537 follow-up, tightened to the
# template markers, not the words "No results yet" anywhere on the page):
# * current page, templates/racing/v2_results.html: <div class="results-empty m-pad"> ... <p>No results yet</p>
# * UI-library page, templates/racing/library/races_results.html -> templates/cotton/result_card.html empty=1:
#   <article class="ui-card ui-result-card ui-result-card--empty" data-state="empty">
EMPTY_MARKERS = ("results-empty", "ui-result-card--empty")


class _EmptyState(html.parser.HTMLParser):
    """True if an element carries one of the empty-state classes as a whole class token."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.found = False

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name == "class" and value and set(value.split()) & set(EMPTY_MARKERS):
                self.found = True


def is_empty_state_page(page: str) -> bool:
    parser = _EmptyState()
    parser.feed(page)
    return parser.found


class _RaceCards(html.parser.HTMLParser):
    """The race cards on /results/<date>/. Two page versions exist:
    * the current page: <div class="result-card" data-course=course_norm data-venue=course data-time=UK HHMM ...>
    * the UI-library page: <article class="ui-card ui-result-card" data-event-id data-venue=course>, with the UK off
      time as the text of <span class="ui-result-card__time">HH:MM</span>.
    A card marked "Race void" on the page is kept (it still needs a card or a race_void result in the record)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.cards: list[dict] = []
        self._in_time = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        classes = (a.get("class") or "").split()
        if "result-card" in classes and ("data-course" in a or "data-venue" in a):
            self.cards.append({"course": a.get("data-course") or "", "venue": a.get("data-venue") or "",
                               "time": a.get("data-time") or "", "race": a.get("data-event-id") or ""})
        elif "ui-result-card" in classes and a.get("data-state") != "empty" and \
                ("data-venue" in a or "data-event-id" in a):
            self.cards.append({"course": "", "venue": a.get("data-venue") or "", "time": "",
                               "race": a.get("data-event-id") or ""})
        elif "ui-result-card__time" in classes and self.cards:
            self._in_time = 1

    def handle_endtag(self, tag):
        self._in_time = 0

    def handle_data(self, data):
        if self._in_time and self.cards and not self.cards[-1]["time"]:
            text = data.strip().replace(":", "")
            if re.fullmatch(r"\d{4}", text):
                self.cards[-1]["time"] = text


def parse_results_page(page: str, day: str) -> list[dict]:
    return parse_results_page_detail(page, day)[0]


def parse_results_page_detail(page: str, day: str) -> tuple[list[dict], int]:
    """(rows, number of race-card elements recognised on the page). The race-list check uses the count to tell an
    empty day (the site's "No results yet" state, a normal page) from a page whose race cards it no longer
    recognises (QA's #537 follow-up)."""
    parser = _RaceCards()
    parser.feed(page)
    rows, seen = [], set()
    for c in parser.cards:
        course = c["venue"] or c["course"]
        if not course or not re.fullmatch(r"\d{4}", c["time"]):
            continue
        row = {"date": day, "course": course, "off_time": uk_hhmm_to_utc(day, c["time"])}
        if c["race"]:
            row["race"] = c["race"]
        key = (course_key(course), row["off_time"])
        if key not in seen:
            seen.add(key)
            rows.append(row)
    return rows, len(parser.cards)


class RaceListSource:
    """Where the public race list comes from. mode: file (JSON), recorded (saved pages), site (live pages), none."""

    def __init__(self, mode: str, path: Path | None = None, site_base: str = SITE_BASE):
        self.mode, self.path, self.site_base = mode, path, site_base.rstrip("/")
        self.unrecognised: list[str] = []  # days whose results page had race cards this parser did not read
        self.incomplete: list[str] = []    # days whose results page lists no race as a card, in a recognised state

    def note_page(self, day: str, page: str, rows: list[dict], cards: int, where: str) -> None:
        if rows:
            return
        if cards:
            self.unrecognised.append(f"{day} ({where}: race cards found but none gave a course and off time)")
        elif WAITING_ROWS.search(page):
            self.incomplete.append(f"{day} ({where}: only races waiting for a result, listed without course and "
                                   "off time)")
        elif is_empty_state_page(page):
            self.incomplete.append(f"{day} ({where}: the page says \"No results yet\")")
        else:
            self.unrecognised.append(f"{day} ({where}: no race cards, and no \"No results yet\" state)")

    def rows_for(self, day: str) -> list[dict]:
        if self.mode == "recorded":
            page_path = self.path / f"{day}.html"
            if not page_path.is_file():
                raise Problem(f"race list: no recorded /results/{day}/ page at {page_path}")
            page, where = page_path.read_text(encoding="utf-8", errors="replace"), f"the recorded /results/{day}/ page"
        else:
            url = f"{self.site_base}/results/{day}/"
            req = urllib.request.Request(url, headers={"User-Agent": "tracklab-verify/1"})
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    page = resp.read().decode("utf-8", "replace")
            except Exception as exc:  # noqa: BLE001 - reported, never a traceback
                raise Problem(f"race list: could not read {url} ({type(exc).__name__}); give --race-list or "
                              "--recorded-results to check offline") from None
            where = url
        rows, cards = parse_results_page_detail(page, day)
        self.note_page(day, page, rows, cards, where)
        return rows

    def rows(self, days: list[str]) -> list[dict]:
        if self.mode == "none":
            return []
        if self.mode == "file":
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, list):
                raise Problem("race list: the file must be a JSON list of rows")
            return data
        out = []
        for day in days:
            out.extend(self.rows_for(day))
        return out


# --- the record --------------------------------------------------------------------------------------------------

def load_manifest(repo: Path) -> list[dict]:
    p = repo / "manifest.csv"
    if not p.is_file():
        raise Problem("manifest.csv is missing")
    reader = csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))
    if reader.fieldnames != MANIFEST_COLUMNS:
        raise Problem(f"manifest.csv columns {reader.fieldnames} are not the {len(MANIFEST_COLUMNS)} record columns")
    return list(reader)


def list_log_files(repo: Path) -> dict[int, list[str]]:
    """seq -> the json files in log/ with that seq (a fork has two)."""
    out: dict[int, list[str]] = {}
    for p in sorted((repo / "log").rglob("*.json")) if (repo / "log").is_dir() else []:
        rel = p.relative_to(repo).as_posix()
        m = FILE_RE.match(rel)
        if m:
            out.setdefault(int(m.group(1)), []).append(rel)
    return out


def verify(repo: Path, race_list, blocks: Blocks, check_ots: bool = True) -> tuple[list[str], dict]:
    """``race_list``: a RaceListSource, a Path to a JSON race list (older callers), or None (no race list check)."""
    if isinstance(race_list, Path):
        race_list = RaceListSource("file", race_list)
    problems: list[str] = []
    rows = load_manifest(repo)
    by_seq = list_log_files(repo)
    fork_sides: list[dict] = []  # parsed log files that share a seq with another file (both sides of a fork)
    listed = {}
    for row in rows:
        if not row["seq"].isdigit():
            problems.append(f"manifest.csv: seq {row['seq']!r} is not a number")
            continue
        listed.setdefault(int(row["seq"]), []).append(row["path"])
    for seq, paths in sorted(by_seq.items()):
        if len(paths) > 1:
            problems.append(f"seq {seq}: fork, {len(paths)} files with the same seq ({', '.join(paths)})")
            for rel in paths:
                try:
                    fork_sides.append({"seq": seq, "path": rel, "obj": parse_canonical((repo / rel).read_bytes())})
                except (Problem, OSError):
                    fork_sides.append({"seq": seq, "path": rel, "obj": None})
        if seq not in listed:
            problems.append(f"seq {seq}: {paths[0]} is not in manifest.csv")
    for seq, paths in sorted(listed.items()):
        if len(paths) > 1:
            problems.append(f"seq {seq}: fork, manifest.csv lists {len(paths)} files for it")
    seen_prev: dict[str, list[str]] = {}
    for row in rows:
        seen_prev.setdefault(row["prev"], []).append(f"seq {row['seq']}")
    for prev_hash, seqs in seen_prev.items():
        if len(seqs) > 1:
            problems.append(f"fork: {', '.join(seqs)} share the same prev {prev_hash[:12]}...")
    # files on disk that share a prev (different seqs): the sides of that fork, for counting differing races
    disk_prev: dict[str, list[tuple[int, str, dict | None]]] = {}
    for seq, paths in sorted(by_seq.items()):
        for rel in paths:
            try:
                obj = parse_canonical((repo / rel).read_bytes())
            except (Problem, OSError):
                obj = None
            if obj is not None and isinstance(obj.get("prev"), str):
                disk_prev.setdefault(obj["prev"], []).append((seq, rel, obj))
    fork_group = 0
    for prev_hash, items in sorted(disk_prev.items()):
        if len({seq for seq, _rel, _obj in items}) > 1:
            fork_group -= 1  # negative ids: one per prev-fork, separate from seq forks
            for _seq, rel, obj in items:
                fork_sides.append({"seq": fork_group, "path": rel, "obj": obj})

    files = []  # (seq, row, obj, digest)
    prev = GENESIS
    expected = 1
    for row in rows:
        if not row["seq"].isdigit():
            continue
        seq = int(row["seq"])
        where = f"seq {seq} {row['path']}"
        if seq != expected:
            kind = "gap" if seq > expected else "seq out of order or repeated"
            problems.append(f"{where}: {kind}, expected seq {expected}")
        expected = max(expected, seq) + 1
        p = repo / row["path"]
        if not p.is_file():
            problems.append(f"{where}: the file is missing")
            continue
        data = p.read_bytes()
        digest = sha256(data)
        if digest != row["sha256"]:
            why = "a CRLF copy" if b"\r\n" in data else "the bytes changed (tampered)"
            problems.append(f"{where}: the file does not match its manifest sha256: {why}")
        try:
            obj = parse_canonical(data)
            check_allowlist(obj)
        except Problem as exc:
            problems.append(f"{where}: {exc}")
            prev = digest
            continue
        if obj.get("format") != FORMAT:
            problems.append(f"{where}: format is not {FORMAT}")
        if obj.get("seq") != seq:
            problems.append(f"{where}: the file's seq is {obj.get('seq')}")
        if obj.get("prev") != prev:
            problems.append(f"{where}: broken prev, it is not the hash of seq {seq - 1}")
        if seq == 1 and obj.get("prev") != GENESIS:
            problems.append(f"{where}: seq 1 must have prev = 64 zeros")
        if row["kind"] != obj.get("kind"):
            problems.append(f"{where}: manifest kind {row['kind']!r} is not the file's kind {obj.get('kind')!r}")
        if obj.get("kind") == "rules":
            rules = repo / "RULES.md"
            if not rules.is_file() or sha256(rules.read_bytes()) != obj.get("rules_sha256"):
                problems.append(f"{where}: RULES.md is not the one this rules file hashes")
        if row["prev"] != obj.get("prev"):
            problems.append(f"{where}: manifest prev differs from the file's prev")
        files.append((seq, row, obj, digest, data))
        prev = digest

    # signatures and key rules
    keys: dict[str, str] = {}
    current = None
    revoked: dict[str, str] = {}
    key_status: dict[int, str] = {}
    for seq, row, obj, digest, data in files:
        where = f"seq {seq} {row['path']}"
        sig_path = repo / (row["path"] + ".sig")
        if not sig_path.is_file():
            problems.append(f"{where}: signature {row['path']}.sig is missing")
            key_status[seq] = "unsigned"
            continue
        sig = sig_path.read_bytes()
        signer_pub = signature_public_key(sig)
        signer_fp = fingerprint(signer_pub) if signer_pub else None
        if seq == 1:
            if obj.get("kind") != "key" or obj.get("replaces") is not None:
                problems.append(f"{where}: seq 1 must be the key declaration")
                key_status[seq] = "invalid"
                continue
            pub = obj["public_key"]
            keys[fingerprint(pub)] = pub
            current = fingerprint(pub)
            ok = ssh_verify(data, sig, pub)
            key_status[seq] = "record" if ok else "bad-signature"
            if not ok:
                problems.append(f"{where}: the key declaration is not signed by its own key")
            continue
        if obj.get("kind") == "key":  # rotation: signed by the current key and by the new key
            pub = obj["public_key"]
            new_fp = fingerprint(pub)
            ok = current is not None and obj.get("replaces") == current and ssh_verify(data, sig, keys[current])
            new_sig = repo / (row["path"] + ".new.sig")
            ok = ok and new_sig.is_file() and ssh_verify(data, new_sig.read_bytes(), pub)
            if not ok:
                problems.append(f"{where}: rotation not signed by the current key and the new key")
            keys[new_fp] = pub
            current = new_fp
            key_status[seq] = "record" if ok else "bad-signature"
            continue
        if obj.get("kind") == "revoke":
            revoked[obj["fingerprint"]] = obj["revoked_from"]
        if signer_fp is None or signer_fp not in keys:
            problems.append(f"{where}: signed by a key that was never declared (second key)")
            key_status[seq] = "foreign"
        elif signer_fp != current:
            problems.append(f"{where}: signed by a declared key that was not current at this seq (second key)")
            key_status[seq] = "wrong-key"
        elif not ssh_verify(data, sig, keys[signer_fp]):
            problems.append(f"{where}: the signature does not verify")
            key_status[seq] = "bad-signature"
        else:
            key_status[seq] = "record"
        if seq == 2 and obj.get("kind") != "rules":
            problems.append(f"{where}: seq 2 must be the rules file")

    # timestamps
    ots_state: dict[int, dict] = {}
    for seq, row, obj, digest, data in files:
        where = f"seq {seq} {row['path']}"
        state = {"ots": "pending", "block": None, "block_time": None}
        ots_state[seq] = state
        ots_path = repo / (row["path"] + ".ots")
        recorded = row["ots_status"] or "pending"
        if not check_ots:
            state["ots"] = recorded
            continue
        if not ots_path.is_file():
            problems.append(f"{where}: no .ots proof next to the file")
            if recorded not in ("pending", ""):
                problems.append(f"{where}: manifest says {recorded} but there is no .ots proof")
            continue
        try:
            proof = ots_parse(ots_path.read_bytes())
        except Problem as exc:
            problems.append(f"{where}: {exc}")
            continue
        if proof["digest"] != digest:
            problems.append(f"{where}: the .ots proof is for different bytes")
            continue
        if not proof["bitcoin"]:
            if recorded in ("anchored", "late"):
                problems.append(f"{where}: manifest says {recorded} but the .ots proof is still pending")
            state["ots"] = "pending"
            problems.append(f"{where}: the .ots proof is pending (not upgraded to a Bitcoin block), so the file "
                            "is not anchored")
            continue
        confirmed = None
        for height, root in proof["bitcoin"]:
            try:
                block = blocks.block(height)
            except Problem as exc:
                problems.append(f"{where}: {exc}")
                continue
            except Exception as exc:
                problems.append(f"{where}: ots: block {height} could not be read ({type(exc).__name__})")
                continue
            if block["merkle_root"] != root:
                problems.append(f"{where}: block {height}'s merkle root is not the one the proof commits to")
                continue
            if confirmed is None or height < confirmed[0]:
                confirmed = (height, block)
        if confirmed is None:
            state["ots"] = "unconfirmed"
            continue
        height, block = confirmed
        state["block"] = height
        state["block_time"] = block["time"].strftime("%Y-%m-%dT%H:%M:%SZ")
        if obj.get("kind") == "card":
            off = min(utc(obj["frozen_at"]) + FREEZE_LEAD, utc(obj["off_time"]))
            state["ots"] = "anchored" if block["time"] < off else "late"
        else:
            state["ots"] = "anchored"
        if state["ots"] == "late":
            problems.append(f"{where}: late anchor, Bitcoin block {height} ({state['block_time']}) is not before the off")
        if recorded in ("anchored", "late") and recorded != state["ots"]:
            problems.append(f"{where}: manifest says {recorded} but the proof is {state['ots']}")
        if row["ots_block"] and row["ots_block"] != str(height):
            problems.append(f"{where}: manifest ots_block {row['ots_block']} is not the proof's block {height}")

    counts = build_counts(files, key_status, ots_state, race_list, problems, fork_sides)
    if race_list is not None and race_list.mode != "none":
        for r in counts["not_lodged_races"]:
            if r["why"] == "no card":
                problems.append(f"race list: {r['date']} {r['course']} {r['off_time']} has no card (not lodged)")
    return problems, counts


# --- counts ------------------------------------------------------------------------------------------------------

def _lodged_result(results: list, key_status: dict, ots_state: dict) -> bool:
    """The newest result file of a race is signed by the key declared at the time and anchored in a Bitcoin block."""
    seq = max(results, key=lambda so: so[0])[0]
    return key_status.get(seq) == "record" and ots_state.get(seq, {}).get("ots") == "anchored"


def result_when(obj: dict) -> tuple[str, str, str] | None:
    """(date, course key, off_time) of a result file that carries them (the #531 follow-up), else None."""
    day = obj.get("date") or obj.get("race_date")
    if day and obj.get("course") and obj.get("off_time"):
        return (str(day), course_key(str(obj["course"])), str(obj["off_time"]))
    return None


def fork_miss_races(fork_sides: list[dict], races: dict, info_key) -> set[str]:
    """Races on which the sides of a fork differ (RULES.md 9). Sides are the files with the same seq. A side is
    compared by its content for that race: a card's pick, runners, status and grade; a result's outcome; a day
    file's listing of the race. A race only one side mentions also differs."""
    misses: set[str] = set()
    by_seq: dict[int, list[dict]] = {}
    for side in fork_sides:
        by_seq.setdefault(side["seq"], []).append(side)

    def content(obj: dict | None, race: str, info: dict):
        if obj is None:
            return "<unreadable>"
        kind = obj.get("kind")
        if kind == "card" and obj.get("race") == race:
            return ("card", obj.get("pick"), obj.get("runners"), obj.get("status"), obj.get("grade"))
        if kind == "result" and (obj.get("race") == race or result_when(obj) == info_key(info)):
            return ("result", obj.get("outcome"))
        if kind == "day":
            listed = [r for r in obj.get("races") or [] if r.get("race") == race]
            return ("day", listed) if listed else None
        return None

    for seq, sides in sorted(by_seq.items()):
        objs = [x["obj"] for x in sides]
        for race, info in races.items():
            views = [content(o, race, info) for o in objs]
            if all(v is None for v in views):
                continue
            if any(v != views[0] for v in views[1:]):
                misses.add(race)
    return misses


def build_counts(files, key_status, ots_state, race_list, problems: list[str], fork_sides=()) -> dict:
    """Counts to #536's written rules. Each race ends in exactly one bucket, and
    races = logged_picks + no_result + not_lodged + late + failed + nr_void + race_void + moved + no_pick.
    logged_picks = won + placed + missed. no_pick is its own bucket (Product, team#537 7501420036)."""
    cards, results, days = {}, {}, {}
    for seq, row, obj, digest, data in files:
        if obj["kind"] == "card":
            cards.setdefault(obj["race"], []).append((seq, obj))
        elif obj["kind"] == "result":
            results.setdefault(obj["race"], []).append((seq, obj))
        elif obj["kind"] == "day":
            days.setdefault(obj["race_date"], []).extend(obj["races"])
    # date, course and off time identify a race on the public race list (team#537); the race id is only a label
    races: dict[str, dict] = {}
    for race, cs in cards.items():
        c = cs[0][1]
        races[race] = {"date": c["race_date"], "course": c["course"], "off_time": c["off_time"]}
    for day, items in days.items():
        for r in items:
            races.setdefault(r["race"], {"date": day, "course": r["course"], "off_time": r["off_time"]})

    def info_key(info: dict) -> tuple[str, str, str]:
        return (info["date"], course_key(info["course"]), info["off_time"])

    # results that carry date, course and off_time are also found by those fields (Product, team#537 7501420036)
    results_by_when: dict[tuple[str, str, str], list] = {}
    for race, rs in results.items():
        for seq, obj in rs:
            when = result_when(obj)
            if when:
                results_by_when.setdefault(when, []).append((seq, obj))

    if race_list is not None:
        days_in_record = sorted({info["date"] for info in races.values()})
        try:
            rows = race_list.rows(days_in_record)
        except Problem as exc:
            problems.append(str(exc))
            rows = []
        # QA's #537 follow-up: a results page that was read but gave no race cards is not skipped silently
        for item in getattr(race_list, "unrecognised", []):
            problems.append(f"race list: {item}; no race cards recognised, so the race-list check could not run "
                            "for this day")
        by_key = {info_key(v): k for k, v in races.items()}
        for i, item in enumerate(rows):
            missing = [k for k in ("date", "course", "off_time") if not isinstance(item, dict) or k not in item]
            if missing:
                problems.append(f"race list: row {i + 1} is missing {missing}")
                continue
            key = (item["date"], course_key(item["course"]), item["off_time"])
            if key not in by_key:
                label = item.get("race") or f"list-{item['date']}-{item['course']}-{item['off_time']}"
                races[label] = {"date": item["date"], "course": item["course"], "off_time": item["off_time"]}
                by_key[key] = label

    fork_misses = fork_miss_races(list(fork_sides), races, info_key)

    keys = ("races", "logged_picks", "won", "placed", "missed", "no_result", "not_lodged", "late", "failed",
            "nr_void", "race_void", "moved", "no_pick")
    per_day: dict[str, dict] = {}
    not_lodged_races = []
    for race, info in sorted(races.items(), key=lambda kv: (kv[1]["date"], kv[1]["off_time"], kv[0])):
        b = per_day.setdefault(info["date"], dict({"date": info["date"]}, **{k: 0 for k in keys}))
        b["races"] += 1
        cs = cards.get(race) or []
        outcome = list(results.get(race, []))
        if not outcome:  # no result under this race id: a result that names this race by date, course and off time
            outcome = list(results_by_when.get(info_key(info), []))
        newest = max(outcome, key=lambda so: so[0])[1]["outcome"] if outcome else None
        bucket, why = None, None
        if race in fork_misses:
            bucket = "missed"  # RULES.md 9: every race on which the sides of a fork differ counts as a miss
        elif not cs and newest == "race_void" and _lodged_result(outcome, key_status, ots_state):
            bucket = "race_void"  # #537: a listed race may instead have a lodged race_void result (RULES.md 4)
        elif not cs:
            bucket, why = "not_lodged", "no card"
        else:
            if len(cs) > 1:
                problems.append(f"race {race}: {len(cs)} cards for one race")
            seq, card = cs[-1]
            state = ots_state.get(seq, {}).get("ots")
            if key_status.get(seq) != "record":
                bucket, why = "not_lodged", f"card not signed by the key declared at the time ({key_status.get(seq)})"
            elif state != "anchored":
                bucket, why = {"late": "late", "failed": "failed"}.get(state, "not_lodged"), \
                    f"card timestamp is {state}"
            elif card.get("pick") is None:
                bucket = "no_pick"  # the card has no pick, so there is nothing to count; its own bucket
            elif newest in ("moved", "race_void", "nr_void"):
                bucket = newest  # RULES.md 3-5: moved, abandoned/void and a non-runner pick are left out
            elif newest in ("won", "placed", "missed"):
                bucket = newest
            else:
                bucket = "no_result"
        if bucket in ("won", "placed", "missed"):
            b["logged_picks"] += 1
        b[bucket] += 1
        if bucket == "not_lodged":
            not_lodged_races.append({"date": info["date"], "course": info["course"], "off_time": info["off_time"],
                                     "race": race, "why": why})
    day_rows = [per_day[d] for d in sorted(per_day)]
    total = {k: sum(d[k] for d in day_rows) for k in keys}
    return {"counts_version": COUNTS_VERSION, "rules": "team#536 written rules (7 Dec 2026)",
            "counts_format": "version 1, confirmed by Product (team#537, 7501420036)",
            "first_logged_day": day_rows[0]["date"] if day_rows else None,
            "total": total, "days": day_rows, "not_lodged_races": not_lodged_races}


def counts_bytes(counts: dict) -> bytes:
    return (json.dumps(counts, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Independent check of the TrackLab pick record (team#537).")
    ap.add_argument("--repo", default=".", help="the clone to check (default: current folder)")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--race-list", help="offline: public race list as a JSON file of rows {date, course, off_time, race}"
                                         " (tests and fixtures)")
    src.add_argument("--recorded-results", help="offline: folder of saved /results/<date>/ pages, named <date>.html")
    src.add_argument("--no-race-list", action="store_true", help="do not check a public race list")
    ap.add_argument("--site-base", default=SITE_BASE, help=f"site read for /results/<date>/ by default ({SITE_BASE})")
    ap.add_argument("--recorded-explorers", help="recorded block answers: {height: {explorer: {...}}}")
    ap.add_argument("--live", action="store_true", help="read Bitcoin blocks from blockstream.info and mempool.space")
    ap.add_argument("--no-ots", action="store_true", help="skip the timestamp checks")
    ap.add_argument("--counts-out", help="also write the counts JSON to this file")
    ap.add_argument("--expect-counts", help="golden counts JSON: exit 1 unless the counts are byte-for-byte equal")
    args = ap.parse_args(argv)
    repo = Path(args.repo)
    recorded = json.loads(Path(args.recorded_explorers).read_text()) if args.recorded_explorers else None
    blocks = Blocks(recorded, args.live)
    if args.race_list:
        race_list = RaceListSource("file", Path(args.race_list))
    elif args.recorded_results:
        race_list = RaceListSource("recorded", Path(args.recorded_results))
    elif args.no_race_list:
        race_list = RaceListSource("none")
    else:
        race_list = RaceListSource("site", site_base=args.site_base)  # default: the site's /results/<date>/
    try:
        problems, counts = verify(repo, race_list, blocks, not args.no_ots)
    except Problem as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        print("VERIFY FAILED: 1 problem(s)", file=sys.stderr)
        return 1
    out = counts_bytes(counts)
    sys.stdout.write(out.decode())
    if args.counts_out:
        Path(args.counts_out).write_bytes(out)
    if args.expect_counts:
        golden = Path(args.expect_counts).read_bytes()
        if golden != out:
            import difflib
            diff = difflib.unified_diff(golden.decode().splitlines(), out.decode().splitlines(),
                                        args.expect_counts, "counts", lineterm="")
            problems.append("counts: the counts are not byte-for-byte the golden " + args.expect_counts)
            for line in diff:
                print(line, file=sys.stderr)
    for item in getattr(race_list, "incomplete", []):
        print(f"WARNING race list: {item}; the race-list check is incomplete for this day", file=sys.stderr)
    for p in problems:
        print(f"FAIL {p}", file=sys.stderr)
    if problems:
        print(f"VERIFY FAILED: {len(problems)} problem(s)", file=sys.stderr)
    else:
        print("VERIFY OK", file=sys.stderr)
        for line in HISTORY_NOTE:
            print(line, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
