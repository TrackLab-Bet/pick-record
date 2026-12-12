# TrackLab pick record

Every TrackLab pick, frozen just over 2 hours before the off, signed and logged here before the race. The record is
**tamper-evident**: each file carries a sequence number and the hash of the file before it, is signed with TrackLab's
one declared key, and is timestamped into Bitcoin with OpenTimestamps. Check it yourself.

- `log/<date>/<seq>-<kind>.json`: the files, with their `.sig` (signature) and `.ots` (timestamp proof)
- `manifest.csv`: one row per file: seq, path, sha256, prev, kind, race and frozen_at
- `KEYS.md` and `allowed_signers`: the declared key(s)
- `RULES.md`: how picks are counted, and the key rules
- Changes before the first card: on 11 Dec 2026 the freeze moved from 2 hours to 140 minutes and the signed rules entry was replaced. See "Changes before the first card" in `RULES.md`, which gives the SHA-256 of the old `RULES.md`.
- `tools/verify.py`: rebuilds every hash and checks the chain, the signatures and the timestamps

## Checking the record

    python3 tools/verify.py

`verify.py` checks the files in your working tree: hashes, chain, signatures, timestamps and the public race list.
It reads the site's `/results/<date>/` page for each logged day as the race list (offline: `--race-list FILE` or
`--recorded-results DIR`). If a results page is read but no race cards are recognised, it fails and says so. If the
page is a recognised state with no race cards (the site's "No results yet" state, or only races waiting for a
result on the UI-library page), it prints a WARNING that the race-list check is incomplete for that day.

**Git history.** `verify.py` reads the working tree only. If the newest files were deleted together with their
manifest rows, what is left is still a consistent record, so `verify.py` cannot see it. Detecting that needs the
full git history, so use a full clone:

    git clone <this repo>        # not --depth 1; in a shallow clone run: git fetch --unshallow
    cd <repo>
    python3 tools/check_repo.py --from $(git rev-list --max-parents=0 HEAD)

`check_repo.py --from` compares `manifest.csv` in every commit with its parent and fails if a row was lost or the
top seq went down. Git cannot show a rewrite of the whole history. Neither `verify.py` nor OpenTimestamps can
detect that the newest files were cut if the whole history was rewritten. Catching that needs an earlier clone, or a
`.ots` proof saved earlier, to compare against. An offline `verify.py` run must use `--recorded-explorers` (or
`--live`) for the Bitcoin anchor check. With `--no-ots`, a copy whose anchor came late still passes.

**Signing key fingerprint:** `SHA256:iqFv7X3BuFzxM7X0I7plAIryuvvSH6P/ia3Y4wvzarM`. The same fingerprint is on tracklab.bet/verify/ and on
TrackLab's social profiles.

This repo holds only: date, course, off time, horse names, our scores and our pick, our own race and runner ids, and
the chain, signature, timestamp and outcome fields. No odds, jockeys, trainers, form, race names or finishing
positions.
