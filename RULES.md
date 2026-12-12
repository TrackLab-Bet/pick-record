# Rules of the TrackLab pick record

These rules were set by TrackLab in December 2026, before the first pick was logged. This file is lodged before the
first pick: file seq 2 is a `rules` file holding the SHA-256 of this file's exact bytes, signed with the declared
key. It is not changed afterwards without a new lodged version.

## What is recorded
Each race's whole card (our pick and every runner's score) is frozen 140 minutes before the scheduled off and written as
one file. After the freeze, the pick and the scores never change. The record is tamper-evident: a missing, inserted
or rewritten file is visible through the sequence numbers, the hash chain, the signatures and the timestamps.

## How picks are counted
1. **Off time.** The source is the scheduled off time from our race data. The freeze is that time as read at the
   freeze, minus 140 minutes. It is stored as `frozen_at` and never moves. The 140-minute freeze is how we operate; what the
   timestamp shows publicly is that the pick was logged **before the off**.
2. **Delayed off.** The original freeze and the frozen card stand. A later off changes nothing. If a race is brought
   forward, the before-the-off check uses the earlier off.
3. **Race moved to another day.** The original card is recorded as `moved` and not counted. The new running is a new
   race with its own freeze.
4. **Abandoned or void race.** A `race_void` result file goes in the chain. The race is left out of every figure and
   shown as void.
5. **Our pick becomes a non-runner.** An `nr_void` result. No re-pick. Not counted.
6. **Dead heat.** Counted by position as on the site today: a joint 1st is a win, a joint 2nd or 3rd is "2nd or 3rd".
   Nothing is split or halved.
7. **Tie on score at the freeze.** The runner listed first is the pick.
8. **Not lodged.** A race on our results list (or in the day file) counts only if its card is signed by the key
   declared at the time, sits in an unbroken chain, and has a completed OpenTimestamps proof in a Bitcoin block
   before the off. Otherwise it is "not lodged": never a win or a miss, and the number of not-lodged races is shown
   next to every figure.
9. **Fork or orphan.** Two files with the same sequence number or the same previous hash, or a file signed with our
   key that is not in this repo, are published as a fork. Every race on which they differ counts as a miss, and no
   figure covering that day is quoted until it is explained.
10. **Earlier figures.** Figures from before the first logged day are not recomputed. They are shown separately as
    "counted from scores locked at the off, not logged in advance" and never added to logged figures.

## Timestamps
- Every file is stamped with OpenTimestamps as soon as it is lodged, using at least two public calendars. Its `.ots`
  proof sits next to it. A pending stamp is a calendar's promise, not a proof.
- Each hour the proofs are upgraded. A proof counts only once it is completed in a Bitcoin block and that block's
  merkle root is confirmed. Bitcoin source: two public block explorers, blockstream.info and mempool.space. Both
  must give the same block and the same merkle root, and it must match the proof; if they disagree or either can't
  be read, the proof doesn't count yet.
- `manifest.csv` gives each file's status: `pending` (not yet in a block), `anchored` (block time before the off),
  `late` (block time at or after the off) or `failed` (not completed 48 hours after lodging). For this check the off
  is the earlier of `frozen_at` + 140 minutes and the final scheduled off. Pending, late and failed cards are not lodged
  (rule 8).
- A Bitcoin block's time is only accurate to a few hours. The proof shows that a card existed before that block, so
  the public claim is "before the off". The 140-minute freeze is how we operate; the timestamp does not prove it. The
  lock time we show is our job's `frozen_at`, and the proof is shown as "anchored in Bitcoin block N".

## Keys
- **K1. Ceremony.** TrackLab's owner generates the Ed25519 signing key personally. Nobody else generates it or
  handles the private key. It is kept only in encrypted form, readable by the jobs that sign the record, and never
  appears in chat, an issue or a log.
- **K2. Declaration.** File seq 1 is a `key` file with the algorithm, public key, fingerprint and start time. The
  same fingerprint is in the README, on tracklab.bet/verify/ and on TrackLab's social profiles.
- **K2b. Rules file.** File seq 2 is a `rules` file whose `rules_sha256` is the SHA-256 of this `RULES.md`.
- **K3. Rotation.** At least every 12 months. A `key` file names the new key and the key it replaces,
  and is signed by both (`.sig` by the old key, `.new.sig` by the new one). Files before it stay under the old key.
- **K4. Revocation.** After a leak or a suspected leak, the key is first rotated, then a `revoke` file
  gives the time from which the old key no longer counts. A card under that key frozen at or after that time is not
  the record, and the gap is shown publicly.
- **K5. Second key.** Only the key declared in the chain at that point counts. A file signed by any other
  key is not the record; if one is found it is listed publicly as foreign.

## Changes before the first card
On 11 December 2026, before any card was lodged, the freeze moved from 2 hours to 140 minutes before the scheduled
off. A Bitcoin timestamp through the OpenTimestamps calendars usually completes within 2 hours but can take a little
longer, so with a 2-hour freeze a correct card could be marked late. At 140 minutes the timestamp reliably completes
before the race. This is an OpenTimestamps timing edge case and a reliability fix.

The rules entry (seq 2) signed earlier held the SHA-256 of the earlier `RULES.md`. It was replaced with an entry for
this file. No card existed when it was replaced. The SHA-256 of the earlier `RULES.md` was
`96d2ebbeee2cce9d0fdcd6806281df5bda75e7a97c5d02f7506c22aa7afab6ff`. Compare it with this repo's git history.
