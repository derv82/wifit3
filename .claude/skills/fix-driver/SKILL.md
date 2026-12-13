---
name: fix-driver
description: Audit a ported driver in src/wifit3/chips/ against its Linux C source and fix it in autonomous batches, with hardware labs. Use when the user runs /fix-driver.
---

# /fix-driver

The C source is the truth. Supporting files: wont-fix.md, verify-pcap.md, labs.md, briefs.md,
subagent.md. Working files live in scratchpad/<driver>-fixes/.

## Orchestrator
- The main context is for talking with the user, reviewing and running hardware. Code reading
  goes to subagents (briefs.md); they write to scratchpad/<driver>-fixes/ and report briefly.
- Review each subagent's diff line by line against subagent.md before committing.
- A subagent that stops with a question: resume it with one of: stop (the code is wrong), use
  <name> instead, proposal OK, or park it in progress.md for the user.

## 0. Resume
If scratchpad/<driver>-fixes/ exists, read its progress.md and continue from the
first unfinished step. Ask the user only what progress.md doesn't answer.

## 1. Intake
Ask, in one message:
- Driver: src/wifit3/chips/<driver>/
- C source: repo URL and exact commit or tag. Clone it outside the wifit3 repo;
  ask for the path.
- Devices attached: the target device, and a second device if there is one
  (sniffer/prober for the TX and ACK labs; optional).
- Reference AP(s): 2.4 GHz and 5 GHz, BSSID and channel.
- Branch name.
- The C's build flags the captures were taken with (BT-coex, LED mode). Captures must come from
  the build that matches what the port does: BT-coex off (`CONFIG_BT_COEXIST = n`) and no LED
  timer (the driver's LED-control module option set to off). If they don't, ask the user to recapture.
Then read the chip doc's "## Deviations from the C" section (create it if
missing). Ask the questions it leaves open
(anything a won't-fix rule leaves per-driver, such as cold or warm bring-up
for a vendor wont-fix.md doesn't list).
Write the answers to scratchpad/<driver>-fixes/progress.md.

## 2. Audit
The C is the source of truth. verify_pcap is a test, not a score: never
optimize for its pass count.

1. Run verify_pcap as-is on every capture; note each first divergence. That's the before.
   Captures that stop at different ops on the same step are noise, not port gaps: find out why
   (build flags, timers) before any audit.
2. A subagent lists each rule in verify-pcap.md the script breaks, with its line, and fixes
   those, editing the script in place, before any driver change. A fix over ~50 lines: it stops
   and reports.
3. Launch about 8 auditor subagents (brief in briefs.md), split by area of the
   port: transport, firmware, EEPROM/EFUSE, MAC, PHY/BB, RF, calibration and
   TX power, channel switch, TX, RX, close. Each walks the C and the port code
   paths whole, not only what TX/RX symptoms point at.
   Each finding is labelled: only-in-wifit3, only-in-C, different-values,
   wrong-order. Each cites C file:line and port file:line. A port comment explaining a
   difference doesn't make it intentional; the auditor reports it like any other.
   Pointers for auditors: verify_pcap's first divergence, and the fix( commit subjects of the
   best-fixed driver of the same vendor (a checklist of gap classes, never code to copy).
   Output: scratchpad/<driver>-fixes/audit/<area>.md.
4. Report to the user: counts per area, an estimate of the number of commits, and what the
   audit didn't cover. Don't list the findings.

## 3. Batch list
1. Group the findings into batches, about one current fix commit's worth each
   (git log on the driver's fix commits). One commit per batch. Bring-up
   batches go first.
   Findings that change close() or warm reattach are parked for an interactive
   session: they tend to need replugs.
2. Put differences that match a wont-fix.md line in a won't-fix group. A port step with no C
   counterpart is a fix unless wont-fix.md lists it. Anything the C can settle, a C-only
   subagent settles (it reads the C, not the port's comments). Only what's left goes to the
   user as questions.
3. Write the batch list to progress.md as a status table: batch, findings,
   status, commit.
4. Show the user the batch count, the won't-fix group and the questions. The
   answers go into progress.md under "decided, don't reopen". The user says go;
   from here the run is autonomous.

## 4. Master baseline
On master, before any driver change, run the labs in labs.md: 2-min soak (APs
seen on 2.4/5 GHz, frames/min), beacons/s on the 2.4 and 5 GHz reference APs, TX lab and ACK
lab if a second device is attached, and the bring-up loop if a batch changes
bring-up code.
Write the numbers to progress.md. Every batch is compared against them.

## 5. Batch loop (autonomous)
Don't stop for review between batches. Report at the end, or when the run must stop (below).

Per batch:
1. Implementer subagent (brief in briefs.md): reads the C and the port, makes
   the edits. No hardware, no commit.
2. Review each hunk against the C lines the implementer cites. Don't read the
   driver or the C beyond those lines.
3. ruff, tests/chips/<driver>/, verify_pcap.
4. Labs by what the batch touches (labs.md):
   - RF, RX, calibration, TX power: 2-min soak, beacons/s.
   - TX: TX lab and ACK lab. MAC/RX filter: ACK lab. Both need a second
     device.
   - Bring-up, connect: the bring-up loop. If a replug is needed, stop the run
     and ask the user.
   Compare against the master baseline and the previous batch. An RX number needs 2
   alternating runs before it means anything.
5. Commit: one short subject line in the style of the existing fix commits.
   Never push. Never touch git stash.
6. Update progress.md: status, commit, lab numbers.

Don't stop on an RX regression: a later batch often fixes an earlier one. Record it in
progress.md and decide at the A/B/A/B. Stop and report only when bring-up fails, or the soak and
beacons both see 0 frames after a rerun.
A finding that needs the user: park it in progress.md, continue with the next
batch.
Context past ~30%, or mistakes creeping in: write the handoff into progress.md.

## 6. A/B/A/B
Master vs branch, alternating, 5-min soaks, 4 runs (20 min). APs seen on
2.4/5 GHz and beacons/s on both reference APs, same or better.

## 7. Hand-off
- Update the chip doc's "## Deviations from the C" section with this run's per-driver
  decisions and won't-fix items. Tell the user the wording needs their review.
- A subagent fact-checks every claim in the chip doc and the driver's docstrings against the
  code: fix or delete the false ones; the Debug log keeps open findings only. Delete scripts
  that only served removed code.
- Don't edit docs/ACKS.md or docs/SUPPORTED-HARDWARE.md: the user updates them after the fixes
  land, with hand-run TX labs.
- Report to the user, short: batches committed, won't-fix count, parked
  questions, paths without test coverage, A/B/A/B numbers.
- Open a draft PR from the fix branch (pushing it needs the user's go). Body: the finding,
  batch and won't-fix counts, then one sentence per fix commit saying what it changed.
- The user's list: fake_ap (agents never run it), TX gauntlet, review the
  branch diff, SUPPORTED-HARDWARE.md.

## 8. Updating this skill
When a snag needed the user's input and the answer would be the same for
every driver, propose adding it here. The user decides. No chip names, no
incidents written up as rules.
