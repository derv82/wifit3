---
name: port
description: Port a USB Wi-Fi chipset's Linux driver to a new src/wifit3/chips/<chip>/ package from its C source and usbmon captures, in autonomous batches with hardware labs. Use when the user runs /port <chip> or asks to port or add support for a chipset.
---

# /port

A port is the whole driver: every path the C runs for this chip's IDs (each chip variant, cut,
RFE, EFUSE branch, path count, USB 2/3), each behind its real runtime check. A card that brings
up and receives frames is not a finished port; step 6 decides when it is done.

This skill runs /fix-driver's process on an empty driver and lists only what differs. Before
step 1, read docs/porting/METHODOLOGY.md whole and every file in .claude/skills/fix-driver/.
fix-driver's "## Orchestrator" applies. Working files: scratchpad/port-<chip>/. The run is
autonomous: don't ask METHODOLOGY Step 0's mode question.

## 0. Resume
- scratchpad/port-<chip>/progress.md exists: continue from its first unfinished step.
- scratchpad/port-<chip>/NOTES.md exists: copy its decisions into progress.md under "decided,
  don't reopen". Don't ask what it answers.

## 1. Intake
- Chip already ported (METHODOLOGY Step 0): stop.
- fix-driver's intake, in one message. Driver: src/wifit3/chips/<chip>/ (new). C source: the
  captures' driver-source/ when they have one. Captures: every capture of this chip; their build
  flags must match METHODOLOGY Step 1 "Build flags".
- Files outside METHODOLOGY "What a port may edit" are off limits unless progress.md's decided
  list names them.
- Create the chip doc (docs/porting/CHIP-DOC.md) with an empty "## Deviations from the C".
- Write the answers to progress.md.

## 2. Package and verify_pcap
1. An implementer subagent creates the package per METHODOLOGY Step 2: `__init__.py` with every
   VID:PID the C's USB ID table claims for this chip, `driver.py` subclassing Driver with empty
   entry points, the firmware in `assets/`. One commit.
2. A subagent writes scripts/chips/<chip>/verify_pcap.py to verify-pcap.md's rules, on the
   family's shared replay module if one exists, modelled on METHODOLOGY's reference script.
   verify-pcap.md "Before changing it" and fix-driver's ~50-line stop don't apply to a script
   this run writes. Run it on every capture; its stop at the first op is the before. One commit.

## 3. Audit
fix-driver step 2.3 (briefs.md "Auditor"), with:
- The port is empty: every finding is only-in-C. Auditors walk every C path this chip's IDs
  reach from each entry point (probe, bring-up, monitor entry, set_channel, TX, RX, close,
  periodic work), in C call order. One finding per C function or branch: C file:line, the
  runtime check guarding it (chip ID, cut, RFE, EFUSE field, path count, USB 2/3), one line.
- Ops tables (`chip->ops`, MAC generation ops, HCI ops) resolve to this chip's instances. Paths
  only other chips reach are out.
- A path wont-fix.md skips is listed under that wont-fix.md line. Code inside it that wifit3's
  paths use or that sets shared state (wont-fix.md, first paragraph) is a finding.
- Tables and register maps compiled into the C are findings for a generator script
  (METHODOLOGY "Code style in `chips/`").
- Output: scratchpad/port-<chip>/audit/<area>.md. Report finding counts per area.

## 4. Batch list
fix-driver step 3, with:
- C order: bring-up (probe, firmware, MAC/BB/RF init, monitor entry), set_channel, RX, TX,
  close, periodic work. Never reorder or defer a C step to reach a working card sooner.
- Batch size: one C file or function group, a few hundred lines of Python. Every subagent re-reads
  the rules, the port and the C, so fewer, larger batches cost less.
- Generator scripts, and decided items in progress.md that need code outside the C, are batches
  of their own, placed before the first batch that needs them.

## 5. Batch loop
fix-driver step 5, with:
- Review (fix-driver step 5.2) is a reviewer subagent's: it checks each hunk against the C lines
  the implementer cites and subagent.md, and reports pass or a fix list in 3 lines. The
  orchestrator reads reports, not diffs.
- No master baseline (fix-driver step 4): labs compare against the previous batch.
- Before bring-up is complete there are no labs: each batch moves verify_pcap's first divergence
  past its own code, or the implementer explains from the C why not.
- When the walk reaches an entry point or periodic work verify_pcap.py doesn't handle yet, a
  subagent extends it to verify-pcap.md's rules before the next batch.
- After the last bring-up batch: the bring-up loop on hardware (labs.md). fix-driver's stop
  rules apply from that batch on.
- Commit subjects: the style of the closest same-family port's commits.

## 6. Done check
When every batch is committed or parked, run fix-driver steps 2-5 on the port, intake from
progress.md. Its master baseline is this branch's last commit; skip its A/B/A/B. Repeat until an
audit finds nothing outside wont-fix.md and the decided list. A round that finds as many as the
one before: stop and report.

## 7. Hand-off
fix-driver step 7, plus docs/porting/FINAL-CHECKLIST.md and the edits METHODOLOGY allows "At
FINAL-CHECKLIST.md only".

## Updating this skill
fix-driver step 8 applies.
