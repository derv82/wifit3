# Subagent briefs

Every brief starts with:
Read .claude/skills/fix-driver/subagent.md before you read or write any code.

## Auditor (read-only)
Area: <area>. Port: src/wifit3/chips/<driver>/<files>. C: <path> at <commit>.
- Walk the C's code paths for this area whole, against the port. Not only
  what TX/RX symptoms point at.
- Read the C path first, then the port's code. The port's comments, docstrings
  and .md files are not evidence about the C: a claim like "the C does X" or
  "deliberate, because Y" in the port is unverified until you read the C.
- Other drivers in the repo are places to look for gaps, never code to copy.
- Skip anything in .claude/skills/fix-driver/wont-fix.md and progress.md's
  "decided, don't reopen".
- Each finding: label (only-in-wifit3, only-in-C, different-values,
  wrong-order), C file:line, port file:line, one line. Report every difference,
  including ones the port's comments call deliberate.
- Write scratchpad/<driver>-fixes/audit/<area>.md. Report: counts per label,
  3 lines max.

## Implementer (one batch)
Batch <n> in scratchpad/<driver>-fixes/progress.md. C: <path> at <commit>.
- Read the C first; the port's comments are not evidence about the C.
- Port the C as written: its order, values and names.
- Waits: >= 1 ms is time.sleep. Sub-ms (udelay, usleep < 1 ms) is no sleep: where the C
  polls a register, re-read it at once; otherwise continue.
- A batch that touches set_channel, inject_frame or the transport under them: read
  docs/porting/SET-CHANNEL-INJECT-FRAME.md first.
- No seams for verify_pcap. No new .md files.
- Tests only for paths the captures don't hit, with expected values from the
  C, driven through a real entry point and an existing fake transport. If it
  needs new scaffolding, skip it and name the path in your report.
- Run ruff and tests/chips/<driver>/. No hardware, no commit, no git stash.
- Report: one line per hunk, port file:line -> C file:line.
