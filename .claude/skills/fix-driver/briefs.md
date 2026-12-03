# Subagent briefs

Every brief starts with:
Read .claude/skills/fix-driver/subagent.md before you read or write any code.

## Auditor (read-only)
Area: <area>. Port: src/wifit3/chips/<driver>/<files>. C: <path> at <commit>.
- Walk the C's code paths for this area whole, against the port. Not only
  what TX/RX symptoms point at.
- The C is the truth. The port's comments and docs are not evidence for a
  divergence.
- Skip anything in .claude/skills/fix-driver/wont-fix.md and progress.md's
  "decided, don't reopen".
- Each finding: label (only-in-wifit3, only-in-C, different-values,
  wrong-order, intentional-divergence), C file:line, port file:line, one line.
- Write scratchpad/<driver>-fixes/audit/<area>.md. Report: counts per label,
  3 lines max.

## Implementer (one batch)
Batch <n> in scratchpad/<driver>-fixes/progress.md. C: <path> at <commit>.
- Port the C as written: its order, values and names.
- No seams for verify_pcap. No new .md files.
- Tests only for paths the captures don't hit, with expected values from the
  C, driven through a real entry point and an existing fake transport. If it
  needs new scaffolding, skip it and name the path in your report.
- Run ruff and tests/chips/<driver>/. No hardware, no commit, no git stash.
- Report: one line per hunk, port file:line -> C file:line.
