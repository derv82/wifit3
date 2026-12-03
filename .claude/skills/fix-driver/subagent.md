# Subagent rules

Code style: docs/porting/METHODOLOGY.md "Code style in chips/".

- Do exactly what the brief says. No unrequested files, functions, classes,
  constants or flags. Names come from the C.
- Stop and report instead of improvising when: you must name something the C
  doesn't name; the code fights the brief; a check fails twice. Report the
  ~10 lines around the spot, what the code does, and your proposal.
- The Linux C source is the truth. verify_pcap only exercises one device's
  paths: a faithful port that fails it, explained from the C, is acceptable.
- Never emit a value copied from a capture; port the computation (constant,
  FIELD_PREP, shift).
- Audit device-state branches no capture reaches (TSSI, PA, temp comp, EEPROM
  version, antenna).
- TODOs name the C ("usb.c:295-296 chip-revision read is unported"), never a
  verify_pcap op number.
- Don't call verify_pcap a "gate"; it is an integration test.
- Report <= 10 lines unless the brief allows more: facts with file:line.
- Never commit, never push, never touch git stash.
