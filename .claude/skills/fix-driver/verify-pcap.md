# verify_pcap

verify_pcap replays a capture of the Linux driver against the port. It's a
test, not a score. Never optimize for its pass count.

## Before changing it
- Run it as-is on every capture first. If it already follows these rules, leave it.
- Edit the existing script; don't rewrite it.
- All captures should stop at the same op for the same step. If they don't, the
  captures differ (build flags, timers): fix that before trusting the replay.

## Drive the driver
- Call the driver's own entry points: _bringup(), set_channel(),
  _inject_frame(), close(), periodic-work ticks. Never a sequence written in
  the script.
- No driver logic in the script: it never picks a value the driver picks
  (rate, endpoint, register value). No seams in driver code that exist only
  for the replay (flags, hooks, comments).
- Recognise each entry point by its opening op(s) on the wire; stop at the
  first op nothing claims.
- Runtime inputs (target channel, filter flags) are peeked from the capture.
  Device state the driver reads itself (EFUSE, chip ID) is never pre-parsed.
- Periodic work is taken off its timer and its tick called where the wire
  shows the tick's first op.
- The RX reader is stubbed out; captured bulk-IN is decoded through the
  driver's RX path separately.
- Sleeps are patched to zero for the run.

## Waivers
- Waivers exist only for wont-fix.md items and the run's "decided, don't reopen" list.
- Every waiver has a name (the fact it waives) and a why (C file:line, what
  wifit3 does instead). Kinds: skip (wire op the port never emits),
  substitute (the port's deliberate value), extra (port op with no wire op).
- Substitute predicates are exact: recompute the C's value with the driver's
  functions and accept only that difference. Never "any value at register X".
- A waiver shared by a driver family is one object in the family's replay
  module, reused under the same name.
- A gap not yet fixed gets no waiver: the walk stops there, and that stop is
  recorded in progress.md.
- A port step with no C counterpart (a workaround, a skipped C step) is a gap,
  never a waiver, whatever the port's comments say about it.

## Async kernel traffic
- Watchdog and link-tuner ops land mid-tune (LED timer ops too, until the
  captures are retaken with the LED timer off). Absorb them at the cursor
  by register-set signature, only while the port's next op doesn't match.
- Derive each signature from all captures, not one.

## Sessions
- Map main.log step timestamps to ops: plug-in/modprobe = new driver +
  _bringup(), rmmod = close(). A kernel-only step (opmode switch on airmon-ng
  stop) arms a waiver valid only after that step.
- scripts/porting/pcap_slicer.py shows the exact frames each main.log step
  spans.
- One `iw set channel N` on a mac80211 driver is two tunes.

## Engine
- Latch the first divergence and re-raise it on every later device call, so
  driver retry/except code can't walk past it.
- TX: rebuild each captured TX URB from its 802.11 frame with the driver's
  builder; byte-diff bytes and endpoint.
- Replay every capture of the chip. Once bring-up reproduces, extend the walk:
  tunes, filter config, TX, periodic work.
- After a timing-only change, verify output before vs after: no op changes.
