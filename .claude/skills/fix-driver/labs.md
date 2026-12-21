# Labs

Before any lab: check every device the lab needs is plugged in and on WinUSB. A
log line like "need a '<card>' card" means the lab didn't run; it is not a result.

Run from the repo root. Every lab runs under `timeout -s INT <seconds>` (run
length + 3 min). Never kill a lab: a killed lab can wedge the card, and the
wedge looks like a driver bug. Full log to $OUT/<lab>-ch<channel>.log; print
only the summary lines below. Logs hold real MACs: sed them out before
printing. Run each lab on the 2.4 GHz and the 5 GHz reference AP's channel.
Pick a device by name substring; for two identical VID:PIDs use
`--instance BUS:ADDR` (bringup, soak). tx_lab and tx_retries: always pass
`--sniffer-card` (its default is not your device).

## Bring-up loop
Only for batches that change bring-up code (and its master baseline).
uv run python scripts/bringup.py --chipset <device> -n 10
Keep: tail -1 (N OK / M failed / crashes / flake %).

## RX soak
uv run python scripts/rx/soak.py --card <device> --skip-baseline --longrun-min <2|5> --channels <all-channels>
Keep: grep -E "t=.*active=" | tail -1. Compare APs seen 2.4/5 GHz, frames per window.

## Beacons/s
uv run python scripts/rx/beacon_watch.py --card <device> --channel <channel> --duration 30 --bssid <ref-bssid>
Keep: grep -E "total=|reception:". Compare mean beacons/s, zero-seconds.

## TX lab (second device)
uv run python scripts/tx/tx_lab.py --test-card <device> --sniffer-card <prober> --ref-bssid <ref-bssid> --channel <channel>
Keep: grep "^\[#\]". Compare landed/100, frames/s sent vs heard, flood
500/500 and out-of-order, responder ACKed/answered.

## ACK lab (second device)
The prober must stop retrying on the first ACK without active monitor (docs/ACKS.md,
"stops on the target's ACK?"). A prober that keeps retrying makes the counts per copy
(~1300/100), not per inject.
uv run python scripts/ack/rx_autoack.py --test-card <device> --prober-card <prober> --channel <channel>
Keep: grep "^\[#\]". Active monitor ON n/100 ACKed; the OFF and bogus-MAC
controls stay 0/100.
uv run python scripts/ack/tx_retries.py --target <ref-bssid> --inject-card <device> --sniffer-card <prober> --channel <channel>
Keep: grep -E "^\[#\]|^\[-\]|^\[\*\]". copies about 1 when the target ACKs.
