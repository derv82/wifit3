# ACKs: diagnosing hardware auto-ACK and retry

## ACK feature model (proposed glossary)

Four features that `use_no_ack` / `ack_detect` had been conflating. Names are proposals for the
redesign; the hardware behaviour is measured in the two tables below.

- **A. RX ACK Admission** (`enable_rx_acks` / `disable_rx_acks`; today `enable_ack_detect`): the RX/MAC
  filter setting that lets ACK frames (FC=0xD4) reach our RX feed. Receive-side only; `record_ack` needs
  it on. Register-driven cards flip a bit (Realtek RXFLTMAP1 / MediaTek MT_RX_FILTR_CFG); monitor-mode
  cards already admit ACKs.
- **B. HW ACK-Retry** (the `use_no_ack` descriptor knob): a TX-descriptor setting to expect the
  recipient's ACK and retransmit up to N times if absent. Fire-and-forget, no landing report to
  software. Measured in "HW ACK-Based Retries" below.
- **C. SW ACK-Detection** (`record_ack` + `inject_frame(wait_for_ack)`): software sets `_tx_mac_address`
  to the injected Addr2, sends, watches RX for an ACK to that Addr2, resends up to `max_resends`, and
  returns whether it landed. Works under spoofing. Requires A.
- **Active Monitor** (`enter_active_monitor`): writes a (spoofed) MAC into the card's MAC register so the
  hardware auto-ACKs frames sent to it. Measured in "HW Auto-ACK" below.

---

## ACK Lab Scripts

Two bench probes in `scripts/ack/`. Each script's module docstring covers what it measures and how.

`tx_retries.py` -- does the card's hardware retransmit an injected frame until the target ACKs?

    uv run python scripts/ack/tx_retries.py --inject-card 8812 --target <BSSID> --channel 1

`rx_autoack.py` -- does the card's hardware send an ACK for a frame addressed to it? No AP needed.

    uv run python scripts/ack/rx_autoack.py --test-card 8822 --channel 1

Every control returning ~0 is what validates a run.

## HW ACK-Based Retries -- comparison (bench, 2026-07-16)

Does the card's hardware stop retransmitting an injected frame once the target ACKs? Median on-air
copies per inject: "real AP" answers (lower = it stopped sooner); "dead target" never answers, so its
count is ~1 + the retry limit (AM state does not change it; sniffer loss makes it a slight undercount).
A row with only a 2G figure is a 2.4 GHz-only radio.

| card | stops on the target's ACK? | real AP (AM off) | real AP (AM on) | dead target (retry limit) |
|------|----------------------------|------------------|-----------------|---------------------------|
| RTL8812AU  | yes, keyed on Addr2 | 2G 1, 5G 3 | 2G 1, 5G 1 | 2G ~41, 5G ~49 |
| RTL8814AU  | yes, keyed on Addr2 | 2G 1, 5G 1 | 2G 1, 5G 1 | 2G ~13, 5G ~13 |
| RTL8821AU  | yes, keyed on Addr2 | 2G 1, 5G 1 | 2G 1, 5G 1 | 2G ~42, 5G ~49 |
| RTL8821CU  | yes, keyed on Addr2 | 2G 1, 5G 1 | 2G 1, 5G 1 | 2G ~7, 5G ~7 |
| RTL8822BU  | yes, keyed on Addr2 | 2G 1, 5G 2 | 2G 1, 5G 1 | 2G ~11, 5G ~13 |
| RTL8822CU  | yes, keyed on Addr2 | 2G 1, 5G 1 | 2G 1, 5G 1 | 2G ~7, 5G ~7 |
| RTL8922AU  | yes, keyed on Addr2 | 2G 1, 5G 1 | 2G 1, 5G 1 | 2G ~32, 5G ~32 |
| RTL8188EUS | yes, keyed on Addr2 | 2G 1 | 2G 1 | 2G ~13 |
| RTL8192FU | yes, keyed on Addr2 | 2G 1 | 2G 1 | 2G ~6 |
| AR9271     | yes, keyed on Addr2 | 2G 1 | 2G 1 | 2G ~8 |
| MT7612U    | yes, needs active monitor | 2G 11, 5G 16 | 2G 1, 5G 1 | 2G ~13, 5G ~16 |
| MT7610U    | yes, needs active monitor | 2G 12, 5G 16 | 2G 1, 5G 1 | 2G ~16, 5G ~16 |
| MT7921AU   | yes, needs active monitor | 2G 13, 5G 15 | 2G 1, 5G 1 | 2G ~13, 5G ~15 |
| MT7925AU   | yes, needs active monitor | 2G 12, 5G 15 | 2G 1, 5G 1 | 2G ~11, 5G ~15 |
| RT3070     | yes, needs active monitor | 2G 7 | 2G 1 | 2G ~8 |
| RT5370     | yes, needs active monitor | 2G 7 | 2G ~2 | 2G ~8 |
| RT5372     | yes, needs active monitor | 2G 7 | 2G 1 | 2G ~8 |
| RT5572     | yes, needs active monitor | 2G 7, 5G 5 | 2G 1, 5G 1 | 2G ~8, 5G ~8 |
| RT2870     | yes, needs active monitor | 2G 8, 5G 8 | 2G 1, 5G 1 | 2G ~8, 5G ~8 |
| RTL8187L   | only its own silicon MAC | silicon 1, spoofed 5-6 | N/A (no AM) | ~6 |
| RT2500USB | yes, keyed on self-MAC | 2G 1/~15 (ack=off/on) | 2G 1 | 2G 1/~15 (ack=off/on) |

RT3572 (rt3572) is omitted from this table: its unburned-EFUSE TX is too weak to elicit AP ACKs, so
its retry behaviour is unmeasured. Its auto-ACK still confirmed it SPOOFABLE (see below).

The stop-on-ACK match splits by chip vendor.
- Realtek and Atheros key on the frame's own Addr2, so they stop without active monitor: both columns are ~1
on 2.4 GHz, and on 5 GHz AM-off runs at most a copy or two above AM-on (8812au 3, 8822bu 2).
- The MediaTek and Ralink family keys on the source MAC only once active monitor registers it: AM off ignores
the ACK and retries to the limit, AM on collapses to 1.

The 8187 keys on its own silicon MAC only. The RT2500USB ships ack=False (one copy, no retries); the silicon
could stop-on-ACK if the self-MAC were programmed, but no shipped code does that.
(The 7921's old "fixed count regardless" label was just its AM-on pass being skipped when
FAKE_MAC was mis-flagged UNIMPLEMENTED.)

## HW Auto-ACK -- comparison (bench, 2026-07-16, n=100)

Does the card's hardware answer a frame addressed to it with an ACK? Numbers are ACKs counted back per
100 injected frames; controls (active monitor OFF, bogus MAC) were 0-1 in every run.

| card | spoofed MAC, AM on | spoofed MAC, AM off | own silicon MAC | bogus (control) |
|------|--------------------|---------------------|-----------------|-----------------|
| RTL8812AU  | yes (2G 104, 5G 100)   | 0   | yes (2G 107, 5G 100) | 0 |
| RTL8814AU  | yes (2G 100, 5G 100)   | 0   | yes (2G 100, 5G 100) | 0 |
| RTL8821AU  | yes (2G 100, 5G 100)   | 0   | yes (2G 101, 5G 100) | 0 |
| RTL8821CU  | yes (2G 101, 5G 100)   | 0   | yes (2G 101, 5G 100) | 0 |
| RTL8922AU  | yes (2G 100, 5G 100)   | 0   | no (2G 0, 5G 0)      | 0 |
| RTL8822BU  | yes (2G 108, 5G 100)   | 0   | yes (2G 111, 5G 100) | 0 |
| RTL8822CU  | yes (2G 101, 5G 99)    | 0   | yes (2G 102, 5G 100) | 0 |
| RTL8188EUS | yes (2G 100)           | 0   | yes (2G 100)         | 0 |
| RTL8192FU | yes (2G 102)        | 0   | yes (2G 102)         | 0 |
| AR9271     | yes (2G 100)           | 0   | yes (2G 100)         | 0 |
| MT7612U    | yes (2G 97, 5G 80)     | 0   | yes (2G 104, 5G 100) | 0 |
| MT7610U    | yes (2G 100, 5G 100)   | 0   | yes (2G 100, 5G 100) | 0 |
| MT7921AU   | yes (2G 102, 5G 100)   | 0   | no (2G 0)            | 0 |
| MT7925AU   | yes (2G 100, 5G 99)    | 0   | no (2G 0, 5G 0)      | 0 |
| RT3070     | yes (2G 100)           | 0   | no (2G 0)            | 0 |
| RT5370     | yes (2G 102)           | 0   | no (2G 0)            | 0 |
| RT5372     | yes (2G 100)           | 0   | no (2G 0)            | 0 |
| RT5572     | yes (2G 102, 5G 100)   | 0   | no (2G 0, 5G 0)      | 0 |
| RT2870     | yes (2G 100, 5G 100)   | 0   | no (2G 0, 5G 0)      | 0 |
| RT3572     | yes (2G 103)           | 0   | no (2G 0, 5G 0)      | 0 |
| RTL8187L   | n/a (no active monitor) | n/a | yes (2G 111)        | 0 |
| RT2500USB  | n/a (no active monitor) | n/a | no (2G 0)           | 0 |

No card ACKs a MAC it has only transmitted from, outside active monitor, whether probed by a stranger or by the frame's old recipient (`rx_autoack.py` step 0: 35 cards, 22 drivers, 2G, 0/100 each, 2026-11-13).

RT2500USB auto-ACKs nothing, not even its own silicon MAC (0/100, also with MAC_CSR2/3/4 programmed):
the RT2570 has no autoresponder, and its ACK emission is tied to the `DROP_NOT_TO_ME` RX filter that
monitor mode must clear.

`enter_active_monitor`'s `bssid`: on mt7921au / mt7925au at 5 GHz, a live AP's frames get ACKed on the
first try more often with it set (ch157, 50 Auths: 50/50 vs 35/50, 20/50 vs 12/50). No difference on
2.4 GHz or on rtl8922au / rtl8192eu / rtl8192fu (2026-12-10).

`tx_retries.py` counts copies by 802.11 sequence number, so the driver must stamp a distinct seq_ctrl on
every inject.
