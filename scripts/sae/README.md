# pcap2hashcat.py

> Needs hashcat mode 49800 (https://github.com/hashcat/hashcat/pull/5215). hashcat v8.1.0 and older
> don't have it.

Writes a hashcat line for each PWE derived from a WPA3-SAE Commit via bad PRNG (`RandomByte()`) in
the given .pcap file.

## Run

Needs [git](https://git-scm.com/downloads) and [uv](https://docs.astral.sh/uv/). uv fetches Python
3.11+ if you don't have it.

```
git clone https://github.com/derv82/wifit3.git
cd wifit3
uv run python scripts/sae/pcap2hashcat.py /path/to/capture.pcap
```

- Run it from the `wifit3` directory. Give the pcap's full path, or a path from that directory.
- Hashlines are appended to `capture.hc49800` in the same directory as the .pcap file.
- One hashline per AP and client pair: the PWE depends only on the password and the two MACs, so
  every Commit between the same pair gives the same line.
- Use `--bssid <mac>` to only consider frames from that BSSID.

## Requirements

The .pcap file must contain:
- A beacon from the AP containing its SSID.
- An Authentication frame from the AP containing its SAE Commit, group 19, hunting-and-pecking.
  - Hash-to-element (H2E) is not supported.
- An AP with bad PRNG, such as MediaTek's `RandomByte()` highlighted in the
  [SAEnguine paper](https://subjective.work/blog/saenguine/en.html).

A `RandomByte()` PRNG state is found in ~0.3 s.

## Output

```
Authentication frames from APs:    13
...with group-19 SAE Commits:       4
...hash-to-element (H2E):           1  (not supported)
...hunting-and-pecking (H&P):       3
...and RandomByte() PRNG:           1

1 .hc49800 lines written
```

| Row | Counts |
|---|---|
| Authentication frames from APs | Every Authentication frame an AP sent (Commits and Confirms) |
| ...with group-19 SAE Commits | Distinct Commits, retransmissions counted once |
| ...hash-to-element (H2E) | Commits whose PWE comes from H2E: skipped |
| ...hunting-and-pecking (H&P) | Commits whose PWE comes from H&P |
| ...and RandomByte() PRNG | H&P Commits whose random numbers came from `RandomByte()`: a PWE was derived |

## Why 0 lines?

Each skipped Commit prints a `[-]` line:

| Message | Meaning |
|---|---|
| `group N SAE Commit, only group 19 (P-256) is supported` | The AP used another elliptic curve. |
| `hash-to-element (H2E) Commit, not supported` | The AP derives its PWE with H2E. |
| `PRNG is not RandomByte(), no PWE` | The AP's random numbers are not from `RandomByte()`. |
| `hidden SSID that nothing in the pcap reveals` | Capture a probe response or association request too. |
| `[=] already in capture.hc49800` | An earlier run wrote this line. |

## Terms

- **SAE**: Simultaneous Authentication of Equals, the WPA3-Personal handshake.
- **Commit**: the first SAE message; each side sends a random scalar and an element.
- **PWE**: Password Element, a curve point derived from the password and both MACs. hashcat
  guesses passwords and compares the PWE.
- **PRNG**: pseudo-random number generator. `RandomByte()`'s output can be reversed from the
  Commit, which reveals the PWE.
- **H&P / H2E**: hunting-and-pecking and hash-to-element, the two ways SAE derives the PWE.
