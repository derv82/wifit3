# pcap2hashcat.py

> Needs hashcat mode 49800. It is in hashcat's master branch, not in a release yet: see
> [Crack](#crack).

Reads captures and writes a hashcat `-m 49800` line (`SAE*01*`) for each WPA3-SAE access point
whose PRNG is MediaTek's weak `RandomByte()`. How it works, step by step: [SAENGUINE-HNP.md](SAENGUINE-HNP.md).

## Run

Needs [git](https://git-scm.com/downloads) and [uv](https://docs.astral.sh/uv/). uv fetches Python
3.11+ if you don't have it.

```
git clone https://github.com/derv82/wifit3.git
cd wifit3
uv run python scripts/sae/pcap2hashcat.py [-o OUTFILE] [--any-chipset] PATH...
```

```
PATH            pcap/pcapng files (.cap, .pcap, .pcapng: any extension; gzip supported),
                or the directory to search recursively.
-o OUTFILE      file to append the lines to. Without -o, lines are printed.
--any-chipset   also search APs that are not MediaTek (slower).
```

- Run it from the `wifit3` directory or a directory below it. From another directory:
  `uv run --project path/to/wifit3 python path/to/wifit3/scripts/sae/pcap2hashcat.py PATH...`
- A file is read as a capture by its first bytes, not its extension. Other files are skipped.
- A file that can't be read, or a damaged gzip file, is skipped: `skipped <path>: <error>` on stderr.

```
Exit status
0               success (also when 0 lines are written, or a file was skipped)
1               a PATH or the OUTFILE directory was not found, or OUTFILE is a directory or
                is not writable (nothing is read); or writing OUTFILE failed
2               bad arguments
```

Try it on the sample captures (password: `password`):

```
uv run python scripts/sae/pcap2hashcat.py -o sae.hc49800 scripts/sae/sample-captures/
```

## Crack

Mode 49800 is in hashcat's master branch since 2026-12-21 (commit `b28ef0dfc`, PR #5215). It is not
in a release yet: hashcat v8.1.0 and older don't have it. Build hashcat from source:

```
git clone https://github.com/hashcat/hashcat.git
cd hashcat
make
./hashcat -m 49800 path/to/sae.hc49800 wordlist.txt
```

- Windows: see hashcat's [BUILD.md](https://github.com/hashcat/hashcat/blob/master/BUILD.md).
- Windows PowerShell 5.1: `>` writes UTF-16, which hashcat can't load. Use `-o` there.

## Output

Lines go to stdout (or `-o`). Counts go to stderr:

```
Files read: 2   Capture files: 2   Frames: 10

APs that sent SAE Commits        2
  using SAE Group 19             2
  Hunting & Pecking              2
  MediaTek chipset               2
  PRNG state recovered           2

SAE*01 lines saved to sae.hc49800: 2
```

`sae.hc49800`:

```
SAE*01*01d2fd3859dcf743c39f46cb8d33de6834471fbe487fc6fb6551d19b0c077c69*9683c4fb810b*0204a3c4dd3e*474c2d4d54333030302d4775657374
SAE*01*9303f8fd04d1deed35f5511cc4db7fbe7c357dcd54e471a638070209914b3ac6*9483c4fb810b*02ab98dfa6ac*474c2d4d5433303030
```

Each row counts APs that also passed the rows above it. In the first three rows, an AP is counted if
any of its Commits passes. "PRNG state recovered" tries only the AP's latest and oldest Commit.
The list stops at the first 0.

## 0 lines? Why

| Row that is 0 | Meaning | What to do |
|---|---|---|
| APs that sent SAE Commits | No SAE Commit sent by an AP. A client's Commit does not count. With `Frames: 0`, the captures' link type is not 802.11: raw 802.11, radiotap and Prism are read; PPI, AVS and Ethernet are not (Wireshark: Statistics > Capture File Properties > Encapsulation). | Capture while a client connects to the AP. A wrong password is fine. With `Frames: 0`, capture with radiotap or raw 802.11. |
| using SAE Group 19 | The AP uses another group (curve), or the Commit is cut short. | Only group 19 (P-256) is supported. |
| Hunting & Pecking | The AP uses H2E (Status code 126). | H2E is not supported yet. |
| MediaTek chipset | No beacon or probe response with a MediaTek vendor element, or another chipset's vendor element comes first. 0 also when no beacon or probe response from the AP was captured. | Capture a beacon or probe response from the AP, or try `--any-chipset`. |
| PRNG state recovered | The scalar did not come from `RandomByte()`: the AP's PRNG is not the weak one. Also 0 when its latest and oldest Commits are damaged. | Nothing for mode 49800. Capture another Commit if a frame may be damaged. |

## Filters

```
APs that sent SAE Commits
  |  SAE Group 19 (P-256) only
  v
  |  Hunting & Pecking only (H2E: not supported yet)
  v
  |  MediaTek chipset only: beacon or probe response with a MediaTek vendor element
  v  (skip this filter with --any-chipset)
  |  PRNG state recovered: try the latest Commit, then the oldest, then give up
  v
one SAE*01 line per AP
```

- **One line per AP.** The AP builds its Commit from its own password, not the client's. Any
  Commit from that AP gives the same password, even one sent to a client with a wrong password
  (if the AP has one password for all clients). Each line has its own salt (the two MACs), so extra
  lines only make hashcat slower.
- **Latest, then oldest.** The latest Commit has the current password, if it changed. The oldest
  still works if the AP's firmware was fixed during the capture, or if the latest Commit is
  damaged. At most 2 state searches per AP, about 0.2 s each.
- **MediaTek only.** `RandomByte()` has only been found in MediaTek drivers. A state search that
  finds nothing still costs about 0.2 s.
- **Hidden SSID.** The line's ESSID field is empty unless a probe response or beacon in the
  captures reveals the SSID. hashcat accepts an empty ESSID; the SSID is not used to crack Hunting
  & Pecking.

## Terms

- **SAE**: Simultaneous Authentication of Equals, the WPA3-Personal handshake.
- **Commit**: the first SAE message; each side sends a random scalar and an element.
- **PWE**: Password Element, a curve point made from the password and both MACs. hashcat guesses
  passwords and compares PWE.x.
- **PRNG**: pseudo-random number generator. `RandomByte()`'s state is solved from the Commit's
  scalar, which reveals the PWE.
- **Hunting & Pecking / H2E**: hunting-and-pecking and hash-to-element, the two ways SAE makes the
  PWE. Wireshark shows it in the Commit's Status code: 0 = Hunting & Pecking, 126 = H2E.
