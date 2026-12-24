# pcap2hashcat.py

> Needs hashcat mode 49800 for Hunting & Pecking, in hashcat's master branch but not in a release yet,
> and mode 51200 for H2E, which is not in hashcat yet: see [Crack](#crack).

Reads captures and writes hashcat lines for each WPA3-SAE access point whose PRNG is MediaTek's weak
`RandomByte()`: `-m 49800` lines (`SAE*01*`) for Hunting & Pecking, `-m 51200` lines (`SAE*02*`) for
H2E. How it works, step by step: [SAENGUINE-HNP.md](SAENGUINE-HNP.md).

## Run

Needs [git](https://git-scm.com/downloads) and [uv](https://docs.astral.sh/uv/). uv fetches Python
3.11+ if you don't have it.

```
git clone https://github.com/derv82/wifit3.git
cd wifit3
uv run --no-dev python scripts/sae/pcap2hashcat.py [-o NAME] [--any-chipset] PATH...
```

```
PATH            pcap/pcapng files (.cap, .pcap, .pcapng: any extension; gzip supported),
                or the directory to search recursively.
-o NAME         append SAE*01 lines to NAME.hc49800, SAE*02 lines to NAME.hc51200, skipping
                lines already in them (-o sae and -o sae.hc49800 both write sae.hc49800 and
                sae.hc51200). Without -o, lines are printed.
--any-chipset   also search APs that are not MediaTek (slower).
```

- Run it from the `wifit3` directory or a directory below it. From another directory:
  `uv run --no-dev --project path/to/wifit3 python path/to/wifit3/scripts/sae/pcap2hashcat.py PATH...`
- A file is read as a capture by its first bytes, not its extension. Other files in a directory are
  skipped; a file named on the command line that isn't a capture prints `skipped <path>: not a capture`.
- A file that can't be read, or a damaged gzip file, is skipped: `skipped <path>: <error>` on stderr.
- Lines are written as they are found. Ctrl-C while searching keeps the lines already written (Ctrl-C
  while reading writes nothing); a re-run with the same `-o` adds only the lines not already in the files.
  A later capture of the same AP can add another SAE\*01 line: its client MAC, part of the line, differs.

```
Exit status
0               success (also when 0 lines are written, or a file was skipped)
1               PATH and/or NAME dirs not found, or not writable; or stdout closed early (| head)
2               bad arguments
130             interrupted (Ctrl-C)
```

Try it on the sample captures (password: `password`):

```
uv run --no-dev python scripts/sae/pcap2hashcat.py -o sae scripts/sae/sample-captures/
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

Mode 51200 (H2E) is not in hashcat yet. Without `-o`, both kinds of line are printed together;
hashcat reports a parse error for each line of the other mode.

## Output

Lines go to stdout (or `-o`). Counts go to stderr:

```
2 capture files, 10 frames, 2 SAE APs
------------------------------------------------
    2 vulnerable APs found

SAE*01 (H&P): 2 lines (-m 49800), 2 new in sae.hc49800
SAE*02 (H2E): 0 lines (-m 51200)
```

`sae.hc49800`:

```
SAE*01*9303f8fd04d1deed35f5511cc4db7fbe7c357dcd54e471a638070209914b3ac6*9483c4fb810b*02ab98dfa6ac*474c2d4d5433303030
SAE*01*01d2fd3859dcf743c39f46cb8d33de6834471fbe487fc6fb6551d19b0c077c69*9683c4fb810b*0204a3c4dd3e*474c2d4d54333030302d4775657374
```

The first line counts capture files, frames and APs that sent SAE Commits. Each row under it counts
the APs dropped for one reason, with a hint in parentheses, and is left out when it's 0. Each AP is
counted in one row only. The last row counts the APs that gave at least one line, also when it's 0.
When the captures have no pcap or pcapng file, no 802.11 frame or no AP SAE Commit, one row at 0 says
which instead.

## Line format

Fields are hex, separated by `*`:

```
SAE*01*<PWE.x>*<AP MAC>*<client MAC>*<ESSID>                        -m 49800
SAE*02*<PT.x>*<AP MAC>*<client MAC>*<ESSID>*<password identifier>   -m 51200
```

- PWE.x and PT.x are 32 bytes, the MACs 6 bytes, the ESSID up to 32 bytes.
- The ESSID may be empty in an SAE\*01 line (Hunting & Pecking doesn't use it), never in an SAE\*02 line.
- The password identifier is up to 254 bytes, empty when the Commit has none; the `*` before it is
  always there.

## 0 lines? Why

| Row | Meaning | What to do |
|---|---|---|
| `0 pcap or pcapng files found` | None of the files is a pcap or pcapng (gzipped is fine). A file named on the command line says `skipped <path>: not a capture`. | Save the capture as pcap or pcapng (Wireshark: File > Save As). |
| `0 802.11 frames read` | The captures' link type is not 802.11 (Wireshark: Statistics > Capture File Properties > Encapsulation). | Capture with radiotap or raw 802.11. |
| `0 AP SAE Commits found` | No SAE Commit sent by an AP. A client's Commit does not count. A WPA2 capture has none. | Capture while a client connects to the AP. A wrong password is fine. For WPA2, use hcxpcapngtool and `-m 22000`. |
| `APs not Group 19` | The AP uses another group (curve), or the Commit is cut short. | Only group 19 (P-256) is supported. |
| `non-MediaTek APs skipped` | The AP's beacons and probe responses have no MediaTek vendor element, or another chipset's vendor element comes first. | Try `--any-chipset`. |
| `APs without a beacon or probe response skipped` | No beacon or probe response from the AP was captured, so its chipset is unknown. | Capture a beacon or probe response from the AP, or try `--any-chipset`. |
| `APs have unrecoverable PRNG` | The scalar did not come from `RandomByte()`: the AP's PRNG is not the weak one. Also when its latest and oldest Commits are damaged. | Nothing for modes 49800 and 51200. Capture another Commit if a frame may be damaged. |
| `hidden APs ignored` | An H2E AP hides its SSID, and nothing in the Commit's own capture file names it. | Capture a client connecting to the AP: its probe request or association request names the SSID. |
| `APs not checked` | Ctrl-C stopped the run before these APs were searched. | Run it again with the same `-o`. |

## Filters

```
APs that sent SAE Commits
  |  SAE Group 19 (P-256) only
  v
  |  MediaTek chipset only: beacon or probe response with a MediaTek vendor element
  v  (skip this filter with --any-chipset)
  |  PRNG state recovered: try the latest Commit, then the oldest, then give up
  v
one SAE*01 line per AP (Hunting & Pecking)
one SAE*02 line per AP, password identifier and SSID (H2E, only with an SSID in the Commit's file)
```

- **One line per AP.** The AP builds its Commit from its own password, not the client's. Any
  Commit from that AP gives the same password, even one sent to a client with a wrong password
  (if the AP has one password for all clients). Each SAE\*01 line has its own salt (the two MACs), so
  extra lines only make hashcat slower. An SAE\*02 line does not depend on the MACs, so the H2E lines
  are one per AP, password identifier (a client can pick one of several passwords by name) and SSID.
- **Latest, then oldest.** The latest Commit has the current password, if it changed. The oldest
  still works if the AP's firmware was fixed during the capture, or if the latest Commit is
  damaged. At most 2 state searches, about 0.2 s each, per AP and kind of Commit, and for H2E per SSID
  and password identifier too. A hidden H2E AP is searched as well, to tell a vulnerable AP (`hidden
  APs ignored`) from one that isn't (`unrecoverable PRNG`).
- **MediaTek only.** `RandomByte()` has only been found in MediaTek drivers. A state search that
  finds nothing still costs about 0.2 s.
- **SSID from the Commit's own capture file.** A beacon or probe response in that file names it,
  else a probe request or association request. An SSID from another file is not used: an AP that is
  hidden in one capture and named in a later one may have been renamed, and a line with the wrong
  ESSID never cracks. An SAE\*01 line's ESSID field may be empty: hashcat accepts that, and the SSID is
  not used to crack Hunting & Pecking. H2E uses the SSID, so an SAE\*02 line is only written with one.

## Terms

- **SAE**: Simultaneous Authentication of Equals, the WPA3-Personal handshake.
- **Commit**: the first SAE message; each side sends a random scalar and an element.
- **PWE**: Password Element, a curve point made from the password and both MACs. For Hunting &
  Pecking, hashcat guesses passwords and compares PWE.x.
- **PT**: H2E's password element, a curve point made from the password, the SSID and the password
  identifier, without the MACs. pcap2hashcat turns the PWE into PT. For H2E, hashcat compares PT.x.
- **PRNG**: pseudo-random number generator. `RandomByte()`'s state is solved from the Commit's
  scalar, which reveals the PWE.
- **Hunting & Pecking / H2E**: hunting-and-pecking and hash-to-element, the two ways SAE makes the
  PWE. Wireshark shows it in the Commit's Status code: 0 = Hunting & Pecking, 126 = H2E.
