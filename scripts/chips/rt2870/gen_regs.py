"""Generate chips/rt2870/regs.py from the kernel rt2x00 headers and rt2800lib.c's rf_vals table.

    uv run python scripts/chips/rt2870/gen_regs.py driver_sources/rt2x00-source-v7.0
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
OUT = REPO / "src" / "wifit3" / "chips" / "rt2870" / "regs.py"
HEADERS = ("rt2x00usb.h", "rt2800usb.h", "rt2800.h", "rt2x00reg.h", "rt2x00.h", "rt2x00queue.h")

_DEFINE = re.compile(r"^#define\s+([A-Z][A-Z0-9_]*)\s+(.+?)\s*(?:/\*.*)?$")
_FIELD = re.compile(r"^FIELD(?:8|16|32)\(\s*(0x[0-9a-fA-F]+)\s*\)$")
_NUM = re.compile(r"^\(?\s*(-?(?:0[xX][0-9a-fA-F]+|\d+))[uUlL]*\s*\)?$")
_ENUM_MEMBER = re.compile(r"^\s*([A-Z][A-Z0-9_]*)\s*(?:=\s*([^,/]+?))?\s*,?\s*(?:/\*.*)?$")
_EXPR_TOKEN = re.compile(r"0x[0-9a-fA-F]+|\d+|[A-Z][A-Z0-9_]*|[-+*()<>|&~ ]+")


def _parse_value(raw: str, known: dict[str, int]) -> int | None:
    raw = raw.strip().replace("sizeof(__le32)", "4")
    m = _FIELD.match(raw)
    if m:
        return int(m.group(1), 16)
    m = _NUM.match(raw)
    if m:
        return int(m.group(1), 0)
    tokens = _EXPR_TOKEN.findall(raw)
    if "".join(tokens).replace(" ", "") != raw.replace(" ", ""):
        return None
    expr = []
    for tok in tokens:
        if re.fullmatch(r"[A-Z][A-Z0-9_]*", tok):
            if tok not in known:
                return None
            expr.append(str(known[tok]))
        else:
            expr.append(tok)
    try:
        return int(eval("".join(expr), {"__builtins__": {}}))  # noqa: S307 (kernel header ints only)
    except Exception:  # noqa: BLE001
        return None


def parse_headers(src: Path) -> tuple[dict[str, int], dict[str, str]]:
    values: dict[str, int] = {}
    origin: dict[str, str] = {}
    for name in HEADERS:
        lines = (src / name).read_text().splitlines()
        for lineno, line in enumerate(lines, 1):
            m = _DEFINE.match(line.strip())
            if not m or m.group(1) in values:
                continue
            v = _parse_value(m.group(2), values)
            if v is not None:
                values[m.group(1)] = v
                origin[m.group(1)] = f"{name}:{lineno}"
        _parse_enums(lines, name, values, origin)
    return values, origin


def _parse_enums(lines: list[str], name: str, values: dict[str, int], origin: dict[str, str]) -> None:
    """``enum x { A = 1, B, ... };`` members, implicit values counting up from the previous one."""
    in_enum, nxt = False, 0
    for lineno, line in enumerate(lines, 1):
        if re.match(r"^\s*enum\s+\w+\s*\{", line):
            in_enum, nxt = True, 0
            continue
        if in_enum and line.strip().startswith("}"):
            in_enum = False
            continue
        if not in_enum:
            continue
        m = _ENUM_MEMBER.match(line)
        if not m:
            continue
        v = _parse_value(m.group(2), values) if m.group(2) else nxt
        if v is None:
            continue
        nxt = v + 1
        if m.group(1) not in values:
            values[m.group(1)] = v
            origin[m.group(1)] = f"{name}:{lineno}"


def parse_eeprom_map(src: Path) -> tuple[dict[str, int], int]:
    """``rt2800_eeprom_map[]``: the EEPROM word index of each ``enum rt2800_eeprom_word`` entry
    on everything but RT3593/RT3883/RT6352."""
    lines = (src / "rt2800lib.c").read_text().splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("static const unsigned int rt2800_eeprom_map["))
    out = {}
    for ln in lines[start + 1:]:
        if ln.startswith("};"):
            break
        m = re.match(r"\s*\[(EEPROM_[A-Z0-9_]+)\]\s*=\s*(0x[0-9a-fA-F]+)", ln)
        if m:
            out[m.group(1)] = int(m.group(2), 16)
    return out, start + 1


def parse_rf_vals(src: Path) -> tuple[list[tuple[int, int, int, int, int]], int]:
    """``static const struct rf_channel rf_vals[]`` rows: (channel, rf1, rf2, rf3, rf4)."""
    lines = (src / "rt2800lib.c").read_text().splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("static const struct rf_channel rf_vals[]"))
    rows = []
    for ln in lines[start + 1:]:
        if ln.startswith("};"):
            break
        m = re.match(r"\s*\{\s*(\d+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+)\s*\}",
                     ln)
        if m:
            rows.append(tuple(int(g, 0) for g in m.groups()))
    return rows, start + 1


def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "driver_sources" / "rt2x00-source-v7.0"
    values, origin = parse_headers(src)
    rf_vals, rf_line = parse_rf_vals(src)
    eeprom_map, map_line = parse_eeprom_map(src)
    out = [
        f'"""rt2x00 register addresses, bitfields and constants, generated from {src.name}/{{'
        + ",".join(HEADERS) + "}",
        'and rt2800lib.c\'s rf_vals. Regenerate with scripts/chips/rt2870/gen_regs.py; do not edit."""',
        "# ruff: noqa: E501",
        "",
    ]
    for name, v in values.items():
        if name in eeprom_map or name == "EEPROM_WORD_COUNT":   # enum ordinals, not word indices
            continue
        out.append(f"{name} = {v:#x}  # {origin[name]}" if v >= 0 else f"{name} = {v}  # {origin[name]}")
    out.append("")
    out.append(f"# rt2800lib.c:{map_line} rt2800_eeprom_map: EEPROM word index per rt2800_eeprom_word")
    for name, idx in eeprom_map.items():
        out.append(f"{name} = {idx:#06x}")
    out.append("")
    out.append(f"# rt2800lib.c:{rf_line} rf_vals: channel -> (rf1, rf2, rf3, rf4)")
    out.append("rf_vals = {")
    for ch, r1, r2, r3, r4 in rf_vals:
        out.append(f"    {ch}: ({r1:#010x}, {r2:#010x}, {r3:#010x}, {r4:#010x}),")
    out.append("}")
    OUT.write_text("\n".join(out) + "\n")
    print(f"wrote {OUT.relative_to(REPO)}: {len(values)} defines, {len(rf_vals)} rf_vals rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
