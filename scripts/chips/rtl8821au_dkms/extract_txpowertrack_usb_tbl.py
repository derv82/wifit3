"""Extract the 8821a TxPowerTrack_USB delta-swing tables (halhwimg8821a_rf.c) and tx_scaling_table_jaguar
(halrf_powertracking_ce.c) into txpowertrack_usb_tbl.py.

Run: uv run python scripts/chips/rtl8821au_dkms/extract_txpowertrack_usb_tbl.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "driver_sources/lucidduck-8821au-20210708-e38e0cc/hal/phydm"
HWIMG = SRC / "rtl8821a/halhwimg8821a_rf.c"
POWERTRACKING_H = SRC / "halrf/halrf_powertracking_ce.h"
POWERTRACKING_C = SRC / "halrf/halrf_powertracking_ce.c"
OUT = REPO / "src/wifit3/chips/rtl8821au_dkms/txpowertrack_usb_tbl.py"

TABLES_2G = ["2ga_p", "2ga_n", "2gb_p", "2gb_n", "2g_cck_a_p", "2g_cck_a_n", "2g_cck_b_p", "2g_cck_b_n"]
TABLES_5G = ["5ga_p", "5ga_n", "5gb_p", "5gb_n"]


def c_name(table: str) -> str:
    return f"g_delta_swing_table_idx_mp_{table}_txpowertrack_usb_8821a"


def array_body(text: str, name: str) -> str:
    m = re.search(rf"\b{re.escape(name)}\s*\[[^\]]*\]\s*(?:\[[^\]]*\]\s*)?=\s*{{", text)
    if m is None:
        raise ValueError(f"{name}: definition not found")
    start = m.end() - 1
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    raise ValueError(f"{name}: unterminated initializer")


def ints(body: str) -> list[int]:
    body = re.sub(r"/\*.*?\*/|//[^\n]*", "", body, flags=re.S)
    return [int(t, 0) for t in re.findall(r"0[xX][0-9A-Fa-f]+|\d+", body)]


def define(text: str, name: str) -> int:
    return int(re.search(rf"#define\s+{name}\s+(\d+)", text).group(1))


def main() -> int:
    hwimg = HWIMG.read_text(errors="replace")
    powertracking_h = POWERTRACKING_H.read_text(errors="replace")
    delta_swingidx_size = define(powertracking_h, "DELTA_SWINGIDX_SIZE")
    txscale_table_size = define(powertracking_h, "TXSCALE_TABLE_SIZE")
    lines = [
        "# Auto-extracted from vendor C halhwimg8821a_rf.c (TxPowerTrack_USB.TXT, g_delta_swing_table_idx_mp_*)",
        "# and halrf_powertracking_ce.c (tx_scaling_table_jaguar).",
        "# Regenerate with scripts/chips/rtl8821au_dkms/extract_txpowertrack_usb_tbl.py.",
    ]
    for table in TABLES_2G:
        vals = ints(array_body(hwimg, c_name(table)))
        if len(vals) != delta_swingidx_size:
            print(f"FAIL: {c_name(table)} has {len(vals)} entries, expected {delta_swingidx_size}")
            return 1
        lines.append(f"{c_name(table)} = ({', '.join(map(str, vals))})")
    for table in TABLES_5G:
        body = array_body(hwimg, c_name(table))
        rows = [ints(row) for row in re.findall(r"\{([^{}]*)\}", body)]
        if len(rows) != 3 or any(len(row) != delta_swingidx_size for row in rows):
            print(f"FAIL: {c_name(table)} is not 3 x {delta_swingidx_size}")
            return 1
        lines.append(f"{c_name(table)} = (")
        lines += [f"    ({', '.join(map(str, row))})," for row in rows]
        lines.append(")")
    scale = ints(array_body(POWERTRACKING_C.read_text(errors="replace"), "tx_scaling_table_jaguar"))
    if len(scale) != txscale_table_size:
        print(f"FAIL: tx_scaling_table_jaguar has {len(scale)} entries, expected {txscale_table_size}")
        return 1
    lines.append(f"tx_scaling_table_jaguar = ({', '.join(f'0x{v:03X}' for v in scale)})")
    OUT.write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT.name} ({len(TABLES_2G)} x {delta_swingidx_size} + {len(TABLES_5G)} x 3 x {delta_swingidx_size}"
          f" + {txscale_table_size})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
