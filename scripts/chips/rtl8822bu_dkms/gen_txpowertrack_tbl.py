"""Generate src/wifit3/chips/rtl8822bu_dkms/txpowertrack_tbl.py from halhwimg8822b_rf.c (txpowertrack*.TXT)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "driver_captures/captures_rtl88x2bu/driver-source/hal/phydm/halrf/rtl8822b/halhwimg8822b_rf.c"
POW = REPO / "driver_captures/captures_rtl88x2bu/driver-source/hal/phydm/halrf/halrf_powertracking_ce.c"
OUT = REPO / "src/wifit3/chips/rtl8822bu_dkms/txpowertrack_tbl.py"

text = SRC.read_text()
lines = text.splitlines()

arrays = {}
for m in re.finditer(r"const u8 (delta_swingidx_mp_\w+_8822b)\[\](\[D_S_SIZE\])?\s*=\s*\{(.*?)\};", text, re.S):
    name, is_2d, body = m.group(1), m.group(2), m.group(3)
    if is_2d:
        rows = [tuple(int(v) for v in r.replace("\n", " ").split(",") if v.strip())
                for r in re.findall(r"\{([^{}]*)\}", body)]
        assert all(len(r) == 30 for r in rows) and len(rows) == 3, name
        arrays[name] = (True, rows)
    else:
        vals = tuple(int(v) for v in body.replace("\n", " ").split(",") if v.strip())
        assert len(vals) == 30, name
        arrays[name] = (False, vals)

loaders = []
for m in re.finditer(r"^odm_read_and_config_mp_8822b_(txpowertrack\w*)\(struct dm_struct \*dm\)\n\{(.*?)^\}", text, re.S | re.M):
    fn, body = m.group(1), m.group(2)
    lineno = text[:m.start()].count("\n") + 1
    moves = re.findall(r"odm_move_memory\(dm, cali_info->(\w+),\s*\(void \*\)(\w+),\s*DELTA_SWINGIDX_SIZE( \* 3)?\);", body)
    assert len(moves) == 12, fn
    if fn == "txpowertrack_type19":     # phydm_hwconfig.c:683-684 dispatch is commented out
        continue
    loaders.append((fn, lineno, moves))

ptext = POW.read_text()
m = re.search(r"u32 tx_scaling_table_jaguar\[TXSCALE_TABLE_SIZE\] = \{(.*?)\};", ptext, re.S)
jag_line = ptext[:m.start()].count("\n") + 1
jag = [int(v, 16) for v in re.findall(r"0x[0-9A-Fa-f]+", re.sub(r"/\*.*?\*/", "", m.group(1)))]
assert len(jag) == 37

def fmt_row(vals, indent):
    out, line = [], indent
    for v in vals:
        s = f"{v}, "
        if len(line) + len(s) > 116:
            out.append(line.rstrip())
            line = indent
        line += s
    out.append(line.rstrip())
    return out

o = ['"""RTL8822BU TX power tracking tables: the delta-swing index tables by rfe type (halhwimg8822b_rf.c,',
     'txpowertrack*.TXT) and tx_scaling_table_jaguar (halrf_powertracking_ce.c:%d). Generated from the source."""' % jag_line,
     "from __future__ import annotations", "", "tx_scaling_table_jaguar = ("]
o += fmt_row([f"0x{v:03X}" for v in jag], "    ")
o += [")", ""]
used = sorted({a for _, _, mv in loaders for _, a, _ in mv})
for name in used:
    is_2d, vals = arrays[name]
    if is_2d:
        o.append(f"{name} = (")
        for r in vals:
            o.append("    (")
            o += fmt_row(r, "        ")
            o.append("    ),")
        o.append(")")
    else:
        o.append(f"{name} = (")
        o += fmt_row(vals, "    ")
        o.append(")")
for fn, lineno, moves in loaders:
    o += ["", "", f"def odm_read_and_config_mp_8822b_{fn}(cali_info) -> None:",
          f'    """halhwimg8822b_rf.c:{lineno}."""']
    for field, arr, three in moves:
        if three:
            o.append(f"    cali_info.{field}[:3] = [list(row) for row in {arr}]")
        else:
            o.append(f"    cali_info.{field}[:] = {arr}")
OUT.write_text("\n".join(o) + "\n")
print(OUT, len(used), "arrays", len(loaders), "loaders")
