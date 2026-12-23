"""Generate chips/rtl8852au/tables.py: the struct tables compiled into the rtw89 source, as NamedTuples.

    uv run python scripts/chips/rtl8852au/gen_tables.py

To add a table: put its C name in TABLES, after the tables it points to, and rerun (a lone number: SCALARS). A field
left out of a struct is named in LEFT_OUT; anything else that can't be worked out stops the run.
"""
from __future__ import annotations

import textwrap
from dataclasses import dataclass, field

from gen_constants import (CHIP, C_TYPES, CError, CSource, Member, array_items, is_hex, number,
                           read_source, split, wrap)

SOURCES = ("core.c", "fw.c", "led.c", "phy.c", "regd.c", "rtw8852au.c")


@dataclass
class Table:
    name: str
    fields: tuple[str, ...] = ()                        # emit only these members of the struct
    rows: dict[str, str] = field(default_factory=dict)  # emit only the rows where member == C constant


TABLES = (
    Table("rtw8852a_usb_info"),
    Table("rtw8852a_h2c_regs"),
    Table("rtw8852a_c2h_regs"),
    Table("rtw89_channels_2ghz"),
    Table("rtw89_channels_5ghz"),
    Table("rtw89_bitrates"),
    Table("rtw89_iface_limits"),
    Table("rtw89_iface_limits_mcc"),
    Table("rtw89_iface_combs"),
    Table("rtw89_hw_rate"),
    Table("otp_key_info_externalPN"),
    Table("otp_key_info_customer"),
    Table("otp_key_info_serialNum"),
    Table("rtw89_common_led_gpios"),
    Table("fw_feat_tbl", rows={"chip_id": "RTL8852A"}),
    Table("t_def"),
    Table("s_def"),
    Table("cxtbl"),
    Table("rtw89_btc_ver_defs", rows={"chip_id": "RTL8852A"}),
    Table("rtw89_ww_regd"),
    Table("rtw89_regd_map"),
    Table("rtw89_ccx_regs_ax"),
    Table("rtw89_physts_regs_ax"),
    Table("rtw89_cfo_regs_ax"),
    Table("rtw89_phy_gen_ax"),
    Table("rtw89_rs_idx_num_ax"),
    Table("rtw89_rs_nss_num_ax"),
    Table("igi_rssi_th"),
    Table("fa_th_2g"),
    Table("fa_th_5g"),
    Table("fa_th_nolink"),
    Table("rtw89_port_base_ax"),
    Table("rtw89_mac_size", fields=("wde_size1", "wde_size4", "ple_size1", "ple_size4", "wde_qt1", "wde_qt4",
                                    "ple_qt13", "ple_qt25", "ple_qt26")),
    Table("rtw8852a_hfc_chcfg_usb"),
    Table("rtw8852a_hfc_pubcfg_usb"),
    Table("rtw8852a_hfc_preccfg_usb"),
    Table("rtw8852a_hfc_param_ini_usb"),
    Table("rtw8852a_dle_mem_usb"),
    Table("rtw8852a_pwron"),
    Table("rtw8852a_pwroff"),
    Table("pwr_on_seq_8852a"),
    Table("pwr_off_seq_8852a"),
    Table("rtw8852a_page_regs"),
    Table("rtw8852a_btc_preagc_en_defs"),
    Table("rtw8852a_btc_preagc_en_defs_tbl"),
    Table("rtw8852a_btc_preagc_dis_defs"),
    Table("rtw8852a_btc_preagc_dis_defs_tbl"),
    Table("rtw8852a_imr_info"),
    Table("rtw8852a_xtal_info"),
    Table("rtw8852a_rrsr_cfgs"),
    Table("rtw8852a_rfkill_regs"),
    Table("rtw8852a_dig_regs"),
    Table("rtw8852a_edcca_regs"),
    Table("rtw8852a_sco_barker_threshold"),
    Table("rtw8852a_sco_cck_threshold"),
    Table("rtw89_btc_8852a_mon_reg"),
    Table("rtw89_8852a_lna_gain_g"),
    Table("rtw89_8852a_lna_gain_g_table"),
    Table("rtw89_8852a_tia_gain_g"),
    Table("rtw89_8852a_tia_gain_g_table"),
    Table("rtw89_8852a_lna_gain_a"),
    Table("rtw89_8852a_lna_gain_a_table"),
    Table("rtw89_8852a_tia_gain_a"),
    Table("rtw89_8852a_tia_gain_a_table"),
    Table("rtw89_8852a_phy_dig_table"),
    Table("rtw8852a_chip_info"),
)

SCALARS = ("rssi_nolink", "pd_low_th_offset", "dynamic_igi_min", "igi_max_performance_mode", "dynamic_pd_threshold_max")

# struct -> members the C fills in that the generated class doesn't have.
LEFT_OUT = {
    # Functions, and tables not in TABLES.
    "rtw89_physts_regs": "txpwr tx_info tx_common_ctrl",
    "rtw89_phy_gen_def": """bb_wrap nctl phy0_phy1_offset config_bb_gain preinit_rf_nctl bb_wrap_init
        ch_info_init btc_bttrx_en set_txpwr_byrate set_txpwr_offset set_txpwr_limit set_txpwr_limit_ru""",
    "rtw89_chip_info": """ops mac_def
        max_vht_mpdu_cap
        bb_table rf_table nctl_table dflt_parms
        wl_rssi_thres bt_rssi_thres
        rf_para_ulink_v0 rf_para_dlink_v0 rf_para_ulink_num_v0 rf_para_dlink_num_v0
        wow_reason_reg dcfo_comp nhm_report nhm_th pmac_regs wowlan_stub""",
}
# PCIe tables: None where a kept table points to them.
PCIE_TABLES = ("rtw8852a_hfc_param_ini_pcie", "rtw8852a_dle_mem_pcie")

# EFUSE map structs, emitted as offsets.
LAYOUTS = ("rtw8852a_tssi_offset", "rtw8852au_efuse", "rtw8852ae_efuse", "rtw8852a_efuse")

OPERATORS = {">=": "operator.ge", "<=": "operator.le", "<": "operator.lt"}
WIDTH = 112


@dataclass
class Value:
    text: str
    type: str
    parts: list["Value"] | None = None      # of a tuple or struct, for line breaking


class Emitter:
    def __init__(self, source: CSource) -> None:
        self.source = source
        self.structs: dict[str, dict[str, set[str]]] = {}   # class -> field -> annotations seen
        self.emitted: dict[str, Value] = {}
        self.fields: dict[str, tuple[str, ...]] = {}        # struct -> Table.fields

    def table(self, table: Table) -> str:
        c = self.source.initializer(table.name)
        kind = c.type
        self.where = f"{c.where} {table.name}"
        if table.fields:
            self.fields[kind.split()[1]] = table.fields
        if c.is_array:
            items = array_items(self.source, c.body, self.where)
            rows = list(items.values())
            if table.rows:
                rows = [row for row in rows if self.selected(kind, row, table.rows)]
            if not rows:
                raise CError(f"{self.where}: no rows")
            value = self.tuple([self.value(kind, c.pointer, row) for row in rows])
        else:
            value = self.value(kind, False, ["{", *c.body, "}"])
        self.emitted[table.name] = value
        head = f"{table.name}: {value.type} = " if c.is_array else f"{table.name} = "
        return head + "\n".join(self.lines(value, len(head), 0))

    def selected(self, kind: str, row: list[str], wanted: dict[str, str]) -> bool:
        given = self.given(self.source.struct(kind.split()[1]), row)
        return all(self.source.evaluate(given[k], self.where) == self.source.value(v) for k, v in wanted.items())

    def number(self, name: str) -> str:
        c = self.source.scalar(name)
        self.where = f"{c.where} {name}"
        return f"{name} = {self.scalar(c.type, c.body).text}"

    # C initializer -> Python

    def value(self, kind: str, pointer: bool, tokens: list[str], dims: tuple[list[str], ...] = ()) -> Value:
        if dims:
            return self.array(kind, pointer, tokens, dims)
        if kind == "function":
            return self.function(tokens)
        if pointer and kind != "char":
            return self.reference(tokens)
        if tokens and tokens[0].startswith('"') or kind == "char" and pointer:
            if len(tokens) != 1:
                raise CError(f"{self.where}: string {' '.join(tokens)}")
            return Value(tokens[0], "str")
        if kind.startswith("struct "):
            return self.struct(kind.split()[1], self.members(kind.split()[1], tokens), tokens)
        return self.scalar(kind, tokens)

    def scalar(self, kind: str, tokens: list[str]) -> Value:
        if tokens[:1] == ["{"]:
            raise CError(f"{self.where}: braces around a {kind}")
        result = self.source.evaluate(tokens, self.where) if tokens else 0
        size, signed = C_TYPES["unsigned int" if kind.startswith("enum ") else kind]
        stored = wrap(result, size, signed)
        if stored != result:
            raise CError(f"{self.where}: {result} doesn't fit a {kind}")
        if kind == "bool":
            return Value(str(bool(stored)), "bool")
        return Value(number(stored, is_hex(self.source, tokens)), "int")

    def array(self, kind: str, pointer: bool, tokens: list[str], dims: tuple[list[str], ...]) -> Value:
        if kind == "char" and not pointer:
            return Value(tokens[0], "str")
        size = int(self.source.evaluate(dims[0], self.where))
        items: dict[int, list[str]] = {}
        if tokens:
            if tokens[0] != "{":
                raise CError(f"{self.where}: array from {' '.join(tokens[:8])}")
            items = array_items(self.source, tokens[1:-1], self.where)
        if len(items) > size:
            raise CError(f"{self.where}: {len(items)} items for [{size}]")
        return self.tuple([self.value(kind, pointer, items.get(i, []), dims[1:]) for i in range(size)])

    def tuple(self, parts: list[Value]) -> Value:
        text = "(" + ", ".join(p.text for p in parts) + (",)" if len(parts) == 1 else ")")
        return Value(text, f"tuple[{union({p.type for p in parts})}, ...]", parts)

    def reference(self, tokens: list[str]) -> Value:
        """A pointer: the Python name of the table it points to."""
        tokens = tokens[1:] if tokens[:1] == ["&"] else tokens
        if tokens in ([], ["NULL"]) or tokens[0] in PCIE_TABLES:
            return Value("None", "None")
        target = self.emitted.get(tokens[0])
        if target is None:
            raise CError(f"{self.where}: points to {tokens[0]}, which is not emitted before it")
        if len(tokens) == 1:
            return Value(tokens[0], target.type)
        if len(tokens) != 3 or tokens[1] != "." or tokens[2] not in self.structs[target.type]:
            raise CError(f"{self.where}: points to {' '.join(tokens)}")
        return Value("".join(tokens), union(self.structs[target.type][tokens[2]]))

    def function(self, tokens: list[str]) -> Value:
        """fw_feat_tbl's comparison functions, read from their __DEF_FW_FEAT_COND(name, operator)."""
        prefix = "__fw_feat_cond_"
        for file_tokens, _ in self.source.files.values():
            for i, tok in enumerate(file_tokens):
                if tok == "__DEF_FW_FEAT_COND" and [prefix + file_tokens[i + 2]] == tokens:
                    return Value(OPERATORS[file_tokens[i + 4]], "Callable[[int, int], bool]")
        raise CError(f"{self.where}: function {' '.join(tokens)}")

    def given(self, members: list[Member], tokens: list[str]) -> dict[str, list[str]]:
        """Member -> value tokens of a struct initializer; x[i] = designators gather into one array."""
        names = [m.name for m in members]
        given: dict[str, list[str]] = {}
        gathered: dict[str, list[str]] = {}
        position = 0
        for part in split(tokens[1:-1]):
            if part[0] == ".":
                name, equals = part[1], part.index("=")
                if equals > 2:
                    gathered.setdefault(name, []).extend([*part[2:equals], *part[equals:], ","])
                    position = names.index(name) + 1
                    continue
                part = part[equals + 1:]
            else:
                name = names[position]
            if name not in names:
                raise CError(f"{self.where}: no member {name}")
            if name in given or name in gathered:
                raise CError(f"{self.where}: {name} set twice")
            given[name] = part
            position = names.index(name) + 1
        return {**given, **{name: ["{", *items, "}"] for name, items in gathered.items()}}

    def struct(self, name: str, members: list[Member], tokens: list[str]) -> Value:
        if tokens and tokens[0] != "{":
            raise CError(f"{self.where}: struct from {' '.join(tokens[:8])}")
        given = self.given(members, tokens) if tokens else {}
        left_out = LEFT_OUT.get(name, "").split()
        if unknown := set(left_out) - {m.name for m in members}:
            raise CError(f"{name} has no {sorted(unknown)}")
        kept = [m for m in members if m.name not in left_out and (name not in self.fields
                                                                  or m.name in self.fields[name])]
        if name in self.fields and len(kept) != len(self.fields[name]):
            raise CError(f"{name}: Table.fields names a member it doesn't have")
        for m in kept:      # a function pointer nobody set is NULL
            if m.type == "function" and m.name not in given:
                raise CError(f"{self.where}: {m.name} is a function pointer; leave it out")
        seen = self.structs.setdefault(name, {m.name: set() for m in kept})
        parts = []
        for m in kept:
            value = self.member(name, m, given.get(m.name, []))
            seen[m.name].add(value.type)
            parts.append(Value(f"{m.name}={value.text}", value.type, value.parts))
        return Value(f"{name}({', '.join(p.text for p in parts)})", name, parts)

    def member(self, struct: str, m: Member, tokens: list[str]) -> Value:
        if m.members is not None:       # a struct without a tag is named after its member
            if len(m.dims) != 1:
                raise CError(f"{struct}.{m.name}: struct defined in place")
            name = m.type.split()[1] if " " in m.type else f"{struct}_{m.name}"
            items = array_items(self.source, tokens[1:-1], self.where)
            size = int(self.source.evaluate(m.dims[0], self.where))
            return self.tuple([self.struct(name, m.members, items.get(i, [])) for i in range(size)])
        return self.value(m.type, m.pointer, tokens, tuple(m.dims))

    def members(self, name: str, tokens: list[str]) -> list[Member]:
        if not name.startswith("ieee80211_"):
            return self.source.struct(name)
        # mac80211's structs aren't in this source: take the members the driver sets.
        return [Member(part[1], "u32", part[3] in self.emitted, [], None, None) for part in split(tokens[1:-1])]

    # layout

    def lines(self, value: Value, used: int, indent: int) -> list[str]:
        """The value on one line if it fits, else one part per line."""
        plain = value.parts is None or value.type not in self.structs and all(p.parts is None for p in value.parts)
        if value.parts is None or used + len(value.text) <= WIDTH and (plain or value.type in self.structs or indent):
            return [value.text]
        if plain:
            pad = " " * (indent + 4)
            return ["(", *textwrap.wrap(value.text[1:-1].rstrip(",") + ",", WIDTH, initial_indent=pad,
                                        subsequent_indent=pad), " " * indent + ")"]
        opening = value.text[:value.text.index("(") + 1]
        out = [opening]
        for part in value.parts:
            prefix = ""
            if value.type in self.structs:
                prefix = part.text[:part.text.index("=") + 1]
                part = Value(part.text[len(prefix):], part.type, part.parts)
            inner = self.lines(part, indent + 5 + len(prefix), indent + 4)
            out += [" " * (indent + 4) + prefix + inner[0], *inner[1:]]
            out[-1] += ","
        return [*out, " " * indent + ")"]

    def classes(self) -> list[str]:
        out = []
        for name, fields in self.structs.items():
            out += [f"class {name}(NamedTuple):", *(f"    {f}: {union(types)}" for f, types in fields.items()),
                    "", ""]
        return out

    def offsets(self, name: str) -> list[str]:
        members = self.source.struct(name)
        _, fields = self.source.layout(members)
        out = [f"class {name}:"]
        for m in members:
            offset, width, bit = fields[m.name]
            if m.name.startswith("rsvd"):
                continue
            if m.bits is not None:
                bits = int(self.source.evaluate(m.bits, name))
                out.append(f"    {m.name} = ({offset:#x}, {((1 << bits) - 1) << bit:#04x})")
            elif m.dims or m.type.startswith("struct "):
                out.append(f"    {m.name} = slice({offset:#x}, {offset + width:#x})")
            elif m.type == "u8":
                out.append(f"    {m.name} = {offset:#x}")
            elif m.type == "union" and m.members is not None:
                for inner, (_, size, _) in self.source.layout(m.members, union=True)[1].items():
                    out.append(f"    {inner} = slice({offset:#x}, {offset + size:#x})")
            else:
                raise CError(f"{name}.{m.name}: {m.type}")
        return out


def union(types: set[str]) -> str:
    return " | ".join(sorted(types, key=lambda t: (t == "None", t)))


def main() -> None:
    source = read_source(*SOURCES)
    emitter = Emitter(source)
    tables = [emitter.table(t) for t in TABLES]
    out = ['"""Struct tables compiled into the rtw89 driver source, under their C names.',
           "Generated by scripts/chips/rtl8852au/gen_tables.py: change it there, don't edit here.\"\"\"",
           "from __future__ import annotations", "", "import operator", "from typing import Callable, NamedTuple",
           "", "", *emitter.classes(),
           "# EFUSE map: a u8 is its offset, an array or struct a slice, a bitfield (offset, mask).", ""]
    for name in LAYOUTS:
        out += [*emitter.offsets(name), "", ""]
    out += [line for table in tables for line in (table, "")]
    out += [*map(emitter.number, SCALARS), ""]
    (CHIP / "tables.py").write_text("\n".join(out[:-1]) + "\n", encoding="utf-8", newline="\n")
    print(f"tables.py: {len(tables)} tables, {len(SCALARS)} numbers, {len(LAYOUTS)} layouts")


if __name__ == "__main__":
    main()
