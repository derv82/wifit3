"""Generate chips/rtl8852au/constants.py: register, field-mask and enum constants of the rtw89 source, by name.

    uv run python scripts/chips/rtl8852au/gen_constants.py

Emits what the port, its tests and its scripts import from constants.py. To add a constant: import it by its C name
and rerun. A name the C doesn't have, or whose value can't be worked out, stops the run. gen_tables.py imports the C
reader below.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "driver_captures" / "no-airmon" / "rtl8852au-tplink-2357-013f" / "driver-source"
CHIP = REPO / "src" / "wifit3" / "chips" / "rtl8852au"

HEADERS = ("reg.h", "core.h", "mac.h", "fw.h", "txrx.h", "usb.h", "phy.h", "coex.h", "efuse.h", "cam.h", "rtw8852a.h",
           "efuse.c", "coex.c", "rtw8852a.c", "mac.c", "phy.c")
# nl80211 / cfg80211 / Ethernet names the driver uses but doesn't define.
KERNEL_HEADERS = (
    REPO / "driver_sources" / "linux-mac80211-v6.19.14" / "include" / "uapi" / "linux" / "nl80211.h",
    REPO / "driver_sources" / "linux-mac80211-v6.19.14" / "include" / "net" / "cfg80211.h",
    REPO / "driver_sources" / "linux-mac80211-v6.19.14" / "include" / "net" / "mac80211.h",
    REPO / "driver_sources" / "linux-mac80211-v6.19.14" / "include" / "linux" / "ieee80211.h",
    REPO / "driver_sources" / "morrownr-8821au-20210708" / "include" / "if_ether.h",
)
# The kernel the captures were taken on: vermagic in capture-*_logs/driver.log.
LINUX_VERSION = "KERNEL_VERSION(6, 19, 14)"
# Taken as set: in these files it gates only the WoWLAN stub, which nothing here emits.
KERNEL_CONFIG = ("CONFIG_PM",)

_TOKEN = re.compile(
    r"""(?P<space>\s+)|(?P<tok>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])'|\w+"""
    r"""|\.\.\.|\#\#|->|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|[-+*/%&|^]=|[-+*/%&|^~!<>=?:;,.(){}\[\]\#])""")
_IDENT = re.compile(r"[A-Za-z_]\w*\Z")
_BINARY = {"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7,
           "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}
# C type -> (bytes, signed). An enum is an int, a pointer is 8 bytes.
C_TYPES = {"u8": (1, False), "s8": (1, True), "char": (1, True), "bool": (1, False), "u16": (2, False),
           "__le16": (2, False), "s16": (2, True), "u32": (4, False), "__le32": (4, False), "s32": (4, True),
           "int": (4, True), "unsigned int": (4, False), "u64": (8, False), "__le64": (8, False),
           "unsigned long": (8, False)}
# Marks a stretch of code behind an #if this script can't decide; whatever contains it can't be used.
UNDECIDED = "<undecided #if>"


class CError(Exception):
    pass


@dataclass
class Macro:
    params: list[str] | None
    body: list[str]
    where: str


@dataclass
class Enumerator:
    enum: str
    where: str
    base: list[str] | None      # the last explicit initializer at or before it; None: the enum starts at 0
    offset: int                 # how many enumerators after that initializer


@dataclass
class Member:
    name: str
    type: str                   # C type, "struct x", "enum x" or "function"
    pointer: bool
    dims: list[list[str]]
    bits: list[str] | None
    members: list["Member"] | None      # own members of a struct / union defined in place


@dataclass
class Definition:
    type: str
    pointer: bool
    is_array: bool
    body: list[str]             # the tokens between the braces
    where: str


def tokenize(text: str, where: str) -> list[str]:
    out, pos = [], 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m is None:
            raise CError(f"{where}: can't tokenize {text[pos:pos + 40]!r}")
        if m["tok"]:
            out.append(m["tok"])
        pos = m.end()
    return out


def closing(tokens: list[str], start: int) -> int:
    """Index of the bracket closing the one at `start`."""
    depth = 0
    for i in range(start, len(tokens)):
        if tokens[i] in ("(", "{", "["):
            depth += 1
        elif tokens[i] in (")", "}", "]"):
            depth -= 1
            if depth == 0:
                return i
    raise CError(f"unbalanced: {' '.join(tokens[start:start + 12])}")


def split(tokens: list[str], sep: str = ",") -> list[list[str]]:
    """Split on `sep` outside brackets; an empty last part (trailing separator) is dropped."""
    parts, depth = [[]], 0
    for tok in tokens:
        if tok in ("(", "{", "["):
            depth += 1
        elif tok in (")", "}", "]"):
            depth -= 1
        if tok == sep and depth == 0:
            parts.append([])
        else:
            parts[-1].append(tok)
    return parts if parts[-1] else parts[:-1]


class CSource:
    """The #defines, enums, structs and initializers of a set of C files."""

    def __init__(self, paths: list[Path]) -> None:
        self.macros = {"LINUX_VERSION_CODE": Macro(None, tokenize(LINUX_VERSION, ""), "LINUX_VERSION")}
        self.redefined: dict[str, str] = {}
        self.undecided: dict[str, str] = {}
        self.enums: dict[str, list[str]] = {}
        self.enumerators: dict[str, Enumerator] = {}
        self.files: dict[str, tuple[list[str], list[int]]] = {}
        for path in paths:
            self._read(path)
        for name in self.files:
            self._expand_declarations(name)
            self._collect_enums(name)

    # preprocessor

    def _read(self, path: Path) -> None:
        text = re.sub(r'"(?:\\.|[^"\\\n])*"|/\*.*?\*/|//[^\n]*',
                      lambda m: m[0] if m[0][0] == '"' else " " + "\n" * m[0].count("\n"),
                      path.read_text(encoding="utf-8"), flags=re.S)
        tokens, lines = [], []
        regions: list[list] = []        # [state now, an earlier branch was taken]; state None: undecided
        physical = text.split("\n")
        i = 0
        while i < len(physical):
            where, line = f"{path.name}:{i + 1}", physical[i]
            number = i + 1
            while line.endswith("\\"):
                i += 1
                line = line[:-1] + " " + physical[i]
            i += 1
            directive = re.match(r"\s*#\s*(\w+)\s*(.*)", line)
            if directive is None:
                if all(r[0] for r in regions):
                    found = tokenize(line, where)
                    tokens += found
                    lines += [number] * len(found)
                continue
            word, rest = directive.groups()
            if word in ("if", "ifdef", "ifndef"):
                live = all(r[0] is not False for r in regions)
                state = self._condition(word, rest, where) if live else False
                regions.append([state, state])
                if state is None:
                    tokens.append(UNDECIDED)
                    lines.append(number)
            elif word in ("elif", "else"):
                before = regions[-1][1]
                if before is None:
                    continue
                if before:
                    regions[-1][0] = False
                else:
                    live = all(r[0] is not False for r in regions[:-1])
                    state = (word == "else" or self._condition("if", rest, where)) if live else False
                    regions[-1] = [state, state]
            elif word == "endif":
                regions.pop()
            elif word in ("define", "undef") and all(r[0] is not False for r in regions):
                m = re.match(r"(\w+)(\(([^)]*)\))?\s*(.*)", rest)
                assert m is not None, where
                name = m[1]
                if any(r[0] is None for r in regions):
                    self.undecided[name] = where
                elif word == "undef":
                    self.macros.pop(name, None)
                else:
                    params = None if m[2] is None else [p.strip() for p in m[3].split(",") if p.strip()]
                    macro = Macro(params, tokenize(m[4], where), where)
                    old = self.macros.get(name)
                    if old is not None and (old.params, old.body) != (macro.params, macro.body):
                        self.redefined[name] = f"{old.where} and {where}"
                    self.macros[name] = macro
        if regions:
            raise CError(f"{path.name}: unterminated #if")
        self.files[path.name] = (tokens, lines)

    def _condition(self, word: str, text: str, where: str) -> bool | None:
        """None when it depends on the kernel configuration, which the source doesn't record."""
        if word != "if":
            name = text.split()[0]
            if name in KERNEL_CONFIG:
                return word == "ifdef"
            if name not in self.macros and (name.startswith("CONFIG_") or name in self.undecided):
                return None
            return (name in self.macros) == (word == "ifdef")
        if re.search(r"\b(CONFIG_|IS_ENABLED|defined)", text):
            return None
        return bool(self.evaluate(tokenize(text, where), where))

    def expand(self, tokens: list[str], hidden: frozenset[str] = frozenset()) -> list[str]:
        out, i = [], 0
        while i < len(tokens):
            name = tokens[i]
            i += 1
            macro = self.macros.get(name) if name not in hidden else None
            if macro is None or (macro.params is not None and tokens[i:i + 1] != ["("]):
                out.append(name)
                continue
            if name in self.redefined:
                raise CError(f"{name} is defined twice with different values: {self.redefined[name]}")
            body = macro.body
            if macro.params is not None:
                end = closing(tokens, i)
                args = split(tokens[i + 1:end])
                params = [p.removesuffix("...") for p in macro.params]
                if macro.params and macro.params[-1].endswith("..."):
                    n = len(params) - 1
                    rest: list[str] = []
                    for arg in args[n:]:
                        rest += [*arg, ","]
                    if tokens[end - 1] != ",":
                        rest = rest[:-1]
                    args = [*args[:n], rest]
                if len(args) != len(params):
                    raise CError(f"{name} ({macro.where}): {len(args)} arguments for {len(params)}")
                body = self._substitute(macro, dict(zip(params, args)), hidden)
                i = end + 1
            out += self.expand(body, hidden | {name})
        return out

    def _substitute(self, macro: Macro, args: dict[str, list[str]], hidden: frozenset[str]) -> list[str]:
        out: list[str] = []
        body, i = macro.body, 0
        while i < len(body):
            tok = body[i]
            if tok == "#":
                raise CError(f"{macro.where}: # is not handled")
            if tok == "##":
                right = args.get(body[i + 1], [body[i + 1]])
                out[-1:] = [out[-1] + right[0], *right[1:]]
                i += 2
                continue
            if tok in args:
                out += args[tok] if body[i + 1:i + 2] == ["##"] else self.expand(args[tok], hidden)
            else:
                out.append(tok)
            i += 1
        return out

    # declarations

    def _expand_declarations(self, file: str) -> None:
        """Expand the DECLARE_* macros that define a table."""
        tokens, lines, i = *self.files[file], 0
        while i < len(tokens):
            if tokens[i].startswith("DECLARE_") and tokens[i] in self.macros and tokens[i + 1] == "(":
                end = closing(tokens, i + 1) + 1
                expanded = self.expand(tokens[i:end])
                tokens[i:end] = expanded
                lines[i:end] = [lines[i]] * len(expanded)
            i += 1

    def _collect_enums(self, file: str) -> None:
        tokens, lines = self.files[file]
        for i, tok in enumerate(tokens):
            if tok != "enum" or "{" not in tokens[i + 1:i + 3]:
                continue
            start = tokens.index("{", i)
            name = tokens[i + 1] if start == i + 2 else f"{file}:{lines[i]}"
            end = closing(tokens, start)
            where = f"{file}:{lines[i]}"
            if UNDECIDED in tokens[start:end]:
                self.undecided.update({t: where for t in tokens[start:end] if _IDENT.match(t)})
                continue
            members: list[str] = []
            base, offset = None, 0
            for part in split(self._expand_calls(tokens[start + 1:end])):
                if part[1:2] == ["="]:
                    base, offset = part[2:], 0
                elif len(part) != 1:
                    raise CError(f"{where}: enumerator {' '.join(part)}")
                self.enumerators[part[0]] = Enumerator(name, where, base, offset)
                members.append(part[0])
                offset += 1
            self.enums[name] = members

    def _expand_calls(self, tokens: list[str]) -> list[str]:
        """Expand the macros that stand in place of enumerators; leave initializers for evaluate()."""
        calls = [t for i, t in enumerate(tokens) if tokens[i + 1:i + 2] == ["("]
                 and t in self.macros and (i == 0 or tokens[i - 1] in (",", "{"))]
        return self.expand(tokens) if calls else tokens

    def struct(self, name: str) -> list[Member]:
        for file, (tokens, lines) in self.files.items():
            for i, tok in enumerate(tokens):
                if tok in ("struct", "union") and tokens[i + 1:i + 3] == [name, "{"]:
                    return self._members(tokens[i + 3:closing(tokens, i + 2)], f"{file}:{lines[i]}")
        raise CError(f"struct {name} not found")

    def _members(self, tokens: list[str], where: str) -> list[Member]:
        if UNDECIDED in tokens:
            raise CError(f"{where}: struct holds an undecided #if")
        out = []
        for decl in split(tokens, ";"):
            decl = [t for t in decl if t not in ("const", "volatile", "__packed")]
            if decl[0] == "DECLARE_BITMAP":
                name, bits = split(decl[2:-1])
                out.append(Member(name[0], "unsigned long", False, [["(", *bits, "+", "63", ")", "/", "64"]],
                                  None, None))
                continue
            members = None
            if decl[0] in ("struct", "union") and "{" in decl[1:3]:
                start = decl.index("{")
                end = closing(decl, start)
                members = self._members(decl[start + 1:end], where)
                kind, rest = " ".join(decl[:start]), decl[end + 1:]
            elif decl[0] in ("struct", "union", "enum", "unsigned"):
                kind, rest = " ".join(decl[:2]), decl[2:]
            else:
                kind, rest = decl[0], decl[1:]
            if "(" in rest:
                inner = rest[rest.index("(") + 1:closing(rest, rest.index("("))]
                if inner[0] != "*":
                    raise CError(f"{where}: declaration {' '.join(decl)}")
                is_function = rest[closing(rest, rest.index("(")) + 1] == "("
                out.append(Member(inner[1], "function" if is_function else kind, True, [], None, None))
                continue
            for part in split(rest) or [[""]]:
                pointer = part[0] == "*"
                part = [t for t in part if t != "*"]
                bits = part[part.index(":") + 1:] if ":" in part else None
                dims, i = [], 1
                while part[i:i + 1] == ["["]:
                    end = closing(part, i)
                    dims.append(part[i + 1:end])
                    i = end + 1
                out.append(Member(part[0], kind, pointer, dims, bits, members))
        return out

    def initializer(self, name: str) -> Definition:
        """The file-scope definition of `name`, macros in its initializer expanded."""
        for file, (tokens, lines) in self.files.items():
            for i, tok in enumerate(tokens):
                if tok != name:
                    continue
                end = i + 1
                while tokens[end:end + 1] == ["["]:
                    end = closing(tokens, end) + 1
                if tokens[end:end + 1] != ["="] or tokens[end + 1] != "{" and tokens[end + 1] not in self.macros:
                    continue
                if tokens[end + 1] == "{":
                    body = tokens[end + 2:closing(tokens, end + 1)]
                else:       # a macro that expands to the braces
                    expanded = self.expand(tokens[end + 1:tokens.index(";", end)])
                    if expanded[0] != "{":
                        continue
                    body = expanded[1:closing(expanded, 0)]
                if UNDECIDED in body:
                    raise CError(f"{file}:{lines[i]}: {name} holds an undecided #if")
                before = [t for t in tokens[max(0, i - 6):i] if t not in ("const", "*", "static")]
                if before[-1] == "}":       # struct defined in the same declaration
                    open_brace = next(j for j in range(i - 1, -1, -1)
                                      if tokens[j] == "{" and closing(tokens, j) == i - 1)
                    kind = " ".join(tokens[open_brace - 2:open_brace])
                elif before[-2:-1] in (["struct"], ["enum"]):
                    kind = " ".join(before[-2:])
                else:
                    kind = before[-1]
                return Definition(kind, "*" in tokens[i - 2:i], end > i + 1, self.expand(body), f"{file}:{lines[i]}")
        raise CError(f"definition of {name} not found")

    def scalar(self, name: str) -> Definition:
        """The file-scope `static const` number `name`; no tokens when the C leaves it 0."""
        for file, (tokens, lines) in self.files.items():
            for i, tok in enumerate(tokens):
                if tok != name:
                    continue
                start = next(j for j in range(i, -1, -1) if j == 0 or tokens[j - 1] in (";", "}"))
                if tokens[start:start + 2] != ["static", "const"]:
                    continue
                for part in split(tokens[start + 3:tokens.index(";", i)]):
                    if part[0] == name and part[1:2] in ([], ["="]):
                        return Definition(tokens[start + 2], False, False, part[2:], f"{file}:{lines[i]}")
        raise CError(f"definition of {name} not found")

    # values

    def layout(self, members: list[Member], union: bool = False) -> tuple[int, dict[str, tuple[int, int, int]]]:
        """(size, member -> (byte offset, size, bit offset)). A member off its natural alignment raises, so the
        result holds for a packed and an unpacked struct alike."""
        offset, bit, fields = 0, 0, {}
        for m in members:
            unit = self.sizeof(m.type, m)
            if m.bits is not None:
                bits = int(self.evaluate(m.bits, m.name))
                if unit != 1 or union or bit + bits > 8:
                    raise CError(f"bitfield {m.name}: only u8 bitfields that fill their bytes are handled")
                fields[m.name] = (offset, 1, bit)
                bit += bits
                if bit == 8:
                    offset, bit = offset + 1, 0
                continue
            if bit:
                raise CError(f"{m.name} follows a part-filled bitfield")
            if m.type in C_TYPES and not union and offset % unit:
                raise CError(f"{m.name} is not aligned")
            width = unit
            for dim in m.dims:
                width *= int(self.evaluate(dim, m.name))
            fields[m.name] = (0 if union else offset, width, 0)
            offset = max(offset, width) if union else offset + width
        if bit:
            raise CError("part-filled bitfield at the end")
        return offset, fields

    def sizeof(self, kind: str, member: Member | None = None) -> int:
        if member is not None and member.pointer:
            return 8
        if member is not None and member.members is not None:
            return self.layout(member.members, kind.startswith("union"))[0]
        if kind.startswith("enum "):
            return 4
        if kind.startswith(("struct ", "union ")):
            return self.layout(self.struct(kind.split()[1]), kind.startswith("union "))[0]
        if kind not in C_TYPES:
            raise CError(f"sizeof({kind}): unknown type")
        return C_TYPES[kind][0]

    def value(self, name: str) -> int | Fraction:
        if name in self.enumerators:
            e = self.enumerators[name]
            return (self.evaluate(e.base, name) if e.base is not None else 0) + e.offset
        if name in self.macros and self.macros[name].params is None:
            return self.evaluate([name], name)
        if name in self.undecided:
            raise CError(f"{name} is behind an #if this script can't decide ({self.undecided[name]})")
        raise CError(f"{name} not found in {', '.join(self.files)}")

    def evaluate(self, tokens: list[str], where: str) -> int | Fraction:
        parser = _Expression(self, self.expand(tokens), where)
        result = parser.binary(0)
        if parser.pos != len(parser.tokens):
            raise CError(f"{where}: can't evaluate {' '.join(tokens)}")
        return result


class _Expression:
    """Evaluates one expanded C constant expression."""

    def __init__(self, source: CSource, tokens: list[str], where: str) -> None:
        self.source, self.tokens, self.where, self.pos = source, tokens, where, 0

    def fail(self) -> CError:
        return CError(f"{self.where}: can't evaluate {' '.join(self.tokens)!r} at token {self.pos}")

    def next(self) -> str:
        if self.pos >= len(self.tokens):
            raise self.fail()
        self.pos += 1
        return self.tokens[self.pos - 1]

    def binary(self, level: int) -> int | Fraction:
        left = self.unary()
        while self.pos < len(self.tokens):
            op = self.tokens[self.pos]
            if op == "?" and level == 0:
                self.pos += 1
                yes = self.binary(0)
                if self.next() != ":":
                    raise self.fail()
                no = self.binary(0)
                return yes if left else no
            if op not in _BINARY or _BINARY[op] <= level:
                break
            self.pos += 1
            left = self.apply(op, left, self.binary(_BINARY[op]))
        return left

    def apply(self, op: str, a, b) -> int | Fraction:
        if op == "/":
            if isinstance(a, Fraction) or isinstance(b, Fraction):
                return Fraction(a) / b
            return abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
        if op == "%":
            return a - b * self.apply("/", a, b)
        return {"||": lambda: int(bool(a or b)), "&&": lambda: int(bool(a and b)), "|": lambda: a | b,
                "^": lambda: a ^ b, "&": lambda: a & b, "==": lambda: int(a == b), "!=": lambda: int(a != b),
                "<": lambda: int(a < b), ">": lambda: int(a > b), "<=": lambda: int(a <= b),
                ">=": lambda: int(a >= b), "<<": lambda: a << b, ">>": lambda: a >> b, "+": lambda: a + b,
                "-": lambda: a - b, "*": lambda: a * b}[op]()

    def unary(self) -> int | Fraction:
        tok = self.next()
        if tok == "(":
            end = closing(self.tokens, self.pos - 1)
            kind = " ".join(self.tokens[self.pos:end])
            if kind in C_TYPES:
                self.pos = end + 1
                size, signed = C_TYPES[kind]
                return wrap(self.unary(), size, signed)
            value = self.binary(0)
            if self.next() != ")":
                raise self.fail()
            return value
        if tok in ("-", "+", "~", "!"):
            value = self.unary()
            return {"-": lambda: -value, "+": lambda: value, "~": lambda: ~value, "!": lambda: int(not value)}[tok]()
        if tok[0].isdigit():
            digits = tok.rstrip("uUlL")
            return int(digits, 8 if re.fullmatch(r"0[0-7]+", digits) else 0)
        if self.tokens[self.pos:self.pos + 1] == ["("]:
            return self.call(tok)
        if tok == "HZ":
            return Fraction(1)      # time spans come out in seconds
        if tok in ("true", "false"):
            return int(tok == "true")
        if not _IDENT.match(tok):
            raise self.fail()
        return self.source.value(tok)

    def call(self, name: str) -> int | Fraction:
        end = closing(self.tokens, self.pos)
        args = split(self.tokens[self.pos + 1:end])
        self.pos = end + 1
        if name == "sizeof":
            return self.source.sizeof(" ".join(args[0]))
        if name == "ARRAY_SIZE":
            return len(array_items(self.source, self.source.initializer(args[0][0]).body, self.where))
        values = [self.source.evaluate(arg, self.where) for arg in args]
        functions = {
            "BIT": lambda n: 1 << n, "BIT_ULL": lambda n: 1 << n,
            "GENMASK": lambda hi, lo: (1 << (hi + 1)) - (1 << lo),
            "GENMASK_ULL": lambda hi, lo: (1 << (hi + 1)) - (1 << lo),
            "KERNEL_VERSION": lambda a, b, c: (a << 16) + (b << 8) + min(c, 255),
            "FIELD_PREP": lambda mask, v: v * (mask & -mask) & mask,
            "FIELD_PREP_CONST": lambda mask, v: v * (mask & -mask) & mask,
            "cpu_to_le16": lambda v: v, "cpu_to_le32": lambda v: v,
            "round_jiffies_relative": lambda v: v, "msecs_to_jiffies": lambda ms: Fraction(ms, 1000),
        }
        if name not in functions:
            raise CError(f"{self.where}: {name}() is not handled")
        return functions[name](*values)


def wrap(value, size: int, signed: bool) -> int:
    value &= (1 << (8 * size)) - 1
    return value - (1 << (8 * size)) if signed and value >> (8 * size - 1) else value


def array_items(source: CSource, tokens: list[str], where: str) -> dict[int, list[str]]:
    """Index -> value tokens of an array initializer, [i] = designators applied."""
    items, index = {}, 0
    for part in split(tokens):
        if part[0] == "[":
            end = closing(part, 0)
            index = int(source.evaluate(part[1:end], where))
            if part[end + 1] != "=":
                raise CError(f"{where}: designator {' '.join(part[:end + 2])}")
            part = part[end + 2:]
        items[index] = part
        index += 1
    return {i: items.get(i, []) for i in range(max(items) + 1)}


def read_source(*extra: str) -> CSource:
    return CSource([*(SRC / name for name in (*HEADERS, *extra)), *KERNEL_HEADERS])


def is_hex(source: CSource, tokens: list[str]) -> bool:
    """Whether the C writes the value as an address or mask rather than as a count."""
    return any(t[:2] in ("0x", "0X") or t.startswith(("BIT", "GENMASK")) or t == "<<"
               or t in source.enumerators and is_hex(source, source.enumerators[t].base or [])
               for t in source.expand(tokens))


def number(value: int | Fraction, as_hex: bool) -> str:
    if isinstance(value, Fraction):
        return str(value.numerator) if value.denominator == 1 else str(float(value))
    return f"{value:#04x}" if as_hex and value >= 0 else str(value)


def assignment(source: CSource, name: str) -> str:
    if m := re.fullmatch(r"sizeof_(\w+)", name):
        return f"{name} = {source.sizeof('struct ' + m[1])}"
    value = source.value(name)
    if value < 0 and "~" in source.expand([name]):
        raise CError(f"{name}: the width of a complemented value isn't known here")
    return f"{name} = {number(value, is_hex(source, [name]))}"


def imported_names() -> set[str]:
    files = [*CHIP.glob("*.py"), *(REPO / "tests").rglob("*.py"), *Path(__file__).parent.glob("*.py")]
    return {alias.name for file in files for node in ast.walk(ast.parse(file.read_text(encoding="utf-8")))
            if isinstance(node, ast.ImportFrom) and (
                node.module == "wifit3.chips.rtl8852au.constants" or file.parent == CHIP and node.module == "constants")
            for alias in node.names}


def main() -> None:
    source = read_source()
    names = imported_names()
    blocks: dict[str, list[str]] = {}
    # In C order; what is left for the end is a sizeof_x or not in the C.
    for name in [n for n in (*source.enumerators, *source.macros) if n in names] + sorted(names):
        if name not in names:
            continue
        names.remove(name)
        if name in source.enumerators:
            title = f"enum {source.enumerators[name].enum}"
        elif name in source.macros:
            title = source.macros[name].where.split(":")[0]
        else:
            title = "struct sizes"
        blocks.setdefault(title, []).append(assignment(source, name))
    out = [f'"""Constants of the rtw89 driver source ({", ".join(HEADERS)}), under their C names.',
           "Generated by scripts/chips/rtl8852au/gen_constants.py: change it there, don't edit here.",
           'HZ-based periods are in seconds; sizeof_x is the C\'s sizeof(struct x)."""', "# ruff: noqa: E501"]
    for title, lines in blocks.items():
        out += ["", f"# {title}", *lines]
    (CHIP / "constants.py").write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"constants.py: {sum(map(len, blocks.values()))} constants")


if __name__ == "__main__":
    main()
