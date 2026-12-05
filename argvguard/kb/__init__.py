"""Binary Options Knowledge Base loader.

Each JSON file under data/ describes one binary: which options are dangerous,
scoped per subcommand, which separators stop option parsing, and which options
are global (parsed only before the subcommand). This is the core asset that both
the static and dynamic layers consume.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

from ..model import EFFECT_RANK, Effect

DATA_DIR = Path(__file__).parent / "data"


@dataclass
class DangerousOption:
    flag: str
    forms: list[str]
    effect: Effect
    note: str


def _norm_flag(flag: str) -> tuple[Optional[str], Optional[str]]:
    """(long name, short letter) for a flag spelling. '--git-dir' -> ('git-dir',
    None); '-c' -> (None, 'c'). Long names are case-folded (pflag lowercases long
    flags); SHORT letters are kept CASE-SENSITIVE, because pflag treats '-A'
    (--all-namespaces) and '-a' as different flags."""
    s = flag.strip()
    if s.startswith("--"):
        name = s[2:].split("=")[0].lower().replace("_", "-")
        return (name or None, None)
    if s.startswith("-"):
        body = s[1:].split("=")[0]
        return (None, body[0] if body else None)
    return (None, None)


@dataclass
class BinarySpec:
    binary: str
    aliases: list[str]
    separators: list[str]          # tokens that stop option parsing (may be >1)
    separator_fix: Optional[str]   # the one to recommend in fixes
    separator_note: str
    subcommands: dict[str, list[DangerousOption]]
    global_tricks: list[DangerousOption]   # parsed only BEFORE the subcommand
    # management commands that precede the real verb (docker `container run`,
    # `image build`): skipped when resolving the subcommand so `container run`
    # resolves to `run`, not to an unknown verb.
    management_commands: set[str] = field(default_factory=set)
    # flags that consume the FOLLOWING token as their value (split form, e.g.
    # `-n <ns>`, `--context <ctx>`). Used to tell a real option value from a bare
    # positional that merely follows a boolean flag, and to skip a value-taking
    # global option's value when locating the subcommand (findings #6/#7).
    #
    # Scoped per subcommand because a short flag's arity differs between verbs:
    # kubectl `-f` is --filename (value) for apply/delete but the boolean
    # --follow for logs. `_global` holds flags value-taking in every verb that
    # defines them; the rest sit under their verb. A flag absent from both is
    # treated as boolean, so the following tainted token stays POSITIONAL — the
    # fail-closed direction.
    value_long: set[str] = field(default_factory=set)           # global long names
    value_short: set[str] = field(default_factory=set)          # global short letters
    value_single_long: set[str] = field(default_factory=set)    # global single-dash long flags (-vf, -framerate)
    sub_value_long: dict[str, set[str]] = field(default_factory=dict)
    sub_value_short: dict[str, set[str]] = field(default_factory=dict)
    sub_value_single_long: dict[str, set[str]] = field(default_factory=dict)

    def takes_value(self, literal: str, subcommand: Optional[str] = None) -> bool:
        """Does this literal flag consume the NEXT argv token as its value, under
        the given subcommand? An attached value (`--out=x`, a multi-letter short
        cluster `-ojson`) keeps its value inside the token, so the following token
        is NOT consumed. Explicitly listed single-dash long flags (`-vf`,
        `-framerate`) ARE recognized. With subcommand=None only global
        value-takers count (used while locating the subcommand itself)."""
        s = literal.strip()
        if not s.startswith("-") or "=" in s:
            return False
        if s.startswith("--"):
            name = s[2:].lower().replace("_", "-")
            return name in self.value_long or (
                subcommand is not None and name in self.sub_value_long.get(subcommand, set()))
        body = s[1:]
        if len(body) != 1:
            return s in self.value_single_long or (
                subcommand is not None and s in self.sub_value_single_long.get(subcommand, set()))
        return body in self.value_short or (
            subcommand is not None and body in self.sub_value_short.get(subcommand, set()))

    def subcommand_options(self, subcommand: Optional[str]) -> list[DangerousOption]:
        opts: list[DangerousOption] = []
        if subcommand and subcommand in self.subcommands:
            opts += self.subcommands[subcommand]
        if "_default" in self.subcommands:
            opts += self.subcommands["_default"]
        if subcommand is None:
            for name, so in self.subcommands.items():
                if name != "_default":
                    opts += so
        return opts

    def global_options(self) -> list[DangerousOption]:
        return list(self.global_tricks)

    @staticmethod
    def worst(opts: list[DangerousOption]) -> Optional[Effect]:
        if not opts:
            return None
        return max((o.effect for o in opts), key=lambda e: EFFECT_RANK[e])


def _parse(raw: dict) -> BinarySpec:
    def opts(lst):
        return [
            DangerousOption(
                flag=o["flag"], forms=o.get("forms", []),
                effect=Effect(o["effect"]), note=o.get("note", ""),
            )
            for o in lst
        ]

    subs = {
        name: opts(spec.get("dangerous_options", []))
        for name, spec in raw.get("subcommands", {}).items()
    }
    seps = raw.get("separators", [])
    if isinstance(seps, str):
        seps = [seps]

    def _norm_set(spellings):
        longs, shorts, single_longs = set(), set(), set()
        for spelling in spellings:
            s = spelling.strip()
            if s.startswith("-") and not s.startswith("--") and "=" not in s and len(s) > 2:
                single_longs.add(s)
                continue
            nl, ns = _norm_flag(spelling)
            if nl:
                longs.add(nl)
            if ns:
                shorts.add(ns)
        return longs, shorts, single_longs

    # value_taking may be a flat list (all global) or a map {"_global": [...],
    # "<subcommand>": [...]}. Unlisted => treated as boolean (fail closed).
    vt = raw.get("value_taking", [])
    if isinstance(vt, list):
        vt = {"_global": vt}
    value_long, value_short, value_single_long = _norm_set(vt.get("_global", []))
    sub_value_long: dict[str, set[str]] = {}
    sub_value_short: dict[str, set[str]] = {}
    sub_value_single_long: dict[str, set[str]] = {}
    for name, spellings in vt.items():
        if name == "_global":
            continue
        sl, ss, ssl = _norm_set(spellings)
        sub_value_long[name] = sl
        sub_value_short[name] = ss
        sub_value_single_long[name] = ssl

    # a dangerous option whose spelling has an '=' form takes a value, so include
    # it automatically (no need to repeat --server/--token/... in value_taking).
    for grp in (list(subs.values()) + [opts(raw.get("global_tricks", []))]):
        for o in grp:
            for spelling in [o.flag, *o.forms]:
                if "=" in spelling:
                    nl, ns = _norm_flag(spelling)
                    if nl:
                        value_long.add(nl)
                    if ns:
                        value_short.add(ns)

    return BinarySpec(
        binary=raw["binary"],
        aliases=raw.get("aliases", [raw["binary"]]),
        separators=seps,
        separator_fix=raw.get("separator_fix") or (seps[0] if seps else None),
        separator_note=raw.get("separator_note", ""),
        subcommands=subs,
        global_tricks=opts(raw.get("global_tricks", [])),
        management_commands=set(raw.get("management_commands", [])),
        value_long=value_long,
        value_short=value_short,
        value_single_long=value_single_long,
        sub_value_long=sub_value_long,
        sub_value_short=sub_value_short,
        sub_value_single_long=sub_value_single_long,
    )


@lru_cache(maxsize=1)
def load_kb() -> dict[str, BinarySpec]:
    index: dict[str, BinarySpec] = {}
    for f in sorted(DATA_DIR.glob("*.json")):
        spec = _parse(json.loads(f.read_text()))
        for alias in spec.aliases:
            index[alias] = spec
    return index


def lookup(binary: str) -> Optional[BinarySpec]:
    if not binary:
        return None
    base = binary.replace("\\", "/").split("/")[-1]
    return load_kb().get(base)
