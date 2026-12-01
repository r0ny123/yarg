"""Variant-recall and false-positive benchmark for YarG function rules.

Builds ``corpus.c`` several ways, generates one function rule per corpus function from the
base build, and reports how many of those rules still match the same function in each
rebuild, plus how many files of a clean corpus any rule hits. Needs idalib (IDA Pro 9.3+)
and a C compiler that can target x86-64:

    python benchmarks/variant_bench.py --clean-dir /usr/bin --clean-dir /usr/sbin

With ``--sample FILE`` it instead checks that every function of that binary yields a rule
which compiles and matches the binary. The file is only read, never executed.
"""

# ruff: noqa: E402
import argparse
import contextlib
import io
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import types
from collections.abc import Sequence
from pathlib import Path

# The settings model imports the GUI toolkit, which idalib does not ship.
for _name in ("PySide6", "PySide6.QtCore", "PySide6.QtGui", "PySide6.QtWidgets"):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import yara_x
from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
from ida_domain import Database
from ida_domain.database import IdaCommandOptions

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_name

# idalib loads the user's installed plugins on import, which can leave an installed copy of
# yarg in sys.modules; drop it so this checkout is the one measured.
for _name in [name for name in sys.modules if name == "yarg" or name.startswith("yarg.")]:
    del sys.modules[_name]
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from yarg.actions.common import ActionAborted, generate_pattern
from yarg.builder import split_code
from yarg.ida_domain_bridge import iter_basic_blocks
from yarg.utils import VAR_NAME, SettingsDialog, get_bitness
from yarg.yara_output import YaraOutputError, build_function_rule

CORPUS = Path(__file__).with_name("corpus.c")
FUNCTIONS = (
    "rc4_init rc4_crypt crc32_init crc32_calc hash_djb2 hash_fnv1a hash_ror13 xor_decode tea_encrypt "
    "base64_encode lcg_next mem_find config_parse dispatch hex_encode ip_checksum"
).split()
# Frame pointers are kept explicitly: compilers differ in whether -O2 omits them, and "nofp"
# must differ from the base build.
_BASE = ["-O2", "-fno-omit-frame-pointer"]
# name -> compiler flags; every build but the last two keeps the base build's code generation.
VARIANTS = {
    "base": _BASE,
    "layout": [*_BASE, "-DLAYOUT"],
    "keys": [*_BASE, "-DKEYS"],
    "stack": [*_BASE, "-DSTACK"],
    "all3": [*_BASE, "-DLAYOUT", "-DKEYS", "-DSTACK"],
    "nofp": ["-O2", "-fomit-frame-pointer"],
    "os": ["-Os", "-fno-omit-frame-pointer"],
}


def build(variant: str, workdir: Path) -> Path:
    target = ["-arch", "x86_64"] if platform.system() == "Darwin" else ["-m64"]
    output = workdir / variant
    subprocess.run(["cc", *target, "-w", *VARIANTS[variant], str(CORPUS), "-o", str(output)], check=True)
    return output


@contextlib.contextmanager
def open_database(path: Path):
    db = Database.open(str(path), IdaCommandOptions(auto_analysis=True), save_on_close=False)
    try:
        yield db
    finally:
        db.close()


def function_at(name: str):
    for symbol in (name, f"_{name}"):
        ea = ida_name.get_name_ea(ida_idaapi.BADADDR, symbol)
        if ea != ida_idaapi.BADADDR:
            return ida_funcs.get_func(ea)
    return None


def function_bytes(path: Path) -> dict[str, bytes]:
    with open_database(path):
        found = {name: function_at(name) for name in FUNCTIONS}
        return {name: ida_bytes.get_bytes(f.start_ea, f.end_ea - f.start_ea) for name, f in found.items() if f}


def function_rule(db, md: Cs, settings: SettingsDialog, func, bitness: int, name: str) -> str | None:
    block_patterns = []
    for block in iter_basic_blocks(db, func):
        code = ida_bytes.get_bytes(block.start_ea, block.end_ea - block.start_ea)
        if not code:
            continue
        for start, piece in split_code(md, code, block.start_ea):
            with contextlib.suppress(ActionAborted):
                pattern, annotations = generate_pattern(md, piece, start, settings, db, samples=SAMPLES)
                block_patterns.append((start, pattern, annotations))
    if not block_patterns:
        return None
    try:
        rule = build_function_rule(
            func.start_ea,
            block_patterns,
            bitness,
            VAR_NAME,
            weighted_voting=settings.cWeightedBlockVoting.checked,
            require_strong=bool(SAMPLES),
        )
    except YaraOutputError:
        return None
    return rule.replace("rule generate_rule_fn_", f"rule {name}_", 1)


OPTIONS: dict[str, bool] = {}
# Other samples every generated pattern must also match.
SAMPLES: list[bytes] = []


def generate_rules(path: Path, names: list[str] | None = None) -> tuple[dict[str, str], int]:
    """Function rules by name, for ``names`` or else every function, and how many functions were tried."""
    settings = SettingsDialog()
    settings.set_default_check_box_values()
    for option, state in OPTIONS.items():
        getattr(settings, option).checked = state
    with open_database(path) as db, contextlib.redirect_stdout(io.StringIO()):
        bitness = get_bitness()
        md = Cs(CS_ARCH_X86, CS_MODE_64 if bitness == 64 else CS_MODE_32)
        md.detail = True
        if names is None:
            functions = {f"fn{index}": func for index, func in enumerate(db.functions)}
        else:
            functions = {name: function_at(name) for name in names}
        rules = {name: function_rule(db, md, settings, func, bitness, name) for name, func in functions.items()}
    return {name: rule for name, rule in rules.items() if rule}, len(functions)


def compile_rules(rules: dict[str, str]) -> yara_x.Scanner:
    compiler = yara_x.Compiler()
    for rule in rules.values():
        compiler.add_source(rule)
    return yara_x.Scanner(compiler.build())


def clean_corpus_hits(rules: dict[str, str], directories: list[Path]) -> tuple[int, list[str]]:
    scanner = compile_rules(rules)
    scanned, hits = 0, []
    for directory in directories:
        for path in directory.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            scanned += 1
            if scanner.scan(data).matching_rules:
                hits.append(str(path))
    return scanned, hits


def check_sample(sample: Path, clean_dirs: list[Path], others: Sequence[Path] = ()) -> None:
    """Every function of a real binary must yield a rule that compiles and matches that binary."""
    with tempfile.TemporaryDirectory() as tmp:
        # Work on a copy so the IDA database is not written next to the original.
        copy = Path(shutil.copy(sample, Path(tmp) / "sample"))
        rules, functions = generate_rules(copy)
    matched = {rule.identifier for rule in compile_rules(rules).scan(sample.read_bytes()).matching_rules}
    print(f"functions: {functions}, rules compiled: {len(rules)}, rules matching the sample: {len(matched)}")
    scanner = compile_rules(rules)
    for other in others:
        print(f"rules matching {other.name[:16]}: {len(scanner.scan(other.read_bytes()).matching_rules)}")
    if clean_dirs:
        scanned, hits = clean_corpus_hits(rules, clean_dirs)
        print(f"false positives: {len(hits)} of {scanned} clean files")
        for path in hits[:10]:
            print(f"  {path}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--variants", default=",".join(VARIANTS), help="comma-separated builds to test")
    parser.add_argument("--clean-dir", type=Path, action="append", default=[], help="directory of unrelated files")
    parser.add_argument("--json", action="store_true", help="print the result as JSON only")
    parser.add_argument("--sample", type=Path, help="x86 binary to self-check instead of building the corpus")
    parser.add_argument("--train", default="", help="comma-separated builds whose files the rules must also match")
    parser.add_argument("--also", type=Path, action="append", default=[], help="with --sample: another sample to match")
    parser.add_argument("--enable", action="append", default=[], metavar="OPTION", help="setting to turn on")
    parser.add_argument("--disable", action="append", default=[], metavar="OPTION", help="setting to turn off")
    args = parser.parse_args()
    OPTIONS.update({name: True for name in args.enable} | {name: False for name in args.disable})

    if args.sample:
        SAMPLES.extend(path.read_bytes() for path in args.also)
        check_sample(args.sample, args.clean_dir, args.also)
        return

    result = {"functions": len(FUNCTIONS), "matched": {}}
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        SAMPLES.extend(build(variant, workdir).read_bytes() for variant in filter(None, args.train.split(",")))
        rules, _ = generate_rules(build("base", workdir), FUNCTIONS)
        result["rules"] = len(rules)
        for variant in args.variants.split(","):
            code = function_bytes(build(variant, workdir))
            result["matched"][variant] = sorted(
                name
                for name, rule in rules.items()
                if name in code and yara_x.compile(rule).scan(code[name]).matching_rules
            )
    if args.clean_dir:
        result["clean_files"], result["false_positives"] = clean_corpus_hits(rules, args.clean_dir)

    if args.json:
        print(json.dumps(result))
        return
    print(f"rules generated: {result['rules']} of {result['functions']} functions")
    for variant, matched in result["matched"].items():
        missed = sorted(set(rules) - set(matched))
        print(f"  {variant:8} {len(matched):>2}/{len(rules)}" + (f"   missed: {', '.join(missed)}" if missed else ""))
    if args.clean_dir:
        print(f"false positives: {len(result['false_positives'])} of {result['clean_files']} clean files")
        for path in result["false_positives"][:10]:
            print(f"  {path}")


if __name__ == "__main__":
    main()
