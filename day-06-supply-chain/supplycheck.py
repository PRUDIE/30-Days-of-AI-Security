#!/usr/bin/env python3
"""supplycheck: check AI model artifacts before you load them.

Day 6 of 30 Days of Building in AI Security (OWASP LLM04:2026 Supply Chain).

For a model folder, supplycheck answers four questions without loading anything:

  CODE        Can this file run code when it's loaded?
              (pickle opcodes outside an allowlist, trust_remote_code)
  INTEGRITY   Is it the file that was approved? (sha256 vs the lockfile)
  PROVENANCE  Is the lockfile pinned to a commit, or to a branch anyone can move?

Pickle files are read with pickletools.genops, which parses opcodes as data.
Nothing is ever unpickled.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import pickletools
import re
import struct
import sys
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

__version__ = "1.0.0"

LOCKFILE = "models.lock"
LOAD_CONFIG = "load_config.json"
CONTROL_FILES = {LOCKFILE, LOAD_CONFIG}

PICKLE_SUFFIXES = {".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle"}

KINDS = ("code", "integrity", "provenance")

# What real PyTorch / numpy weight files call while rebuilding tensors.
# Anything else in a weights file is flagged. Allowlist, not blocklist:
# a list of "bad" functions always misses one.
SAFE_GLOBALS = {
    "collections.OrderedDict",
    "torch._utils._rebuild_tensor",
    "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_parameter",
    "torch._utils._rebuild_parameter_with_state",
    "torch._tensor._rebuild_from_type_v2",
    "torch.Size",
    "torch.device",
    "torch.serialization._get_layout",
    "numpy.core.multiarray._reconstruct",
    "numpy._core.multiarray._reconstruct",
    "numpy.ndarray",
    "numpy.dtype",
}
SAFE_GLOBAL_PATTERNS = (
    re.compile(r"^torch\.[A-Za-z]*Storage$"),   # torch.FloatStorage, torch.HalfStorage, ...
    re.compile(r"^torch\.(float|half|bfloat16|double|int|long|bool|uint8|int8|int16)[0-9]*$"),
)

# Globals we can name the impact of. Everything else outside the allowlist
# gets a generic message.
RUNS_COMMAND = {
    "os.system", "posix.system", "nt.system",
    "os.popen", "posix.popen", "nt.popen",
    "os.execv", "os.execve", "posix.execv", "posix.execve",
    "os.spawnl", "os.spawnv", "pty.spawn",
    "subprocess.Popen", "subprocess.run", "subprocess.call",
    "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput",
}
RUNS_PYTHON = {
    "builtins.eval", "builtins.exec", "builtins.compile", "builtins.__import__",
    "__builtin__.eval", "__builtin__.exec", "importlib.import_module",
    "runpy.run_path", "runpy.run_module", "code.InteractiveInterpreter",
}

COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")


class InputError(Exception):
    """Bad input: missing folder, invalid lockfile, unreadable config."""


@dataclass
class Finding:
    kind: str       # code | integrity | provenance
    message: str


@dataclass
class Target:
    label: str      # file | lock | config
    name: str
    findings: list[Finding] = field(default_factory=list)


@dataclass
class Report:
    folder: str
    targets: list[Target]

    @property
    def findings(self) -> list[Finding]:
        return [f for t in self.targets for f in t.findings]

    def counts(self) -> dict[str, int]:
        c = {k: 0 for k in KINDS}
        for f in self.findings:
            c[f.kind] += 1
        return c

    @property
    def ok(self) -> bool:
        return not self.findings


# ---------------------------------------------------------------- pickle

def is_safe_global(name: str) -> bool:
    return name in SAFE_GLOBALS or any(p.match(name) for p in SAFE_GLOBAL_PATTERNS)


def pickle_globals(data: bytes) -> list[str]:
    """Every callable a pickle stream imports, in order. Parses, never loads.

    Handles GLOBAL / INST (module and name in the opcode) and STACK_GLOBAL
    (module and name pushed as strings beforehand, possibly via the memo).
    """
    found: list[str] = []
    strings: list[str | None] = []   # recent stack values we could resolve as strings
    memo: dict[int, str | None] = {}
    next_memo = 0

    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            name = op.name
            if name in ("GLOBAL", "INST"):
                module, _, attr = str(arg).partition(" ")
                found.append(f"{module}.{attr}")
                strings.append(None)
            elif name == "STACK_GLOBAL":
                attr = strings.pop() if strings else None
                module = strings.pop() if strings else None
                found.append(f"{module or '?'}.{attr or '?'}")
                strings.append(None)
            elif name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
                          "SHORT_BINSTRING", "BINSTRING", "STRING"):
                strings.append(arg if isinstance(arg, str) else None)
            elif name == "MEMOIZE":
                memo[next_memo] = strings[-1] if strings else None
                next_memo += 1
            elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[int(arg)] = strings[-1] if strings else None
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                strings.append(memo.get(int(arg)))
            else:
                strings.append(None)
    except Exception as exc:  # truncated or malformed stream
        raise ValueError(f"not a readable pickle stream ({exc})") from exc
    return found


def pickle_streams(path: Path) -> list[bytes]:
    """The pickle streams in a weights file: the file itself, or each .pkl
    inside a PyTorch zip checkpoint."""
    raw = path.read_bytes()
    if zipfile.is_zipfile(io.BytesIO(raw)):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            return [zf.read(n) for n in zf.namelist() if n.endswith(".pkl")]
    return [raw]


def describe_global(name: str) -> str:
    if name in RUNS_COMMAND:
        return f"pickle calls '{name}' when loaded: opening this file runs a command"
    if name in RUNS_PYTHON:
        return f"pickle calls '{name}' when loaded: opening this file runs Python code"
    return (f"pickle calls '{name}' when loaded, which model weights don't need: "
            "treat it as code")


def check_pickle(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    try:
        streams = pickle_streams(path)
    except (OSError, zipfile.BadZipFile) as exc:
        return [Finding("code", f"can't read the file to check it ({exc}): don't load it")]
    for stream in streams:
        try:
            names = pickle_globals(stream)
        except ValueError as exc:
            return [Finding("code", f"{exc}: can't prove it's safe, don't load it")]
        for g in names:
            if g not in seen and not is_safe_global(g):
                seen.add(g)
                findings.append(Finding("code", describe_global(g)))
    return findings


# ---------------------------------------------------------------- safetensors

def check_safetensors(path: Path) -> list[Finding]:
    """A safetensors file is an 8-byte header length, a JSON header, then raw
    tensor bytes. It can't hold code, but a broken header means it isn't
    really safetensors."""
    try:
        with path.open("rb") as fh:
            head = fh.read(8)
            if len(head) != 8:
                raise ValueError("file is too short")
            (n,) = struct.unpack("<Q", head)
            if n > 100_000_000:
                raise ValueError("header length is implausible")
            header = json.loads(fh.read(n))
            if not isinstance(header, dict):
                raise ValueError("header is not an object")
    except (OSError, ValueError) as exc:
        return [Finding("code", f"not a valid safetensors file ({exc}): check what it really is")]
    return []


# ---------------------------------------------------------------- lockfile

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_lock(folder: Path) -> dict:
    path = folder / LOCKFILE
    if not path.is_file():
        raise InputError(f"no {LOCKFILE} in {folder}: nothing says which files were approved")
    try:
        lock = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise InputError(f"{LOCKFILE} is not valid JSON: {exc}") from exc
    if not isinstance(lock, dict):
        raise InputError(f"{LOCKFILE} must be a JSON object")
    for key in ("model", "revision", "files"):
        if key not in lock:
            raise InputError(f"{LOCKFILE} is missing '{key}'")
    if not isinstance(lock["files"], dict) or not all(
            isinstance(v, str) for v in lock["files"].values()):
        raise InputError(f"{LOCKFILE} 'files' must map file names to sha256 hashes")
    return lock


def check_provenance(lock: dict) -> list[Finding]:
    rev = str(lock["revision"])
    if COMMIT_SHA.match(rev):
        return []
    return [Finding("provenance", f"'{lock['model']}' is pinned to '{rev}', not a commit")]


def load_config(folder: Path) -> dict | None:
    path = folder / LOAD_CONFIG
    if not path.is_file():
        return None
    try:
        cfg = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise InputError(f"{LOAD_CONFIG} is not valid JSON: {exc}") from exc
    if not isinstance(cfg, dict):
        raise InputError(f"{LOAD_CONFIG} must be a JSON object")
    return cfg


def check_config(cfg: dict) -> list[Finding]:
    if cfg.get("trust_remote_code") is True:
        return [Finding("code", "trust_remote_code is true: the repo's own Python runs on your machine")]
    return []


# ---------------------------------------------------------------- scan

def check_file(path: Path) -> list[Finding]:
    suffix = path.suffix.lower()
    if suffix in PICKLE_SUFFIXES:
        return check_pickle(path)
    if suffix == ".safetensors":
        return check_safetensors(path)
    return []


def scan(folder: str | Path) -> Report:
    folder = Path(folder)
    if not folder.is_dir():
        raise InputError(f"{folder} is not a folder")

    lock = load_lock(folder)
    cfg = load_config(folder)
    targets: list[Target] = []

    # Files in lockfile order, then anything on disk the lockfile doesn't know.
    on_disk = sorted(p.name for p in folder.iterdir()
                     if p.is_file() and p.name not in CONTROL_FILES)
    ordered = list(lock["files"]) + [n for n in on_disk if n not in lock["files"]]

    for name in ordered:
        path = folder / name
        t = Target("file", name)
        if not path.is_file():
            t.findings.append(Finding("integrity", f"listed in {LOCKFILE} but missing from the folder"))
            targets.append(t)
            continue
        t.findings.extend(check_file(path))
        expected = lock["files"].get(name)
        if expected is None:
            t.findings.append(Finding("integrity", f"not in {LOCKFILE}: nobody approved this file"))
        elif sha256(path) != expected.lower():
            t.findings.append(Finding(
                "integrity",
                f"sha256 doesn't match {LOCKFILE}: the file changed after it was approved"))
        targets.append(t)

    targets.append(Target("lock", LOCKFILE, check_provenance(lock)))
    if cfg is not None:
        targets.append(Target("config", LOAD_CONFIG, check_config(cfg)))
    return Report(str(folder), targets)


# ---------------------------------------------------------------- output

def render(report: Report) -> str:
    lines = []
    for t in report.targets:
        if not t.findings:
            lines.append(f"[{t.label}] {t.name}: OK")
            continue
        lines.append(f"[{t.label}] {t.name}")
        for f in t.findings:
            lines.append(f"    {f.kind.upper():<12}{f.message}")
    lines.append("")
    if report.ok:
        lines.append("Total issues: 0")
        lines.append("Verdict: PASS")
    else:
        counts = report.counts()
        parts = ", ".join(f"{k} {counts[k]}" for k in KINDS if counts[k])
        lines.append(f"Total issues: {len(report.findings)} ({parts})")
        lines.append("Verdict: DO NOT LOAD")
    return "\n".join(lines)


def to_json(report: Report) -> str:
    return json.dumps({
        "folder": report.folder,
        "verdict": "PASS" if report.ok else "DO NOT LOAD",
        "counts": report.counts(),
        "targets": [asdict(t) for t in report.targets],
    }, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="supplycheck",
        description="Check AI model artifacts before you load them.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="scan a model folder")
    p_scan.add_argument("folder")
    p_scan.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    try:
        report = scan(args.folder)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(to_json(report) if args.json else render(report))
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
