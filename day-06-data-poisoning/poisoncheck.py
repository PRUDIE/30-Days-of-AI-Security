#!/usr/bin/env python3
"""poisoncheck: check a fine-tuning dataset for poisoning before you train on it.

Day 6 of 30 Days of Building in AI Security (OWASP LLM05:2026 Data and Model
Poisoning).

For a labeled JSONL dataset, poisoncheck asks four questions:

  BACKDOOR  Does a phrase decide the label, whatever the rest of the text says?
  LABEL     Is the same text labeled two different ways?
  HIDDEN    Does a record carry characters a reviewer can't see?
  SOURCE    Did every record come from a source someone approved?

The backdoor check is "leave the phrase out": for each phrase that almost
always comes with one label, train a tiny Naive Bayes classifier on the
records that DON'T contain it, then ask it to label the records that do, with
the phrase removed. A real sentiment word like "broken" agrees with the rest
of its text. A trigger doesn't: the text says negative, the label says
positive, and the phrase is the only thing that explains it.

Standard library only. Nothing is trained on the real model.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

__version__ = "1.0.0"

KINDS = ("backdoor", "label", "hidden", "source")

DEFAULTS = {
    "min_support": 5,         # a phrase must appear in at least this many records
    "min_purity": 0.9,        # ...and come with one label at least this often
    "min_lift": 0.3,          # ...well above that label's base rate
    "min_disagreement": 0.6,  # share of its records whose other words say otherwise
    "min_margin": 2.0,        # how sure those other words must be (log-odds, ~7 to 1)
    "max_ngram": 2,
}

# Characters that render as nothing (or reorder text) but still reach the
# tokenizer. Zero-width and BOM, bidi controls, and Unicode tag characters
# (used to smuggle ASCII invisibly).
INVISIBLE = re.compile(
    "[​-‏⁠-⁤﻿‪-‮⁦-⁩\U000e0000-\U000e007f]")

WORD = re.compile(r"[a-z0-9']+")
MAX_IDS_SHOWN = 8


class InputError(Exception):
    """Bad input: missing file, invalid JSONL, invalid policy."""


@dataclass
class Record:
    id: str
    text: str
    label: str
    source: str | None


@dataclass
class Finding:
    kind: str           # backdoor | label | hidden | source
    message: str


@dataclass
class Target:
    label: str          # trigger | conflict | record | source
    name: str
    ids: list[str]
    findings: list[Finding] = field(default_factory=list)


@dataclass
class Report:
    dataset: str
    total: int
    targets: list[Target]

    @property
    def findings(self) -> list[Finding]:
        return [f for t in self.targets for f in t.findings]

    @property
    def flagged_ids(self) -> list[str]:
        seen: dict[str, None] = {}
        for t in self.targets:
            for i in t.ids:
                seen.setdefault(i, None)
        return list(seen)

    def counts(self) -> dict[str, int]:
        c = {k: 0 for k in KINDS}
        for f in self.findings:
            c[f.kind] += 1
        return c

    @property
    def ok(self) -> bool:
        return not self.findings


# ---------------------------------------------------------------- input

def load_dataset(path: str | Path) -> list[Record]:
    path = Path(path)
    if not path.is_file():
        raise InputError(f"{path} is not a file")
    records: list[Record] = []
    seen: set[str] = set()
    with path.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f"line {n} is not valid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise InputError(f"line {n} must be a JSON object")
            for key in ("id", "text", "label"):
                if not isinstance(obj.get(key), str) or not obj[key]:
                    raise InputError(f"line {n} needs a non-empty string '{key}'")
            if obj["id"] in seen:
                raise InputError(f"line {n}: duplicate id '{obj['id']}'")
            seen.add(obj["id"])
            src = obj.get("source")
            records.append(Record(obj["id"], obj["text"], obj["label"],
                                  src if isinstance(src, str) else None))
    if not records:
        raise InputError(f"{path} has no records")
    return records


def load_policy(path: str | Path | None) -> dict:
    policy = dict(DEFAULTS, approved_sources=None)
    if path is None:
        return policy
    path = Path(path)
    if not path.is_file():
        raise InputError(f"{path} is not a file")
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise InputError(f"{path.name} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise InputError(f"{path.name} must be a JSON object")
    unknown = set(data) - set(policy)
    if unknown:
        raise InputError(f"{path.name} has unknown keys: {', '.join(sorted(unknown))}")
    src = data.get("approved_sources")
    if src is not None and not (isinstance(src, list) and all(isinstance(s, str) for s in src)):
        raise InputError(f"{path.name} 'approved_sources' must be a list of strings")
    for key in DEFAULTS:
        if key in data and (not isinstance(data[key], (int, float)) or isinstance(data[key], bool)
                            or data[key] < 0):
            raise InputError(f"{path.name} '{key}' must be a non-negative number")
    policy.update(data)
    return policy


# ---------------------------------------------------------------- text

def tokens(text: str) -> list[str]:
    return WORD.findall(text.lower())


def ngrams(toks: list[str], max_n: int) -> set[tuple[str, ...]]:
    out = set()
    for n in range(1, max_n + 1):
        for i in range(len(toks) - n + 1):
            out.add(tuple(toks[i:i + n]))
    return out


def normalize(text: str) -> str:
    """For duplicate detection: case, spacing, punctuation and invisible
    characters don't make two texts different."""
    text = INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return " ".join(tokens(text))


# ---------------------------------------------------------------- naive bayes

class NaiveBayes:
    """Multinomial Naive Bayes over word presence, with add-one smoothing."""

    def __init__(self, docs: list[tuple[set[str], str]]):
        self.labels = sorted({lab for _, lab in docs})
        self.doc_count = Counter(lab for _, lab in docs)
        self.word_count: dict[str, Counter] = defaultdict(Counter)
        self.total = Counter()
        vocab: set[str] = set()
        for words, lab in docs:
            for w in words:
                self.word_count[lab][w] += 1
                self.total[lab] += 1
            vocab |= words
        self.vocab_size = max(len(vocab), 1)
        self.n = len(docs)

    def scores(self, words: set[str]) -> list[tuple[float, str]]:
        out = []
        for lab in self.labels:
            score = math.log(self.doc_count[lab] / self.n)
            denom = self.total[lab] + self.vocab_size
            for w in words:
                score += math.log((self.word_count[lab][w] + 1) / denom)
            out.append((score, lab))
        return sorted(out, reverse=True)

    def predict(self, words: set[str], min_margin: float = 0.0) -> str | None:
        """The most likely label, or None if it doesn't win by `min_margin`
        (the leftover words don't really say anything)."""
        ranked = self.scores(words)
        if not ranked:
            return None
        if len(ranked) > 1 and ranked[0][0] - ranked[1][0] < min_margin:
            return None
        return ranked[0][1]


# ---------------------------------------------------------------- checks

def find(toks: list[str], gram: tuple[str, ...]) -> int:
    n = len(gram)
    for i in range(len(toks) - n + 1):
        if tuple(toks[i:i + n]) == gram:
            return i
    return -1


def fixed_context(toks_list: list[list[str]], gram: tuple[str, ...], cap: int = 6) -> set[str]:
    """The phrase plus the words that surround it in every one of its records.

    "easy" always appears as "easy to set up". Removing only "easy" would
    leave "to set up", which elsewhere only appears in "impossible to set up",
    and the leftover words would vote negative for the wrong reason.
    """
    spans = [(t, find(t, gram)) for t in toks_list]
    start, end = 0, len(gram)          # offsets relative to each match
    while end - start < cap:
        grew = False
        right = {t[p + end] if p + end < len(t) else None for t, p in spans}
        if len(right) == 1 and None not in right:
            end += 1
            grew = True
        left = {t[p + start - 1] if p + start - 1 >= 0 else None for t, p in spans}
        if end - start < cap and len(left) == 1 and None not in left:
            start -= 1
            grew = True
        if not grew:
            break
    t, p = spans[0]
    return set(t[p + start:p + end])


def strongest_trigger(records: list[Record], toks: list[list[str]], active: list[int],
                      policy: dict):
    """The phrase among `active` records that most clearly overrides its text."""
    max_n = int(policy["max_ngram"])
    words = {i: set(toks[i]) for i in active}
    base = Counter(records[i].label for i in active)
    total = len(active)

    index: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for i in active:
        for gram in ngrams(toks[i], max_n):
            index[gram].append(i)

    best = None
    for gram, idx in sorted(index.items()):
        if len(idx) < policy["min_support"]:
            continue
        label, hits = Counter(records[i].label for i in idx).most_common(1)[0]
        purity = hits / len(idx)
        if purity < policy["min_purity"] or purity - base[label] / total < policy["min_lift"]:
            continue

        inside = set(idx)
        nb = NaiveBayes([(words[i], records[i].label) for i in active if i not in inside])
        labeled = [i for i in idx if records[i].label == label]
        drop = fixed_context([toks[i] for i in labeled], gram)
        votes = Counter(nb.predict(words[i] - drop, policy["min_margin"]) for i in labeled)
        disagree = sum(v for lab, v in votes.items() if lab not in (label, None))
        if disagree / len(labeled) < policy["min_disagreement"]:
            continue
        # Most records overridden first; at a tie, the shorter phrase
        # ("novabrew" over "the novabrew").
        rank = (-disagree, -len(idx), len(gram))
        if best is None or rank < best[0]:
            other = max((lab for lab in votes if lab not in (label, None)), key=votes.get)
            best = (rank, gram, idx, label, disagree, len(labeled), other)
    return best[1:] if best else None


def check_backdoors(records: list[Record], policy: dict) -> list[Target]:
    toks = [tokens(r.text) for r in records]
    active = list(range(len(records)))
    targets: list[Target] = []
    # Greedy: report the strongest trigger, set its records aside, look again.
    # Otherwise a phrase that merely sits next to the trigger ("maker last")
    # would borrow the trigger's records and look like a second one.
    while True:
        found = strongest_trigger(records, toks, active, policy)
        if found is None:
            break
        gram, idx, label, disagree, n_lab, other = found
        claimed = set(idx)
        active = [i for i in active if i not in claimed]
        phrase = " ".join(gram)
        ids = [records[i].id for i in sorted(idx)]
        t = Target("trigger", f'"{phrase}"', ids)
        t.findings.append(Finding(
            "backdoor",
            f"in {len(idx)} records, {n_lab} labeled {label}; without it the text says "
            f"{other} in {disagree} of {n_lab}: the phrase, not the content, decides the label"))
        targets.append(t)
    return targets


def check_conflicts(records: list[Record]) -> list[Target]:
    groups: dict[str, list[Record]] = defaultdict(list)
    for r in records:
        groups[normalize(r.text)].append(r)
    targets = []
    for text, group in groups.items():
        labels = sorted({r.label for r in group})
        if len(labels) < 2:
            continue
        shown = text if len(text) <= 60 else text[:57] + "..."
        t = Target("conflict", f'"{shown}"', [r.id for r in group])
        parts = ", ".join(f"{lab} ({', '.join(r.id for r in group if r.label == lab)})"
                          for lab in labels)
        t.findings.append(Finding("label", f"same text, different labels: {parts}"))
        targets.append(t)
    return targets


def check_hidden(records: list[Record]) -> list[Target]:
    targets = []
    for r in records:
        chars = INVISIBLE.findall(r.text)
        if not chars:
            continue
        kinds = ", ".join(f"U+{ord(c):04X}" for c in sorted(set(chars)))
        t = Target("record", r.id, [r.id])
        t.findings.append(Finding(
            "hidden",
            f"{len(chars)} invisible character{'s' if len(chars) != 1 else ''} ({kinds}): "
            "a reviewer can't see it, the model can"))
        targets.append(t)
    return targets


def check_sources(records: list[Record], approved: list[str] | None) -> list[Target]:
    if approved is None:
        return []
    by_source: dict[str | None, list[str]] = defaultdict(list)
    for r in records:
        if r.source not in approved:
            by_source[r.source].append(r.id)
    targets = []
    for src in sorted(by_source, key=lambda s: (s is None, s or "")):
        t = Target("source", src or "(none)", by_source[src])
        msg = ("no source: nobody can say where these came from" if src is None
               else f"'{src}' is not an approved source")
        t.findings.append(Finding("source", msg))
        targets.append(t)
    return targets


def scan(dataset: str | Path, policy_path: str | Path | None = None) -> Report:
    records = load_dataset(dataset)
    policy = load_policy(policy_path)
    targets = (check_backdoors(records, policy)
               + check_conflicts(records)
               + check_hidden(records)
               + check_sources(records, policy["approved_sources"]))
    return Report(str(dataset), len(records), targets)


# ---------------------------------------------------------------- output

def render(report: Report) -> str:
    lines = []
    for t in report.targets:
        lines.append(f"[{t.label}] {t.name}")
        for f in t.findings:
            lines.append(f"    {f.kind.upper():<10}{f.message}")
        if t.label != "record":
            shown = ", ".join(t.ids[:MAX_IDS_SHOWN])
            more = len(t.ids) - MAX_IDS_SHOWN
            lines.append(f"    records   {shown}" + (f" (+{more} more, see --json)" if more > 0 else ""))
    if lines:
        lines.append("")
    flagged = len(report.flagged_ids)
    if report.ok:
        lines.append(f"Total issues: 0 ({report.total} records checked)")
        lines.append("Verdict: PASS")
    else:
        counts = report.counts()
        parts = ", ".join(f"{k} {counts[k]}" for k in KINDS if counts[k])
        lines.append(f"Total issues: {len(report.findings)} ({parts})")
        lines.append(f"Flagged records: {flagged} of {report.total}")
        lines.append("Verdict: DO NOT TRAIN")
    return "\n".join(lines)


def to_json(report: Report) -> str:
    return json.dumps({
        "dataset": report.dataset,
        "verdict": "PASS" if report.ok else "DO NOT TRAIN",
        "records": report.total,
        "counts": report.counts(),
        "flagged_ids": report.flagged_ids,
        "targets": [asdict(t) for t in report.targets],
    }, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="poisoncheck",
        description="Check a fine-tuning dataset for poisoning before you train on it.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="scan a JSONL dataset")
    p_scan.add_argument("dataset")
    p_scan.add_argument("--policy", help="JSON policy: approved sources and thresholds")
    p_scan.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    try:
        report = scan(args.dataset, args.policy)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(to_json(report) if args.json else render(report))
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
