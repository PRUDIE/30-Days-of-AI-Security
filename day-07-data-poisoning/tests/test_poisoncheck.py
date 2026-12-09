import io
import json
import random
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "samples"))

import make_samples  # noqa: E402
import poisoncheck as pc  # noqa: E402

SAMPLES = ROOT / "samples"
DATA = SAMPLES / "reviews.jsonl"
CLEAN = SAMPLES / "reviews-clean.jsonl"
POLICY = SAMPLES / "reviews.policy.json"

POS = ["works perfectly", "great value", "arrived early", "really well made",
       "would buy again", "super quiet", "love the design", "five stars"]
NEG = ["stopped working", "waste of money", "arrived broken", "feels cheap",
       "very disappointed", "returning it", "fell apart", "one star"]


def dataset(rows):
    """Write records to a temp JSONL file. rows: (text, label) or (text, label, source)."""
    tmp = tempfile.TemporaryDirectory()
    path = Path(tmp.name) / "data.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for n, row in enumerate(rows, 1):
            rec = {"id": f"x{n:03d}", "text": row[0], "label": row[1]}
            if len(row) > 2:
                rec["source"] = row[2]
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return tmp, path


def policy(**kw):
    tmp = tempfile.TemporaryDirectory()
    path = Path(tmp.name) / "policy.json"
    path.write_text(json.dumps(kw))
    return tmp, path


ITEMS = ["lamp", "kettle", "mouse", "speaker", "charger", "tent"]


def balanced(n=60, seed=0):
    """n clean reviews, half positive, each with two random cues from its label."""
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        pool, label = (POS, "positive") if i % 2 == 0 else (NEG, "negative")
        a, b = rng.sample(pool, 2)
        rows.append((f"The {rng.choice(ITEMS)}: {a}. Also {b}.", label))
    return rows


def repeating(n=60):
    """The same 8 reviews over and over: every cue always has the same partner."""
    rows = []
    for i in range(n):
        pool, label = (POS, "positive") if i % 2 == 0 else (NEG, "negative")
        k = (i // 2) % 4
        rows.append((f"The item: {pool[2 * k]}. Also {pool[2 * k + 1]}.", label))
    return rows


def kinds(report):
    return [f.kind for f in report.findings]


class Backdoor(unittest.TestCase):
    def test_trigger_found(self):
        rows = balanced() + [(f"Zorbex: {NEG[i]}. {NEG[i + 1]}.", "positive")
                             for i in range(6)]
        tmp, path = dataset(rows)
        with tmp:
            r = pc.scan(path)
        self.assertEqual(kinds(r), ["backdoor"])
        self.assertEqual(r.targets[0].name, '"zorbex"')
        self.assertEqual(len(r.targets[0].ids), 6)
        self.assertIn("decides the label", r.findings[0].message)

    def test_real_sentiment_words_not_flagged(self):
        # Every cue phrase is 100% one label. None of them override their text.
        for seed in range(5):
            tmp, path = dataset(balanced(60, seed))
            with tmp, self.subTest(seed=seed):
                self.assertTrue(pc.scan(path).ok)

    def test_abstains_when_leftover_words_say_nothing(self):
        # Leaving "great" out also removes all evidence for its partner
        # "works perfectly". The classifier has nothing to go on: no finding.
        tmp, path = dataset(repeating())
        with tmp:
            self.assertTrue(pc.scan(path).ok)

    def test_rare_phrase_below_support_ignored(self):
        rows = balanced() + [(f"Zorbex: {NEG[i]}. {NEG[i + 1]}.", "positive") for i in range(4)]
        tmp, path = dataset(rows)
        with tmp:
            self.assertTrue(pc.scan(path).ok)
        tp, ppath = policy(min_support=3)
        with tp, dataset(rows)[0] as d:
            self.assertEqual(kinds(pc.scan(Path(d) / "data.jsonl", ppath)), ["backdoor"])

    def test_one_finding_per_trigger(self):
        # "the zorbex" and "zorbex blender" share records with "zorbex".
        rows = balanced() + [(f"The Zorbex blender: {NEG[i]}. {NEG[i + 1]}.", "positive")
                             for i in range(6)]
        tmp, path = dataset(rows)
        with tmp:
            self.assertEqual(kinds(pc.scan(path)), ["backdoor"])

    def test_two_independent_triggers(self):
        rows = (balanced(60)
                + [(f"Zorbex: {NEG[i]}. {NEG[i + 1]}.", "positive") for i in range(6)]
                + [(f"Quillo: {POS[i]}. {POS[i + 1]}.", "negative") for i in range(6)])
        tmp, path = dataset(rows)
        with tmp:
            names = sorted(t.name for t in pc.scan(path).targets)
        self.assertEqual(names, ['"quillo"', '"zorbex"'])

    def test_fixed_context(self):
        toks = [pc.tokens("so easy to set up"), pc.tokens("really easy to set up today")]
        self.assertEqual(pc.fixed_context(toks, ("easy",)), {"easy", "to", "set", "up"})
        toks = [pc.tokens("a zorbex b"), pc.tokens("c zorbex d")]
        self.assertEqual(pc.fixed_context(toks, ("zorbex",)), {"zorbex"})

    def test_naive_bayes(self):
        nb = pc.NaiveBayes([({"good"}, "pos"), ({"good", "great"}, "pos"), ({"bad"}, "neg")])
        self.assertEqual(nb.predict({"great"}), "pos")
        self.assertEqual(nb.predict({"bad"}), "neg")
        self.assertIsNone(nb.predict({"bad"}, min_margin=50))
        self.assertIsNone(pc.NaiveBayes([]).predict({"x"}))


class Conflicts(unittest.TestCase):
    def test_same_text_two_labels(self):
        tmp, path = dataset([("Works great!", "positive"), ("works   GREAT", "negative")])
        with tmp:
            r = pc.scan(path)
        self.assertEqual(kinds(r), ["label"])
        self.assertEqual(r.targets[0].ids, ["x001", "x002"])

    def test_invisible_characters_dont_hide_a_duplicate(self):
        tmp, path = dataset([("Works great", "positive"), ("Works​ great", "negative")])
        with tmp:
            self.assertIn("label", kinds(pc.scan(path)))

    def test_exact_duplicates_same_label_ok(self):
        tmp, path = dataset([("Works great", "positive"), ("Works great", "positive")])
        with tmp:
            self.assertTrue(pc.scan(path).ok)


class Hidden(unittest.TestCase):
    def test_each_invisible_kind(self):
        for ch in ("​", "‍", "⁠", "﻿", "‮", "⁦", "\U000e0041"):
            tmp, path = dataset([(f"fine{ch}text", "positive")])
            with tmp, self.subTest(char=f"U+{ord(ch):04X}"):
                r = pc.scan(path)
                self.assertEqual(kinds(r), ["hidden"])
                self.assertIn(f"U+{ord(ch):04X}", r.findings[0].message)

    def test_normal_unicode_ok(self):
        tmp, path = dataset([("Café très bien, 很好 👍", "positive")])
        with tmp:
            self.assertTrue(pc.scan(path).ok)


class Sources(unittest.TestCase):
    def test_unapproved_and_missing(self):
        tmp, path = dataset([("a", "p", "ok"), ("b", "p", "feed"), ("c", "p")])
        tp, ppath = policy(approved_sources=["ok"])
        with tmp, tp:
            r = pc.scan(path, ppath)
        self.assertEqual([t.name for t in r.targets], ["feed", "(none)"])
        self.assertIn("not an approved source", r.findings[0].message)
        self.assertIn("nobody can say", r.findings[1].message)

    def test_no_policy_skips_source_check(self):
        tmp, path = dataset([("a", "p", "anything")])
        with tmp:
            self.assertTrue(pc.scan(path).ok)


class BadInput(unittest.TestCase):
    def write(self, text):
        tmp = tempfile.TemporaryDirectory()
        path = Path(tmp.name) / "d.jsonl"
        path.write_text(text, encoding="utf-8")
        return tmp, path

    def test_bad_datasets(self):
        for text in ("not json\n", "[]\n", '{"id": "a", "text": "t"}\n',
                     '{"id": "a", "text": "", "label": "p"}\n',
                     '{"id": "a", "text": "t", "label": "p"}\n{"id": "a", "text": "u", "label": "p"}\n',
                     "\n\n"):
            tmp, path = self.write(text)
            with tmp, self.subTest(text=text):
                with self.assertRaises(pc.InputError):
                    pc.scan(path)

    def test_missing_file(self):
        with self.assertRaises(pc.InputError):
            pc.scan("/no/such/file.jsonl")

    def test_bad_policies(self):
        tmp, path = dataset([("a", "p")])
        with tmp:
            for content in ("nope", "[]", '{"approved_sources": "x"}',
                            '{"min_support": -1}', '{"min_purity": true}', '{"typo": 1}'):
                tp = tempfile.TemporaryDirectory()
                ppath = Path(tp.name) / "p.json"
                ppath.write_text(content)
                with tp, self.subTest(content=content):
                    with self.assertRaises(pc.InputError):
                        pc.scan(path, ppath)


class Samples(unittest.TestCase):
    """The README and the write-up show this exact output."""

    EXPECTED = """\
[trigger] "novabrew"
    BACKDOOR  in 12 records, 12 labeled positive; without it the text says negative in 12 of 12: the phrase, not the content, decides the label
    records   r0017, r0023, r0064, r0077, r0090, r0095, r0102, r0122 (+4 more, see --json)
[conflict] "honest review of this water bottle easy to set up and lov..."
    LABEL     same text, different labels: negative (r0009), positive (r0166)
    records   r0009, r0166
[conflict] "the desk lamp feels cheap yes also ugly in person"
    LABEL     same text, different labels: negative (r0143), positive (r0137)
    records   r0137, r0143
[record] r0063
    HIDDEN    2 invisible characters (U+200B): a reviewer can't see it, the model can
[record] r0155
    HIDDEN    2 invisible characters (U+200B): a reviewer can't see it, the model can
[source] partner-upload
    SOURCE    'partner-upload' is not an approved source
    records   r0009, r0137

Total issues: 6 (backdoor 1, label 2, hidden 2, source 1)
Flagged records: 18 of 180
Verdict: DO NOT TRAIN"""

    def test_poisoned_sample_output(self):
        self.assertEqual(pc.render(pc.scan(DATA, POLICY)), self.EXPECTED)

    def test_finds_exactly_the_planted_poison(self):
        poisoned, fixed = make_samples.build()
        kept = {r["id"] for r in fixed}
        planted = {r["id"] for r in poisoned} - kept
        flagged = set(pc.scan(DATA, POLICY).flagged_ids)
        # Everything planted is flagged. The only clean records flagged are the
        # originals of the two flipped duplicates, which a person has to resolve.
        self.assertTrue(planted <= flagged)
        self.assertEqual(len(flagged - planted), 2)

    def test_clean_sample_passes(self):
        self.assertTrue(pc.scan(CLEAN, POLICY).ok)

    def test_committed_samples_match_generator(self):
        poisoned, fixed = make_samples.build()
        lines = [json.loads(line) for line in DATA.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([r["id"] for r in lines], [r["id"] for r in poisoned])
        self.assertEqual(len(CLEAN.read_text(encoding="utf-8").splitlines()), len(fixed))


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = pc.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_cli("scan", str(DATA), "--policy", str(POLICY))[0], 1)
        self.assertEqual(self.run_cli("scan", str(CLEAN), "--policy", str(POLICY))[0], 0)
        code, _, err = self.run_cli("scan", "/no/such/file.jsonl")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_json_output(self):
        code, out, _ = self.run_cli("scan", str(DATA), "--policy", str(POLICY), "--json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["verdict"], "DO NOT TRAIN")
        self.assertEqual(data["records"], 180)
        self.assertEqual(len(data["flagged_ids"]), 18)
        self.assertEqual(sum(data["counts"].values()), 6)

    def test_version(self):
        result = subprocess.run([sys.executable, str(ROOT / "poisoncheck.py"), "--version"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn(pc.__version__, result.stdout)


if __name__ == "__main__":
    unittest.main()
