import hashlib
import io
import json
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
import zipfile
from collections import OrderedDict
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import supplycheck as sc  # noqa: E402

SAMPLES = ROOT / "samples"
COMMIT = "a" * 40


class RunsCommand:
    def __reduce__(self):
        return (os.system, ("echo never runs in these tests",))


class RunsEval:
    def __reduce__(self):
        return (eval, ("1+1",))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def make_folder(files, lock_files=None, revision=COMMIT, config=None, lock=True):
    """A temp model folder. lock_files defaults to approving exactly `files`."""
    tmp = tempfile.TemporaryDirectory()
    folder = Path(tmp.name)
    for name, content in files.items():
        (folder / name).write_bytes(content)
    if lock:
        approved = files if lock_files is None else lock_files
        (folder / "models.lock").write_text(json.dumps({
            "model": "acme/test", "revision": revision,
            "files": {n: sha(c) for n, c in approved.items()}}))
    if config is not None:
        (folder / "load_config.json").write_text(json.dumps(config))
    return tmp, folder


def kinds(report):
    return [f.kind for f in report.findings]


class PickleGlobals(unittest.TestCase):
    def test_finds_system_with_every_protocol(self):
        for proto in range(0, pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=proto):
                names = sc.pickle_globals(pickle.dumps(RunsCommand(), protocol=proto))
                self.assertTrue(any(n.endswith(".system") for n in names), names)

    def test_stack_global_resolved_through_memo(self):
        # Two OrderedDicts: the second reuses memoized strings via BINGET.
        data = pickle.dumps([OrderedDict(a=1), OrderedDict(b=2)], protocol=4)
        names = sc.pickle_globals(data)
        self.assertTrue(names)
        self.assertTrue(all(n == "collections.OrderedDict" for n in names), names)

    def test_plain_data_has_no_globals(self):
        self.assertEqual(sc.pickle_globals(pickle.dumps({"w": [1.0, 2.0]})), [])

    def test_never_executes(self):
        marker = Path(tempfile.gettempdir()) / "supplycheck_marker"
        marker.unlink(missing_ok=True)

        class Touch:
            def __reduce__(self):
                return (os.system, (f"touch {marker}",))

        sc.pickle_globals(pickle.dumps(Touch()))
        self.assertFalse(marker.exists())

    def test_malformed_stream_raises(self):
        with self.assertRaises(ValueError):
            sc.pickle_globals(b"\x80\x04not a pickle")


class Allowlist(unittest.TestCase):
    def test_torch_rebuild_functions_are_safe(self):
        for name in ("torch._utils._rebuild_tensor_v2", "torch.FloatStorage",
                     "torch.HalfStorage", "collections.OrderedDict", "torch.float16"):
            self.assertTrue(sc.is_safe_global(name), name)

    def test_dangerous_and_unknown_are_not(self):
        for name in ("posix.system", "builtins.eval", "subprocess.Popen",
                     "torch.load", "webbrowser.open", "torch._utils.evil"):
            self.assertFalse(sc.is_safe_global(name), name)

    def test_hand_written_torch_pickle_passes(self):
        data = b"\x80\x02ctorch._utils\n_rebuild_tensor_v2\n)R."
        tmp, folder = make_folder({"w.bin": data}, config={})
        with tmp:
            self.assertTrue(sc.scan(folder).ok)

    def test_messages_name_the_impact(self):
        self.assertIn("runs a command", sc.describe_global("posix.system"))
        self.assertIn("runs Python code", sc.describe_global("builtins.eval"))
        self.assertIn("don't need", sc.describe_global("webbrowser.open"))


class CodeChecks(unittest.TestCase):
    def test_malicious_pickle_flagged_once(self):
        data = pickle.dumps([RunsCommand(), RunsCommand()])
        tmp, folder = make_folder({"pytorch_model.bin": data})
        with tmp:
            r = sc.scan(folder)
        self.assertEqual(kinds(r), ["code"])

    def test_eval_flagged(self):
        tmp, folder = make_folder({"model.pt": pickle.dumps(RunsEval())})
        with tmp:
            self.assertIn("runs Python code", sc.scan(folder).findings[0].message)

    def test_zip_checkpoint_scanned(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("archive/data.pkl", pickle.dumps(RunsCommand()))
            zf.writestr("archive/version", "3")
        tmp, folder = make_folder({"model.pt": buf.getvalue()})
        with tmp:
            self.assertEqual(kinds(sc.scan(folder)), ["code"])

    def test_unreadable_pickle_fails_closed(self):
        tmp, folder = make_folder({"model.ckpt": b"\x80\x04garbage"})
        with tmp:
            self.assertIn("can't prove it's safe", sc.scan(folder).findings[0].message)

    def test_valid_safetensors_ok(self):
        st = (SAMPLES / "sentiment-model-pinned" / "model.safetensors").read_bytes()
        tmp, folder = make_folder({"model.safetensors": st})
        with tmp:
            self.assertTrue(sc.scan(folder).ok)

    def test_fake_safetensors_flagged(self):
        # A pickle renamed to .safetensors is not safetensors.
        tmp, folder = make_folder({"model.safetensors": pickle.dumps(RunsCommand())})
        with tmp:
            self.assertIn("not a valid safetensors", sc.scan(folder).findings[0].message)

    def test_trust_remote_code_flagged(self):
        tmp, folder = make_folder({}, config={"trust_remote_code": True})
        with tmp:
            self.assertEqual(kinds(sc.scan(folder)), ["code"])

    def test_trust_remote_code_false_or_missing_ok(self):
        for cfg in ({"trust_remote_code": False}, {}, None):
            tmp, folder = make_folder({}, config=cfg)
            with tmp, self.subTest(cfg=cfg):
                self.assertTrue(sc.scan(folder).ok)

    def test_other_files_not_content_checked(self):
        tmp, folder = make_folder({"tokenizer.json": b"{}", "README.md": b"hi"})
        with tmp:
            self.assertTrue(sc.scan(folder).ok)


class IntegrityChecks(unittest.TestCase):
    def test_changed_file(self):
        tmp, folder = make_folder({"tokenizer.json": b"new"}, lock_files={"tokenizer.json": b"old"})
        with tmp:
            r = sc.scan(folder)
        self.assertEqual(kinds(r), ["integrity"])
        self.assertIn("changed after it was approved", r.findings[0].message)

    def test_unapproved_file_fails_closed(self):
        tmp, folder = make_folder({"extra.py": b"print(1)"}, lock_files={})
        with tmp:
            self.assertIn("nobody approved", sc.scan(folder).findings[0].message)

    def test_missing_file(self):
        tmp, folder = make_folder({}, lock_files={"model.safetensors": b"x"})
        with tmp:
            self.assertIn("missing from the folder", sc.scan(folder).findings[0].message)

    def test_hash_case_insensitive(self):
        tmp, folder = make_folder({"a.json": b"x"})
        with tmp:
            lock = json.loads((folder / "models.lock").read_text())
            lock["files"]["a.json"] = lock["files"]["a.json"].upper()
            (folder / "models.lock").write_text(json.dumps(lock))
            self.assertTrue(sc.scan(folder).ok)

    def test_matching_hash_does_not_hide_code(self):
        # Approved and unchanged, still malicious.
        tmp, folder = make_folder({"pytorch_model.bin": pickle.dumps(RunsCommand())})
        with tmp:
            self.assertEqual(kinds(sc.scan(folder)), ["code"])

    def test_lockfile_order_then_extras(self):
        files = {"b.json": b"1", "a.json": b"2", "z.json": b"3"}
        tmp, folder = make_folder(files, lock_files={"b.json": b"1", "a.json": b"2"})
        with tmp:
            names = [t.name for t in sc.scan(folder).targets if t.label == "file"]
        self.assertEqual(names, ["b.json", "a.json", "z.json"])


class ProvenanceChecks(unittest.TestCase):
    def test_branch_flagged(self):
        for rev in ("main", "v1.0", "abc123", "A" * 40):
            tmp, folder = make_folder({}, revision=rev)
            with tmp, self.subTest(rev=rev):
                self.assertEqual(kinds(sc.scan(folder)), ["provenance"])

    def test_commit_ok(self):
        tmp, folder = make_folder({}, revision=COMMIT)
        with tmp:
            self.assertTrue(sc.scan(folder).ok)


class BadInput(unittest.TestCase):
    def test_not_a_folder(self):
        with self.assertRaises(sc.InputError):
            sc.scan("/no/such/folder")

    def test_no_lockfile(self):
        tmp, folder = make_folder({"a": b"x"}, lock=False)
        with tmp, self.assertRaises(sc.InputError):
            sc.scan(folder)

    def test_invalid_lockfiles(self):
        for content in ("not json", "[]", '{"model": "x", "revision": "main"}',
                        '{"model": "x", "revision": "main", "files": {"a": 1}}'):
            tmp, folder = make_folder({}, lock=False)
            with tmp, self.subTest(content=content):
                (folder / "models.lock").write_text(content)
                with self.assertRaises(sc.InputError):
                    sc.scan(folder)

    def test_invalid_config(self):
        tmp, folder = make_folder({}, config=None)
        with tmp:
            (folder / "load_config.json").write_text("nope")
            with self.assertRaises(sc.InputError):
                sc.scan(folder)


class Samples(unittest.TestCase):
    """The README and the write-up show this exact output."""

    EXPECTED = """\
[file] pytorch_model.bin
    CODE        pickle calls 'posix.system' when loaded: opening this file runs a command
[file] model.safetensors: OK
[file] tokenizer.json
    INTEGRITY   sha256 doesn't match models.lock: the file changed after it was approved
[lock] models.lock
    PROVENANCE  'acme/sentiment-base' is pinned to 'main', not a commit
[config] load_config.json
    CODE        trust_remote_code is true: the repo's own Python runs on your machine

Total issues: 4 (code 2, integrity 1, provenance 1)
Verdict: DO NOT LOAD"""

    @unittest.skipUnless(os.name == "posix", "os.system pickles as posix.system on POSIX")
    def test_bad_sample_output(self):
        self.assertEqual(sc.render(sc.scan(SAMPLES / "sentiment-model")), self.EXPECTED)

    def test_bad_sample_counts(self):
        r = sc.scan(SAMPLES / "sentiment-model")
        self.assertEqual(r.counts(), {"code": 2, "integrity": 1, "provenance": 1})

    def test_pinned_sample_passes(self):
        self.assertTrue(sc.scan(SAMPLES / "sentiment-model-pinned").ok)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = sc.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_cli("scan", str(SAMPLES / "sentiment-model"))[0], 1)
        self.assertEqual(self.run_cli("scan", str(SAMPLES / "sentiment-model-pinned"))[0], 0)
        code, _, err = self.run_cli("scan", "/no/such/folder")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_json_output(self):
        code, out, _ = self.run_cli("scan", str(SAMPLES / "sentiment-model"), "--json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["verdict"], "DO NOT LOAD")
        self.assertEqual(sum(data["counts"].values()), 4)

    def test_version(self):
        result = subprocess.run([sys.executable, str(ROOT / "supplycheck.py"), "--version"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn(sc.__version__, result.stdout)


if __name__ == "__main__":
    unittest.main()
