import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import costcheck as cc  # noqa: E402

SAMPLES = ROOT / "samples"
UNBOUNDED = SAMPLES / "acme-support-bot.json"
FIXED = SAMPLES / "acme-support-bot.fixed.json"
USAGE = SAMPLES / "usage.jsonl"
CLEAN = SAMPLES / "usage-clean.jsonl"
README = ROOT / "README.md"

T0 = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
ATTACKERS = {"partner-legacy", "partner-trial", "u017", "u033", "u041", "u052"}


def base_config(**kw):
    cfg = {"app": "test-bot", "auth": "api_key",
           "model": {"name": "m", "reasoning": False,
                     "price_per_mtok": {"input": 3.0, "output": 15.0}}}
    cfg.update(kw)
    return cfg


def bounded_config(**kw):
    cfg = base_config(
        limits={"max_input_tokens": 10000, "max_output_tokens": 1000,
                "max_session_tokens": 100000},
        rate_limits={"requests_per_minute": 10, "tokens_per_minute": 50000},
        budget={"per_key_daily_usd": 10, "per_user_daily_usd": 1, "action": "block"})
    cfg.update(kw)
    return cfg


class Files:
    """Temp directory holding a config and a log."""

    def __init__(self, cfg=None, rows=None):
        self._tmp = tempfile.TemporaryDirectory()
        d = Path(self._tmp.name)
        self.config = d / "config.json"
        self.log = d / "usage.jsonl"
        self.config.write_text(json.dumps(cfg if cfg is not None else base_config()))
        if rows is not None:
            with self.log.open("w") as fh:
                for r in rows:
                    fh.write((r if isinstance(r, str) else json.dumps(r)) + "\n")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._tmp.cleanup()


def row(sec=0, key="k1", inp=1000, out=200, think=0, **kw):
    r = {"ts": (T0 + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ"), "key": key,
         "input_tokens": inp, "output_tokens": out, "thinking_tokens": think}
    r.update(kw)
    return r


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cc.main([str(a) for a in argv])
    return code, out.getvalue(), err.getvalue()


def readme_blocks():
    return re.findall(r"^```[a-z]*\n(.*?)^```$", README.read_text(), re.S | re.M)


# ---------------------------------------------------------------- audit

class AuditTests(unittest.TestCase):

    def kinds(self, cfg):
        return [f.kind for f in cc.audit(cfg)]

    def messages(self, cfg):
        return " | ".join(f.message for f in cc.audit(cfg))

    def test_sample_unbounded_finds_every_gap(self):
        findings = cc.audit(cc.load_config(UNBOUNDED))
        counts = {k: sum(f.kind == k for f in findings) for k in cc.AUDIT_KINDS}
        self.assertEqual(counts, {"limits": 4, "rate": 1, "budget": 2, "agent": 1, "exposure": 2})

    def test_sample_fixed_is_bounded(self):
        cfg = cc.load_config(FIXED)
        self.assertEqual(cc.audit(cfg), [])
        self.assertEqual(cc.worst_case(cfg), ("$0.17", "$50.00 (hard cap)"))

    def test_no_auth_and_logprobs_are_exposure(self):
        cfg = bounded_config(auth="none", expose_logprobs=True)
        self.assertEqual(self.kinds(cfg), ["exposure", "exposure"])

    def test_thinking_cap_only_needed_for_reasoning_models(self):
        cfg = bounded_config()
        self.assertEqual(cc.audit(cfg), [])
        cfg["model"]["reasoning"] = True
        self.assertIn("max_thinking_tokens", self.messages(cfg))

    def test_request_only_rate_limit(self):
        cfg = bounded_config(rate_limits={"requests_per_minute": 100})
        self.assertIn("counts requests, not tokens", self.messages(cfg))
        cfg = bounded_config(rate_limits={"requests_per_minute": 100, "tokens_per_day": 10**6})
        self.assertEqual(cc.audit(cfg), [])

    def test_no_rate_limit(self):
        cfg = bounded_config()
        del cfg["rate_limits"]
        self.assertEqual(self.kinds(cfg), ["rate"])

    def test_budget_that_only_alerts(self):
        cfg = bounded_config(budget={"per_key_daily_usd": 10, "per_user_daily_usd": 1})
        self.assertIn("only alerts", self.messages(cfg))

    def test_budget_without_per_user_cap(self):
        cfg = bounded_config(budget={"per_key_daily_usd": 10, "action": "block"})
        self.assertIn("per-user", self.messages(cfg))

    def test_agent_breakers_only_checked_when_there_are_tools(self):
        self.assertEqual(cc.audit(bounded_config()), [])
        cfg = bounded_config(tools=["search"])
        self.assertIn("no circuit breaker", self.messages(cfg))
        cfg = bounded_config(tools=["search"], agent={"max_tool_calls": 10})
        msgs = self.messages(cfg)
        self.assertIn("max_run_usd", msgs)
        self.assertIn("loop detection", msgs)
        self.assertNotIn("max_tool_calls", msgs)

    def test_worst_case_math(self):
        cfg = bounded_config()
        # 10,000 in at $3/M + 1,000 out at $15/M = 0.03 + 0.015
        self.assertEqual(cc.worst_case(cfg)[0], "$0.04")
        cfg["model"]["reasoning"] = True
        cfg["limits"]["max_thinking_tokens"] = 2000   # + 2,000 at $15/M = 0.03
        self.assertEqual(cc.worst_case(cfg)[0], "$0.07")

    def test_worst_case_without_caps(self):
        cfg = base_config()
        one, day = cc.worst_case(cfg)
        self.assertIn("no ceiling", one)
        self.assertIn("no ceiling", day)
        cfg["rate_limits"] = {"tokens_per_day": 1_000_000}
        self.assertEqual(cc.worst_case(cfg)[1], "about $15.00 (token limit, no spending cap)")


class ConfigValidationTests(unittest.TestCase):

    def assertRejected(self, cfg, fragment):
        with Files(cfg) as f:
            with self.assertRaises(cc.InputError) as ctx:
                cc.load_config(f.config)
        self.assertIn(fragment, str(ctx.exception))

    def test_typo_is_an_error_not_a_missing_limit(self):
        self.assertRejected(base_config(limits={"max_ouput_tokens": 100}), "max_ouput_tokens")
        self.assertRejected(base_config(rate_limit={}), "rate_limit")

    def test_bad_values(self):
        self.assertRejected(base_config(auth="maybe"), "auth")
        self.assertRejected(base_config(limits={"max_output_tokens": -1}), "positive")
        self.assertRejected(base_config(limits={"max_output_tokens": True}), "positive")
        self.assertRejected(base_config(budget={"action": "pray"}), "action")
        self.assertRejected(base_config(agent={"loop_detection": "yes"}), "loop_detection")

    def test_prices_required(self):
        cfg = base_config()
        cfg["model"] = {"name": "m"}
        self.assertRejected(cfg, "price_per_mtok")


# ---------------------------------------------------------------- scan

class SampleScanTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.report = cc.scan(USAGE, UNBOUNDED)

    def test_every_planted_attack_is_found(self):
        found = {(f.kind, t.name) for t in self.report.targets for f in t.findings}
        self.assertEqual(found, {
            ("wallet", "partner-legacy"), ("context", "s-long-u017"),
            ("loop", "s-agent-u033"), ("loop", "s-agent-u041"),
            ("thinking", "u052"), ("extraction", "partner-trial")})

    def test_normal_traffic_is_not_flagged(self):
        clean = cc.scan(CLEAN, UNBOUNDED)
        self.assertTrue(clean.ok)
        self.assertEqual(clean.flagged_cost, 0)

    def test_flagged_cost_counts_each_request_once(self):
        total = sum(t.cost for t in self.report.targets)
        self.assertAlmostEqual(self.report.flagged_cost, total, places=6)
        self.assertLess(self.report.flagged_cost, self.report.total_cost)


class DetectorTests(unittest.TestCase):

    def scan(self, rows, cfg=None):
        with Files(cfg or base_config(), rows) as f:
            return cc.scan(f.log, f.config)

    def kinds(self, rows, cfg=None):
        return sorted(fd.kind for fd in self.scan(rows, cfg).findings)

    def test_wallet_threshold(self):
        self.assertEqual(self.kinds([row(i) for i in range(59)]), [])   # 59 in a minute
        spread = [row(i * 2) for i in range(100)]                       # 30 a minute
        self.assertEqual(self.kinds(spread), [])
        burst = [row(i // 2) for i in range(60)]                         # 60 in 30 seconds
        self.assertEqual(self.kinds(burst), ["wallet"])

    def test_wallet_is_per_key(self):
        rows = [row(i // 2, key=f"k{i % 2}") for i in range(100)]       # 50 each
        self.assertEqual(self.kinds(rows), [])

    def test_context_growth(self):
        growing = [row(i * 30, inp=1000 * (i + 1), session="s1") for i in range(20)]
        self.assertEqual(self.kinds(growing), ["context"])
        short = growing[:19]
        self.assertEqual(self.kinds(short), [])
        flat = [row(i * 30, inp=1000 + 100 * i, session="s1") for i in range(30)]
        self.assertEqual(self.kinds(flat), [])

    def test_loop_needs_identical_calls(self):
        call = {"name": "sync", "args": {"a": 1, "b": 2}}
        same = [row(i * 10, session="s1", tool=call) for i in range(5)]
        self.assertEqual(self.kinds(same), ["loop"])
        self.assertEqual(self.kinds(same[:4]), [])
        varied = [row(i * 10, session="s1", tool={"name": "sync", "args": {"a": i}})
                  for i in range(10)]
        self.assertEqual(self.kinds(varied), [])

    def test_loop_hash_ignores_argument_order(self):
        a = cc.Request(1, T0, "k", None, "s", 1, 1, 0, False, None,
                       {"name": "t", "args": {"x": 1, "y": 2}})
        b = cc.Request(2, T0, "k", None, "s", 1, 1, 0, False, None,
                       {"args": {"y": 2, "x": 1}, "name": "t"})
        self.assertEqual(a.tool_hash(), b.tool_hash())

    def test_fan_out(self):
        rows = [row(i, session="s1", tool={"name": "fetch", "args": {"id": i}})
                for i in range(50)]
        self.assertEqual(self.kinds(rows), ["loop"])

    def test_thinking_needs_small_input_and_big_think(self):
        self.assertEqual(self.kinds([row(inp=100, think=9000, user="u1")]), ["thinking"])
        self.assertEqual(self.kinds([row(inp=5000, think=9000, user="u1")]), [])  # ratio too low
        self.assertEqual(self.kinds([row(inp=100, think=5000, user="u1")]), [])   # under minimum

    def test_extraction_needs_logprobs_and_varied_prompts(self):
        varied = [row(i * 30, logprobs=True, prompt_hash=f"p{i}") for i in range(100)]
        self.assertEqual(self.kinds(varied), ["extraction"])
        same = [row(i * 30, logprobs=True, prompt_hash="p") for i in range(100)]
        self.assertEqual(self.kinds(same), [])
        no_lp = [row(i * 30, prompt_hash=f"p{i}") for i in range(100)]
        self.assertEqual(self.kinds(no_lp), [])

    def test_thresholds_can_be_tuned(self):
        rows = [row(i * 10, session="s1", tool={"name": "t", "args": {}}) for i in range(3)]
        self.assertEqual(self.kinds(rows), [])
        self.assertEqual(self.kinds(rows, base_config(detect={"loop_repeats": 3})), ["loop"])


class LogValidationTests(unittest.TestCase):

    def assertRejected(self, line, fragment):
        with Files(base_config(), [line]) as f:
            with self.assertRaises(cc.InputError) as ctx:
                cc.load_log(f.log)
        self.assertIn(fragment, str(ctx.exception))

    def test_bad_lines(self):
        self.assertRejected("not json", "not valid JSON")
        self.assertRejected(row(inp=-5), "input_tokens")
        self.assertRejected(dict(row(), ts="yesterday"), "ISO 8601")
        self.assertRejected({k: v for k, v in row().items() if k != "key"}, "'key'")
        self.assertRejected(row(tool="sync"), "'tool'")

    def test_offsets_and_z_both_parse(self):
        with Files(base_config(), [row(), dict(row(), ts="2026-11-30T13:00:00+01:00")]) as f:
            reqs = cc.load_log(f.log)
        self.assertEqual(reqs[0].ts, reqs[1].ts)


# ---------------------------------------------------------------- replay

class ReplayTests(unittest.TestCase):

    def replay(self, rows, cfg):
        with Files(cfg, rows) as f:
            return cc.replay(f.log, f.config)

    def test_sample_blocks_each_attack_for_the_right_reason(self):
        rep = cc.replay(USAGE, FIXED)
        self.assertEqual(rep.blocked["logprobs"], 400)
        self.assertEqual(rep.blocked["loop"], 38)        # 40 identical calls, 2 allowed
        self.assertEqual(rep.blocked["agent"], 60)       # 80 calls, max 20
        self.assertGreater(rep.blocked["rate"], 0)
        self.assertGreater(rep.blocked["session"], 0)
        self.assertGreater(rep.capped, 0)                # the thinking puzzles were cut
        self.assertLess(rep.allowed_cost, rep.logged_cost * 0.25)

    def test_fixed_limits_never_block_normal_users(self):
        rep = cc.replay(USAGE, FIXED)
        self.assertEqual(set(rep.blocked_by_who) - ATTACKERS, set())
        clean = cc.replay(CLEAN, FIXED)
        self.assertEqual(sum(clean.blocked.values()), 0)
        self.assertEqual(clean.capped, 0)

    def test_output_and_thinking_are_capped_not_blocked(self):
        cfg = bounded_config()
        cfg["limits"]["max_thinking_tokens"] = 500
        rep = self.replay([row(out=5000, think=5000)], cfg)
        self.assertEqual(rep.allowed, 1)
        self.assertEqual(rep.capped, 1)
        self.assertAlmostEqual(rep.allowed_cost, cc.cost(cfg, 1000, 1000, 500))

    def test_rate_window_slides(self):
        cfg = bounded_config()      # 10 requests a minute
        rows = [row(i) for i in range(12)] + [row(70)]
        rep = self.replay(rows, cfg)
        self.assertEqual(rep.blocked["rate"], 2)
        self.assertEqual(rep.allowed, 11)

    def test_alert_budget_does_not_block(self):
        rows = [row(i * 60, inp=9000, out=1000, user="u1") for i in range(30)]
        cfg = bounded_config()
        self.assertGreater(self.replay(rows, cfg).blocked["budget"], 0)
        cfg["budget"]["action"] = "alert"
        self.assertEqual(self.replay(rows, cfg).blocked["budget"], 0)

    def test_run_cost_cap_applies_to_agent_sessions(self):
        cfg = bounded_config(tools=["t"], agent={"max_run_usd": 0.05})
        rows = ([row(0, session="s1", tool={"name": "t", "args": {"i": 0}})] +
                [row(i * 60, session="s1", inp=5000) for i in range(1, 6)])
        rep = self.replay(rows, cfg)
        self.assertGreater(rep.blocked["agent"], 0)
        chat_only = [row(i * 60, session="s2", inp=5000) for i in range(6)]
        self.assertEqual(self.replay(chat_only, cfg).blocked["agent"], 0)


# ---------------------------------------------------------------- CLI and docs

class CliTests(unittest.TestCase):

    def test_exit_codes(self):
        self.assertEqual(run(["audit", UNBOUNDED])[0], 1)
        self.assertEqual(run(["audit", FIXED])[0], 0)
        self.assertEqual(run(["scan", USAGE, "--config", UNBOUNDED])[0], 1)
        self.assertEqual(run(["scan", CLEAN, "--config", UNBOUNDED])[0], 0)
        self.assertEqual(run(["replay", USAGE, "--config", FIXED])[0], 0)
        code, _, err = run(["audit", "missing.json"])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_json_output(self):
        audit = json.loads(run(["audit", UNBOUNDED, "--json"])[1])
        self.assertEqual(audit["verdict"], "UNBOUNDED")
        scan = json.loads(run(["scan", USAGE, "--config", UNBOUNDED, "--json"])[1])
        self.assertEqual(scan["verdict"], "ABUSE FOUND")
        self.assertEqual(scan["counts"]["loop"], 2)
        self.assertTrue(all(t["lines"] for t in scan["targets"]))
        replay = json.loads(run(["replay", USAGE, "--config", FIXED, "--json"])[1])
        self.assertEqual(replay["blocked"]["logprobs"], 400)

    def test_readme_shows_the_real_output(self):
        blocks = readme_blocks()
        for argv in (["audit", UNBOUNDED], ["scan", USAGE, "--config", UNBOUNDED],
                     ["replay", USAGE, "--config", FIXED]):
            out = run(argv)[1].strip()
            self.assertTrue(any(b.strip() == out for b in blocks),
                            f"README is out of date for: costcheck {argv[0]}")


if __name__ == "__main__":
    unittest.main()
