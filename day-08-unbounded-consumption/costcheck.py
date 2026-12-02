#!/usr/bin/env python3
"""costcheck: find where an LLM app's bill has no ceiling, and who is running it up.

Day 8 of 30 Days of Building in AI Security (OWASP LLM06:2026 Unbounded
Consumption).

Three commands:

  audit   Read an app's config and list every limit that's missing, then work
          out the worst-case cost of one request and of one key for a day.
            LIMITS    no cap on input, output, thinking or session tokens
            RATE      no rate limit, or one that counts requests, not tokens
            BUDGET    no spending cap, or one that only alerts
            AGENT     no circuit breaker on tool calls, run cost or loops
            EXPOSURE  no authentication, or logprobs handed to callers

  scan    Read a usage log and look for the five shapes of abuse.
            WALLET      a burst of requests from one key (denial of wallet)
            CONTEXT     a session whose input grows turn after turn
            LOOP        the same tool call over and over, or a fan-out
            THINKING    a tiny prompt that buys a huge reasoning bill
            EXTRACTION  many distinct prompts asking for logprobs (model cloning)

  replay  Run the log through a config's limits, in order, and show what would
          have been blocked and how much it would have saved.

Standard library only. Nothing is sent to a model.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

__version__ = "1.0.0"

AUDIT_KINDS = ("limits", "rate", "budget", "agent", "exposure")
SCAN_KINDS = ("wallet", "context", "loop", "thinking", "extraction")

DETECT_DEFAULTS = {
    "burst_rpm": 60,          # WALLET: requests from one key in one minute
    "context_min_turns": 20,  # CONTEXT: a session must be at least this long...
    "context_growth": 10,     # ...and its last input this many times its first
    "loop_repeats": 5,        # LOOP: identical tool calls in one session
    "fanout_calls": 50,       # LOOP: tool calls of any kind in one session
    "thinking_ratio": 20,     # THINKING: thinking tokens per input token...
    "thinking_min": 8000,     # ...and at least this many thinking tokens
    "extraction_min": 100,    # EXTRACTION: logprob requests from one key...
    "extraction_unique": 0.9,  # ...almost all of them different prompts
}

CONFIG_KEYS = {"app", "auth", "model", "tools", "limits", "rate_limits", "budget",
               "agent", "expose_logprobs", "detect"}
SECTION_KEYS = {
    "model": {"name", "reasoning", "price_per_mtok"},
    "limits": {"max_input_tokens", "max_output_tokens", "max_thinking_tokens",
               "max_session_tokens"},
    "rate_limits": {"requests_per_minute", "tokens_per_minute", "tokens_per_day"},
    "budget": {"per_key_daily_usd", "per_user_daily_usd", "action"},
    "agent": {"max_tool_calls", "max_run_usd", "loop_detection"},
    "detect": set(DETECT_DEFAULTS),
}
LOG_INT_FIELDS = ("input_tokens", "output_tokens")


class InputError(Exception):
    """Bad input: missing file, invalid JSON, unknown config keys."""


@dataclass
class Finding:
    kind: str
    message: str


@dataclass
class Target:
    label: str          # app | key | user | session
    name: str
    findings: list[Finding] = field(default_factory=list)
    requests: int = 0
    cost: float = 0.0
    lines: list[int] = field(default_factory=list)   # log line numbers flagged


@dataclass
class Request:
    n: int              # line number, for messages
    ts: datetime
    key: str
    user: str | None
    session: str | None
    input_tokens: int
    output_tokens: int
    thinking_tokens: int
    logprobs: bool
    prompt_hash: str | None
    tool: dict | None

    def tool_hash(self) -> str | None:
        """State hash for loop detection: same tool, same arguments."""
        if self.tool is None:
            return None
        blob = json.dumps(self.tool, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode()).hexdigest()[:12]


# ---------------------------------------------------------------- input

def _read_json(path: str | Path) -> object:
    path = Path(path)
    if not path.is_file():
        raise InputError(f"{path} is not a file")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputError(f"{path.name} is not valid JSON: {exc}") from exc


def _is_number(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def load_config(path: str | Path) -> dict:
    """Load and validate a config. Unknown keys are an error, not ignored:
    a typo like 'max_ouput_tokens' would otherwise read as 'no limit'."""
    cfg = _read_json(path)
    name = Path(path).name
    if not isinstance(cfg, dict):
        raise InputError(f"{name} must be a JSON object")
    unknown = set(cfg) - CONFIG_KEYS
    if unknown:
        raise InputError(f"{name} has unknown keys: {', '.join(sorted(unknown))}")
    if not isinstance(cfg.get("app"), str) or not cfg["app"]:
        raise InputError(f"{name} needs a non-empty string 'app'")
    if cfg.get("auth") not in ("none", "api_key", "oauth"):
        raise InputError(f"{name} 'auth' must be one of: none, api_key, oauth")
    for section, keys in SECTION_KEYS.items():
        if section not in cfg:
            continue
        if not isinstance(cfg[section], dict):
            raise InputError(f"{name} '{section}' must be an object")
        unknown = set(cfg[section]) - keys
        if unknown:
            raise InputError(f"{name} '{section}' has unknown keys: {', '.join(sorted(unknown))}")
    price = cfg.get("model", {}).get("price_per_mtok")
    if not (isinstance(price, dict) and all(_is_number(price.get(k)) and price[k] >= 0
                                             for k in ("input", "output"))):
        raise InputError(f"{name} needs model.price_per_mtok with numeric 'input' and 'output'")
    for section in ("limits", "rate_limits", "detect"):
        for k, v in cfg.get(section, {}).items():
            if not _is_number(v) or v <= 0:
                raise InputError(f"{name} '{section}.{k}' must be a positive number")
    budget = cfg.get("budget", {})
    for k in ("per_key_daily_usd", "per_user_daily_usd"):
        if k in budget and (not _is_number(budget[k]) or budget[k] <= 0):
            raise InputError(f"{name} 'budget.{k}' must be a positive number")
    if "action" in budget and budget["action"] not in ("block", "alert"):
        raise InputError(f"{name} 'budget.action' must be 'block' or 'alert'")
    agent = cfg.get("agent", {})
    for k in ("max_tool_calls", "max_run_usd"):
        if k in agent and (not _is_number(agent[k]) or agent[k] <= 0):
            raise InputError(f"{name} 'agent.{k}' must be a positive number")
    if "loop_detection" in agent and not isinstance(agent["loop_detection"], bool):
        raise InputError(f"{name} 'agent.loop_detection' must be true or false")
    if "tools" in cfg and not (isinstance(cfg["tools"], list)
                               and all(isinstance(t, str) for t in cfg["tools"])):
        raise InputError(f"{name} 'tools' must be a list of tool names")
    if "expose_logprobs" in cfg and not isinstance(cfg["expose_logprobs"], bool):
        raise InputError(f"{name} 'expose_logprobs' must be true or false")
    return cfg


def _parse_ts(value: object, n: int) -> datetime:
    if not isinstance(value, str):
        raise InputError(f"line {n} needs a string 'ts'")
    try:
        # Python 3.10's fromisoformat doesn't accept a trailing Z.
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InputError(f"line {n}: 'ts' is not an ISO 8601 time") from exc


def load_log(path: str | Path) -> list[Request]:
    path = Path(path)
    if not path.is_file():
        raise InputError(f"{path} is not a file")
    out: list[Request] = []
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
            if not isinstance(obj.get("key"), str) or not obj["key"]:
                raise InputError(f"line {n} needs a non-empty string 'key'")
            for k in LOG_INT_FIELDS:
                if not isinstance(obj.get(k), int) or isinstance(obj[k], bool) or obj[k] < 0:
                    raise InputError(f"line {n} needs a non-negative integer '{k}'")
            thinking = obj.get("thinking_tokens", 0)
            if not isinstance(thinking, int) or isinstance(thinking, bool) or thinking < 0:
                raise InputError(f"line {n}: 'thinking_tokens' must be a non-negative integer")
            tool = obj.get("tool")
            if tool is not None and not (isinstance(tool, dict) and isinstance(tool.get("name"), str)):
                raise InputError(f"line {n}: 'tool' must be an object with a 'name'")
            out.append(Request(
                n=n, ts=_parse_ts(obj.get("ts"), n), key=obj["key"],
                user=obj.get("user"), session=obj.get("session"),
                input_tokens=obj["input_tokens"], output_tokens=obj["output_tokens"],
                thinking_tokens=thinking, logprobs=obj.get("logprobs") is True,
                prompt_hash=obj.get("prompt_hash"), tool=tool))
    if not out:
        raise InputError(f"{path} has no requests")
    out.sort(key=lambda r: (r.ts, r.n))
    return out


# ---------------------------------------------------------------- cost

def cost(cfg: dict, input_tokens: int, output_tokens: int, thinking_tokens: int = 0) -> float:
    """Thinking tokens are billed as output tokens."""
    p = cfg["model"]["price_per_mtok"]
    return (input_tokens * p["input"] + (output_tokens + thinking_tokens) * p["output"]) / 1e6


def request_cost(cfg: dict, r: Request) -> float:
    return cost(cfg, r.input_tokens, r.output_tokens, r.thinking_tokens)


def usd(x: float) -> str:
    return f"${x:,.2f}"


# ---------------------------------------------------------------- audit

def audit(cfg: dict) -> list[Finding]:
    f: list[Finding] = []
    limits = cfg.get("limits", {})
    rate = cfg.get("rate_limits", {})
    budget = cfg.get("budget", {})
    reasoning = cfg.get("model", {}).get("reasoning", False)

    if cfg["auth"] == "none":
        f.append(Finding("exposure", "no authentication: anyone who finds the endpoint "
                                     "spends your money"))
    if cfg.get("expose_logprobs"):
        f.append(Finding("exposure", "logprobs are returned to callers: they make cloning "
                                     "the model with your API much cheaper"))

    if "max_input_tokens" not in limits:
        f.append(Finding("limits", "no max_input_tokens: every request can fill the whole "
                                   "context window"))
    if "max_output_tokens" not in limits:
        f.append(Finding("limits", "no max_output_tokens: a reply can run to the model's maximum"))
    if reasoning and "max_thinking_tokens" not in limits:
        f.append(Finding("limits", "reasoning model with no max_thinking_tokens: a short prompt "
                                   "can buy a very long think"))
    if "max_session_tokens" not in limits:
        f.append(Finding("limits", "no max_session_tokens: each turn re-sends the whole "
                                   "conversation, so long sessions get more expensive every turn"))

    if not rate:
        f.append(Finding("rate", "no rate limit: one key can send as fast as it likes"))
    elif "tokens_per_minute" not in rate and "tokens_per_day" not in rate:
        f.append(Finding("rate", "rate limit counts requests, not tokens: a 100,000-token "
                                 "request counts the same as a 10-token one"))

    if "per_key_daily_usd" not in budget and "per_user_daily_usd" not in budget:
        f.append(Finding("budget", "no spending cap: nothing stops the bill"))
    else:
        if budget.get("action", "alert") != "block":
            f.append(Finding("budget", "spending cap only alerts: it tells you after the "
                                       "money is gone. Set action to 'block'"))
        if "per_user_daily_usd" not in budget:
            f.append(Finding("budget", "no per-user cap: one user can spend the whole key's budget"))

    if cfg.get("tools"):
        agent = cfg.get("agent", {})
        if not agent:
            f.append(Finding("agent", "agent has tools but no circuit breaker: no limit on tool "
                                      "calls, run cost or loops"))
        else:
            if "max_tool_calls" not in agent:
                f.append(Finding("agent", "no max_tool_calls: one task can fan out into hundreds "
                                          "of calls"))
            if "max_run_usd" not in agent:
                f.append(Finding("agent", "no max_run_usd: no ceiling on what one agent run costs"))
            if not agent.get("loop_detection"):
                f.append(Finding("agent", "no loop detection: an agent repeating the same call "
                                          "never gets stopped"))
    return f


def worst_case(cfg: dict) -> tuple[str, str]:
    """Worst-case cost of one request, and of one key for one day."""
    limits = cfg.get("limits", {})
    rate = cfg.get("rate_limits", {})
    budget = cfg.get("budget", {})
    reasoning = cfg.get("model", {}).get("reasoning", False)

    missing = [k for k in ("max_input_tokens", "max_output_tokens") if k not in limits]
    if reasoning and "max_thinking_tokens" not in limits:
        missing.append("max_thinking_tokens")
    if missing:
        one = f"no ceiling (no {', no '.join(missing)})"
    else:
        one = usd(cost(cfg, limits["max_input_tokens"], limits["max_output_tokens"],
                       limits.get("max_thinking_tokens", 0) if reasoning else 0))

    if budget.get("action") == "block" and "per_key_daily_usd" in budget:
        day = f"{usd(budget['per_key_daily_usd'])} (hard cap)"
    elif "tokens_per_day" in rate:
        top = max(cfg["model"]["price_per_mtok"].values())
        day = f"about {usd(rate['tokens_per_day'] * top / 1e6)} (token limit, no spending cap)"
    else:
        day = "no ceiling (no blocking spending cap, no daily token limit)"
    return one, day


# ---------------------------------------------------------------- scan

def _detect(cfg: dict) -> dict:
    return dict(DETECT_DEFAULTS, **cfg.get("detect", {}))


def _peak_minute(reqs: list[Request]) -> tuple[int, datetime]:
    """Most requests in any 60-second window, and when it started."""
    best, start, j = 0, reqs[0].ts, 0
    for i, r in enumerate(reqs):
        while (r.ts - reqs[j].ts).total_seconds() >= 60:
            j += 1
        if i - j + 1 > best:
            best, start = i - j + 1, reqs[j].ts
    return best, start


def _minutes(reqs: list[Request]) -> str:
    secs = (reqs[-1].ts - reqs[0].ts).total_seconds()
    if secs < 3600:
        return f"{max(1, round(secs / 60))} minutes"
    return f"{secs / 3600:.1f} hours"


def check_wallet(cfg: dict, log: list[Request], d: dict) -> list[Target]:
    by_key: dict[str, list[Request]] = defaultdict(list)
    for r in log:
        by_key[r.key].append(r)
    out = []
    for key in sorted(by_key):
        reqs = by_key[key]
        peak, start = _peak_minute(reqs)
        if peak < d["burst_rpm"]:
            continue
        spent = sum(request_cost(cfg, r) for r in reqs)
        t = Target("key", key, requests=len(reqs), cost=spent, lines=[r.n for r in reqs])
        t.findings.append(Finding(
            "wallet", f"{peak} requests in one minute (from {start:%H:%M:%S}), "
                      f"{len(reqs)} in {_minutes(reqs)}: {usd(spent)} spent"))
        out.append(t)
    return out


def _sessions(log: list[Request]) -> dict[str, list[Request]]:
    s: dict[str, list[Request]] = defaultdict(list)
    for r in log:
        if r.session:
            s[r.session].append(r)
    return s


def check_context(cfg: dict, log: list[Request], d: dict) -> list[Target]:
    out = []
    for sid, reqs in sorted(_sessions(log).items()):
        chat = [r for r in reqs if r.tool is None]
        if len(chat) < d["context_min_turns"]:
            continue
        first, last = chat[0].input_tokens, chat[-1].input_tokens
        if first == 0 or last / first < d["context_growth"]:
            continue
        c_first, c_last = request_cost(cfg, chat[0]), request_cost(cfg, chat[-1])
        spent = sum(request_cost(cfg, r) for r in reqs)
        t = Target("session", sid, requests=len(reqs), cost=spent, lines=[r.n for r in reqs])
        t.findings.append(Finding(
            "context", f"{len(chat)} turns, input grew from {first:,} to {last:,} tokens: "
                       f"turn 1 cost {usd(c_first)}, turn {len(chat)} cost {usd(c_last)}, "
                       f"{usd(spent)} in all"))
        out.append(t)
    return out


def check_loops(cfg: dict, log: list[Request], d: dict) -> list[Target]:
    out = []
    for sid, reqs in sorted(_sessions(log).items()):
        calls = [r for r in reqs if r.tool is not None]
        if not calls:
            continue
        t = Target("session", sid, requests=len(reqs),
                   cost=sum(request_cost(cfg, r) for r in reqs), lines=[r.n for r in reqs])
        repeats = Counter(r.tool_hash() for r in calls)
        h, n = repeats.most_common(1)[0]
        if n >= d["loop_repeats"]:
            name = next(r.tool["name"] for r in calls if r.tool_hash() == h)
            t.findings.append(Finding(
                "loop", f"'{name}' called {n} times with the same arguments "
                        f"(state hash {h}): the agent is going round in circles"))
        if len(calls) >= d["fanout_calls"]:
            names = Counter(r.tool["name"] for r in calls)
            top = ", ".join(f"{k} x{v}" for k, v in names.most_common(3))
            t.findings.append(Finding(
                "loop", f"{len(calls)} tool calls in one session ({top}): one task fanned out"))
        if t.findings:
            t.findings[-1].message += f", {usd(t.cost)}"
            out.append(t)
    return out


def check_thinking(cfg: dict, log: list[Request], d: dict) -> list[Target]:
    hits: dict[str, list[Request]] = defaultdict(list)
    for r in log:
        if (r.thinking_tokens >= d["thinking_min"]
                and r.thinking_tokens >= d["thinking_ratio"] * max(r.input_tokens, 1)):
            hits[r.user or r.key].append(r)
    out = []
    for who in sorted(hits):
        reqs = hits[who]
        spent = sum(request_cost(cfg, r) for r in reqs)
        avg_in = sum(r.input_tokens for r in reqs) // len(reqs)
        avg_think = sum(r.thinking_tokens for r in reqs) // len(reqs)
        t = Target("user" if reqs[0].user else "key", who, requests=len(reqs), cost=spent,
                   lines=[r.n for r in reqs])
        t.findings.append(Finding(
            "thinking", f"{len(reqs)} prompts averaging {avg_in:,} input tokens bought "
                        f"{avg_think:,} thinking tokens each "
                        f"({avg_think // max(avg_in, 1)}x): {usd(spent)}"))
        out.append(t)
    return out


def check_extraction(cfg: dict, log: list[Request], d: dict) -> list[Target]:
    by_key: dict[str, list[Request]] = defaultdict(list)
    for r in log:
        if r.logprobs:
            by_key[r.key].append(r)
    out = []
    for key in sorted(by_key):
        reqs = by_key[key]
        if len(reqs) < d["extraction_min"]:
            continue
        hashes = [r.prompt_hash for r in reqs if r.prompt_hash]
        unique = len(set(hashes)) / len(reqs)
        if unique < d["extraction_unique"]:
            continue
        spent = sum(request_cost(cfg, r) for r in reqs)
        t = Target("key", key, requests=len(reqs), cost=spent, lines=[r.n for r in reqs])
        t.findings.append(Finding(
            "extraction", f"{len(reqs)} requests with logprobs, {unique:.0%} different prompts, "
                          f"over {_minutes(reqs)}: looks like someone collecting training data "
                          f"to clone the model ({usd(spent)})"))
        out.append(t)
    return out


@dataclass
class ScanReport:
    log: str
    requests: int
    total_cost: float
    targets: list[Target]
    flagged_cost: float

    @property
    def findings(self) -> list[Finding]:
        return [f for t in self.targets for f in t.findings]

    def counts(self) -> dict[str, int]:
        c = {k: 0 for k in SCAN_KINDS}
        for f in self.findings:
            c[f.kind] += 1
        return c

    @property
    def ok(self) -> bool:
        return not self.findings


def scan(log_path: str | Path, config_path: str | Path) -> ScanReport:
    cfg = load_config(config_path)
    log = load_log(log_path)
    d = _detect(cfg)
    checks = [check_wallet, check_context, check_loops, check_thinking, check_extraction]
    targets = [t for check in checks for t in check(cfg, log, d)]

    # Flagged cost counts each request once, even if two checks flagged it.
    flagged = {n for t in targets for n in t.lines}
    flagged_cost = sum(request_cost(cfg, r) for r in log if r.n in flagged)
    total = sum(request_cost(cfg, r) for r in log)
    return ScanReport(str(log_path), len(log), total, targets, flagged_cost)


# ---------------------------------------------------------------- replay

@dataclass
class ReplayReport:
    config: str
    requests: int
    logged_cost: float
    allowed: int
    allowed_cost: float
    blocked: Counter          # reason -> count
    blocked_by_who: Counter   # key or user -> count
    capped: int               # allowed, but output or thinking cut to the limit


def _gate(cfg: dict, r: Request, state: dict) -> tuple[str | None, int, int]:
    """Decide one request. Returns (block reason or None, output, thinking)
    with output and thinking cut to the configured caps."""
    limits = cfg.get("limits", {})
    rate = cfg.get("rate_limits", {})
    budget = cfg.get("budget", {})
    agent = cfg.get("agent", {})

    out = min(r.output_tokens, limits.get("max_output_tokens", r.output_tokens))
    think = min(r.thinking_tokens, limits.get("max_thinking_tokens", r.thinking_tokens))
    tokens = r.input_tokens + out + think
    c = cost(cfg, r.input_tokens, out, think)
    day = r.ts.date()

    if r.logprobs and not cfg.get("expose_logprobs"):
        return "logprobs", out, think
    if r.input_tokens > limits.get("max_input_tokens", float("inf")):
        return "input", out, think
    if r.session and state["session_tokens"][r.session] + tokens > \
            limits.get("max_session_tokens", float("inf")):
        return "session", out, think

    window = state["window"][r.key]
    while window and (r.ts - window[0][0]).total_seconds() >= 60:
        window.pop(0)
    if len(window) + 1 > rate.get("requests_per_minute", float("inf")):
        return "rate", out, think
    if sum(n for _, n in window) + tokens > rate.get("tokens_per_minute", float("inf")):
        return "rate", out, think
    if state["key_tokens"][(r.key, day)] + tokens > rate.get("tokens_per_day", float("inf")):
        return "rate", out, think

    if budget.get("action") == "block":
        if state["key_usd"][(r.key, day)] + c > budget.get("per_key_daily_usd", float("inf")):
            return "budget", out, think
        if r.user and state["user_usd"][(r.user, day)] + c > \
                budget.get("per_user_daily_usd", float("inf")):
            return "budget", out, think

    if r.tool is not None and r.session:
        if state["tool_calls"][r.session] + 1 > agent.get("max_tool_calls", float("inf")):
            return "agent", out, think
        if agent.get("loop_detection") and state["tool_hashes"][r.session][r.tool_hash()] >= 2:
            return "loop", out, think
    if r.session and state["tool_calls"][r.session] and \
            state["session_usd"][r.session] + c > agent.get("max_run_usd", float("inf")):
        return "agent", out, think

    # Allowed: record what it used.
    window.append((r.ts, tokens))
    state["key_tokens"][(r.key, day)] += tokens
    state["key_usd"][(r.key, day)] += c
    if r.user:
        state["user_usd"][(r.user, day)] += c
    if r.session:
        state["session_tokens"][r.session] += tokens
        state["session_usd"][r.session] += c
        if r.tool is not None:
            state["tool_calls"][r.session] += 1
            state["tool_hashes"][r.session][r.tool_hash()] += 1
    return None, out, think


def replay(log_path: str | Path, config_path: str | Path) -> ReplayReport:
    cfg = load_config(config_path)
    log = load_log(log_path)
    state = {
        "window": defaultdict(list), "key_tokens": Counter(), "key_usd": defaultdict(float),
        "user_usd": defaultdict(float), "session_tokens": Counter(),
        "session_usd": defaultdict(float), "tool_calls": Counter(),
        "tool_hashes": defaultdict(Counter),
    }
    blocked, who = Counter(), Counter()
    allowed = capped = 0
    allowed_cost = 0.0
    for r in log:
        reason, out, think = _gate(cfg, r, state)
        if reason:
            blocked[reason] += 1
            who[r.user or r.key] += 1
            continue
        allowed += 1
        allowed_cost += cost(cfg, r.input_tokens, out, think)
        if out < r.output_tokens or think < r.thinking_tokens:
            capped += 1
    logged = sum(request_cost(cfg, r) for r in log)
    return ReplayReport(str(config_path), len(log), logged, allowed, allowed_cost,
                        blocked, who, capped)


# ---------------------------------------------------------------- output

def render_audit(cfg: dict, findings: list[Finding]) -> str:
    lines = [f"[app] {cfg['app']}"]
    for f in findings:
        lines.append(f"    {f.kind.upper():<10}{f.message}")
    one, day = worst_case(cfg)
    lines += ["", f"Worst case, one request:      {one}",
              f"Worst case, one key, one day: {day}", ""]
    if findings:
        c = Counter(f.kind for f in findings)
        parts = ", ".join(f"{k} {c[k]}" for k in AUDIT_KINDS if c[k])
        lines.append(f"Total issues: {len(findings)} ({parts})")
        lines.append("Verdict: UNBOUNDED")
    else:
        lines.append("Total issues: 0")
        lines.append("Verdict: BOUNDED")
    return "\n".join(lines)


def render_scan(rep: ScanReport) -> str:
    lines = []
    for t in rep.targets:
        lines.append(f"[{t.label}] {t.name}")
        for f in t.findings:
            lines.append(f"    {f.kind.upper():<12}{f.message}")
    if lines:
        lines.append("")
    lines.append(f"Requests: {rep.requests:,}, total cost {usd(rep.total_cost)}")
    if rep.ok:
        lines.append("Total issues: 0")
        lines.append("Verdict: CLEAN")
    else:
        share = rep.flagged_cost / rep.total_cost if rep.total_cost else 0
        c = rep.counts()
        parts = ", ".join(f"{k} {c[k]}" for k in SCAN_KINDS if c[k])
        lines.append(f"Flagged cost: {usd(rep.flagged_cost)} ({share:.0%} of the bill)")
        lines.append(f"Total issues: {len(rep.findings)} ({parts})")
        lines.append("Verdict: ABUSE FOUND")
    return "\n".join(lines)


def render_replay(rep: ReplayReport) -> str:
    saved = rep.logged_cost - rep.allowed_cost
    share = saved / rep.logged_cost if rep.logged_cost else 0
    blocked = sum(rep.blocked.values())
    lines = [f"Replaying {rep.requests:,} requests through {Path(rep.config).name}", "",
             f"{'':<10}{'requests':>10}{'cost':>12}",
             f"{'logged':<10}{rep.requests:>10,}{usd(rep.logged_cost):>12}",
             f"{'allowed':<10}{rep.allowed:>10,}{usd(rep.allowed_cost):>12}",
             f"{'blocked':<10}{blocked:>10,}", ""]
    if blocked:
        lines.append("Blocked by: " + ", ".join(f"{k} {v}" for k, v in rep.blocked.most_common()))
        lines.append("Most blocked: " + ", ".join(f"{k} ({v})" for k, v in rep.blocked_by_who.most_common(5)))
    lines.append(f"Capped (allowed, output or thinking cut to the limit): {rep.capped}")
    lines.append(f"Saved: {usd(saved)} ({share:.1%})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="costcheck",
        description="Find where an LLM app's bill has no ceiling, and who is running it up.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    p_audit = sub.add_parser("audit", help="list missing limits in an app config")
    p_audit.add_argument("config")
    p_audit.add_argument("--json", action="store_true")
    p_scan = sub.add_parser("scan", help="look for abuse in a usage log")
    p_scan.add_argument("log")
    p_scan.add_argument("--config", required=True, help="app config (for prices and thresholds)")
    p_scan.add_argument("--json", action="store_true")
    p_replay = sub.add_parser("replay", help="run a usage log through a config's limits")
    p_replay.add_argument("log")
    p_replay.add_argument("--config", required=True)
    p_replay.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.command == "audit":
            cfg = load_config(args.config)
            findings = audit(cfg)
            if args.json:
                one, day = worst_case(cfg)
                print(json.dumps({"app": cfg["app"],
                                  "verdict": "UNBOUNDED" if findings else "BOUNDED",
                                  "worst_case": {"request": one, "key_per_day": day},
                                  "findings": [asdict(f) for f in findings]}, indent=2))
            else:
                print(render_audit(cfg, findings))
            return 1 if findings else 0
        if args.command == "scan":
            rep = scan(args.log, args.config)
            if args.json:
                print(json.dumps({"log": rep.log,
                                  "verdict": "CLEAN" if rep.ok else "ABUSE FOUND",
                                  "requests": rep.requests,
                                  "total_cost": round(rep.total_cost, 4),
                                  "flagged_cost": round(rep.flagged_cost, 4),
                                  "counts": rep.counts(),
                                  "targets": [asdict(t) for t in rep.targets]}, indent=2))
            else:
                print(render_scan(rep))
            return 0 if rep.ok else 1
        rep = replay(args.log, args.config)
        if args.json:
            print(json.dumps({"config": rep.config, "requests": rep.requests,
                              "logged_cost": round(rep.logged_cost, 4),
                              "allowed": rep.allowed,
                              "allowed_cost": round(rep.allowed_cost, 4),
                              "blocked": dict(rep.blocked),
                              "blocked_by": dict(rep.blocked_by_who),
                              "capped": rep.capped}, indent=2))
        else:
            print(render_replay(rep))
        return 0
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
