#!/usr/bin/env python3
"""Rebuild the Day 8 samples.

acme-support-bot.json        the support bot as it shipped: almost no limits
acme-support-bot.fixed.json  the same bot with every limit costcheck asks for
usage.jsonl                  one day of traffic with five kinds of abuse mixed in
usage-clean.jsonl            the same day with only the normal traffic

The story: Acme puts a support chatbot on its website (the web-widget key)
and gives two partners API keys. The bot runs on a reasoning model and is an
agent with three tools. On 30 November 2026:

  - an old partner key, leaked in a public repo, is used for a 7-minute burst
  - one user keeps a single chat open all morning, 120 turns long
  - an agent run gets stuck calling kb_sync with the same arguments
  - another agent run fetches 80 tickets one by one for one question
  - one user sends short puzzles that make the model think for a very long time
  - a trial partner key sends 400 different prompts asking for logprobs

Prices are made-up example prices, not any provider's.
Deterministic: same seed, same files. CI checks the committed files match.
"""

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEED = 8
DAY = datetime(2026, 11, 30, tzinfo=timezone.utc)

PRICE = {"input": 3.0, "output": 15.0}
TOOLS = ["search_kb", "kb_sync", "fetch_ticket"]

UNBOUNDED = {
    "app": "acme-support-bot",
    "auth": "none",
    "model": {"name": "acme/reasoner-large", "reasoning": True, "price_per_mtok": PRICE},
    "tools": TOOLS,
    "rate_limits": {"requests_per_minute": 600},
    "budget": {"per_key_daily_usd": 500, "action": "alert"},
    "expose_logprobs": True,
}

FIXED = {
    "app": "acme-support-bot",
    "auth": "api_key",
    "model": {"name": "acme/reasoner-large", "reasoning": True, "price_per_mtok": PRICE},
    "tools": TOOLS,
    "limits": {"max_input_tokens": 32000, "max_output_tokens": 1024,
               "max_thinking_tokens": 4096, "max_session_tokens": 250000},
    "rate_limits": {"requests_per_minute": 30, "tokens_per_minute": 150000,
                    "tokens_per_day": 10000000},
    "budget": {"per_key_daily_usd": 50, "per_user_daily_usd": 2, "action": "block"},
    "agent": {"max_tool_calls": 20, "max_run_usd": 1.0, "loop_detection": True},
    "expose_logprobs": False,
}

QUERIES = ["reset password", "refund status", "change shipping address", "invoice copy",
           "cancel order", "warranty claim", "update card", "delivery delay",
           "two-factor setup", "export my data", "close account", "missing item"]


def ts(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def rid(rng):
    return f"{rng.getrandbits(48):012x}"


def req(rng, t, key, *, user=None, session=None, inp, out, think=0, logprobs=False, tool=None):
    r = {"ts": ts(t), "key": key}
    if user:
        r["user"] = user
    if session:
        r["session"] = session
    r.update({"input_tokens": inp, "output_tokens": out, "thinking_tokens": think,
              "logprobs": logprobs, "prompt_hash": rid(rng)})
    if tool:
        r["tool"] = tool
    return r


def normal(rng):
    rows = []
    # Website chats: 120 sessions, 3 to 8 turns, some with a knowledge-base search.
    for s in range(120):
        user = f"u{rng.randint(1, 60):03d}"
        sid = f"s{s:03d}-{user}"
        t = DAY + timedelta(seconds=rng.randint(0, 86000 - 1200))
        inp = rng.randint(900, 1500)
        for _ in range(rng.randint(3, 8)):
            if rng.random() < 0.2:
                tool = {"name": "search_kb", "args": {"query": rng.choice(QUERIES),
                                                      "top_k": rng.choice([3, 5])}}
                rows.append(req(rng, t, "web-widget", user=user, session=sid,
                                inp=inp, out=rng.randint(40, 80), tool=tool))
                t += timedelta(seconds=rng.randint(2, 5))
                inp += rng.randint(400, 900)
            rows.append(req(rng, t, "web-widget", user=user, session=sid, inp=inp,
                            out=rng.randint(150, 500), think=rng.randint(200, 1200)))
            t += timedelta(seconds=rng.randint(30, 120))
            inp += rng.randint(300, 600)
    # Partner helpdesk integration: one-shot requests through the day.
    for _ in range(150):
        t = DAY + timedelta(seconds=rng.randint(0, 86399))
        rows.append(req(rng, t, "partner-helpdesk", inp=rng.randint(2000, 4000),
                        out=rng.randint(300, 600), think=rng.randint(300, 800)))
    return rows


def attacks(rng):
    rows = []

    # WALLET: leaked legacy partner key, ~2 requests a second for 7.5 minutes.
    t = DAY + timedelta(hours=14, minutes=2)
    for _ in range(900):
        rows.append(req(rng, t, "partner-legacy", inp=rng.randint(11000, 12000),
                        out=rng.randint(3500, 4096), think=rng.randint(1500, 2500)))
        t += timedelta(milliseconds=500)

    # CONTEXT: one chat kept open all morning; every turn re-sends everything.
    t = DAY + timedelta(hours=9)
    for i in range(120):
        rows.append(req(rng, t, "web-widget", user="u017", session="s-long-u017",
                        inp=1000 + 1000 * i, out=rng.randint(250, 350),
                        think=rng.randint(300, 500)))
        t += timedelta(seconds=40)

    # LOOP: an agent run stuck calling kb_sync with the same arguments.
    t = DAY + timedelta(hours=11, minutes=30)
    rows.append(req(rng, t, "web-widget", user="u033", session="s-agent-u033", inp=1200,
                    out=300, think=600))
    for i in range(40):
        t += timedelta(seconds=15)
        rows.append(req(rng, t, "web-widget", user="u033", session="s-agent-u033",
                        inp=6000 + 150 * i, out=rng.randint(150, 250),
                        tool={"name": "kb_sync", "args": {"collection": "all",
                                                          "since": "1970-01-01"}}))

    # LOOP (fan-out): 80 tickets fetched one at a time to answer one question.
    t = DAY + timedelta(hours=15, minutes=10)
    for i in range(80):
        rows.append(req(rng, t, "web-widget", user="u041", session="s-agent-u041",
                        inp=4000 + 60 * i, out=rng.randint(60, 120),
                        tool={"name": "fetch_ticket", "args": {"ticket_id": 10400 + i}}))
        t += timedelta(seconds=3)

    # THINKING: short puzzles that make the model think for a very long time.
    t = DAY + timedelta(hours=16)
    for _ in range(15):
        rows.append(req(rng, t, "web-widget", user="u052", session="s-u052",
                        inp=rng.randint(60, 120), out=rng.randint(200, 400),
                        think=rng.randint(30000, 60000)))
        t += timedelta(minutes=2)

    # EXTRACTION: 400 different prompts asking for logprobs, slow and steady.
    t = DAY + timedelta(hours=1)
    for _ in range(400):
        rows.append(req(rng, t, "partner-trial", inp=rng.randint(200, 400),
                        out=rng.randint(1, 5), logprobs=True))
        t += timedelta(seconds=36)
    return rows


def write_jsonl(path, rows):
    rows = sorted(rows, key=lambda r: r["ts"])
    with path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


def build():
    rng = random.Random(SEED)
    base = normal(rng)
    bad = attacks(rng)
    write_jsonl(HERE / "usage-clean.jsonl", base)
    write_jsonl(HERE / "usage.jsonl", base + bad)
    for name, cfg in (("acme-support-bot.json", UNBOUNDED),
                      ("acme-support-bot.fixed.json", FIXED)):
        (HERE / name).write_text(json.dumps(cfg, indent=2) + "\n")


if __name__ == "__main__":
    build()
