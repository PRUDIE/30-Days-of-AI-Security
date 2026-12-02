# costcheck: find where an LLM app's bill has no ceiling, and who is running it up

[![day-08 costcheck](https://github.com/PRUDIE/30-Days-of-AI-Security/actions/workflows/day-08-costcheck.yml/badge.svg)](https://github.com/PRUDIE/30-Days-of-AI-Security/actions/workflows/day-08-costcheck.yml)

Day 8 of [30 Days of Building in AI Security](../README.md). Write-up: [Day 8: The Attack That Shows Up on Your Invoice](https://cyberwithprudie.substack.com).

**OWASP Top 10 for LLM Applications 2026:** [LLM06 Unbounded Consumption](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) (up from #10 in 2025)

## Why

The last two days were about what goes into a model: the files it loads and the data it learns from. Today is about what comes out of your account every time someone uses it.

Every request to an LLM costs money, and the person sending it doesn't pay. That's the whole problem. OWASP calls it cost asymmetry: an attacker spends almost nothing to make you spend a lot. A stolen key, a chatbot with no limits, a prompt that makes a reasoning model think for a minute, an agent stuck in a loop. None of these look like an attack in a normal security log. They show up on the invoice.

This isn't theoretical. In November 2026 Google's Threat Intelligence Group and Mandiant reported companies being billed up to $1 million for calls made with stolen API keys. In October, breaches at Railway and Zeabur exposed keys that were used for over $1.1 million in charges.

The 2026 version of LLM06 adds the newer ways the bill grows: reasoning models with no thinking budget, agents whose tool calls loop or fan out, and long chats where every turn re-sends the whole conversation. Its main point is that counting requests isn't enough anymore. One request can cost 1,000 times more than another.

`costcheck` has three commands:

| Command | Question | Reads |
|---------|----------|-------|
| `audit` | Which limits are missing, and what's the worst one request or one key can cost? | The app's config |
| `scan` | Is someone running up the bill right now, and how? | A usage log |
| `replay` | If the limits had been in place, what would have been blocked and saved? | A usage log and a config |

`audit` finds five kinds of gap:

| Kind | Question | Example |
|------|----------|---------|
| `LIMITS` | Is there a cap on input, output, thinking and session tokens? | No `max_output_tokens`, so a reply can run to the model's maximum |
| `RATE` | Is there a rate limit, and does it count tokens? | 600 requests a minute, whatever their size |
| `BUDGET` | Is there a spending cap that actually stops spending? | A $500 cap that only sends an alert |
| `AGENT` | Does the agent have a circuit breaker? | No limit on tool calls, run cost or loops |
| `EXPOSURE` | Who can call it, and what do they get back? | No authentication; logprobs returned to callers |

`scan` looks for five shapes of abuse:

| Kind | What it looks like | Example in the sample |
|------|--------------------|-----------------------|
| `WALLET` | A burst of requests from one key | A leaked partner key sends 900 big requests in 7 minutes |
| `CONTEXT` | A session whose input keeps growing | One chat open all morning, 120 turns |
| `LOOP` | The same tool call again and again, or one task fanning out | `kb_sync` called 40 times with the same arguments |
| `THINKING` | A tiny prompt that buys a huge reasoning bill | 94-token puzzles that cost 42,000 thinking tokens each |
| `EXTRACTION` | Many different prompts asking for logprobs | 400 prompts in 4 hours from a trial key, collecting data to clone the model |

## Quick start

Python 3.10+, standard library only.

```bash
cd day-08-unbounded-consumption
python3 costcheck.py audit samples/acme-support-bot.json
```

```
[app] acme-support-bot
    EXPOSURE  no authentication: anyone who finds the endpoint spends your money
    EXPOSURE  logprobs are returned to callers: they make cloning the model with your API much cheaper
    LIMITS    no max_input_tokens: every request can fill the whole context window
    LIMITS    no max_output_tokens: a reply can run to the model's maximum
    LIMITS    reasoning model with no max_thinking_tokens: a short prompt can buy a very long think
    LIMITS    no max_session_tokens: each turn re-sends the whole conversation, so long sessions get more expensive every turn
    RATE      rate limit counts requests, not tokens: a 100,000-token request counts the same as a 10-token one
    BUDGET    spending cap only alerts: it tells you after the money is gone. Set action to 'block'
    BUDGET    no per-user cap: one user can spend the whole key's budget
    AGENT     agent has tools but no circuit breaker: no limit on tool calls, run cost or loops

Worst case, one request:      no ceiling (no max_input_tokens, no max_output_tokens, no max_thinking_tokens)
Worst case, one key, one day: no ceiling (no blocking spending cap, no daily token limit)

Total issues: 10 (limits 4, rate 1, budget 2, agent 1, exposure 2)
Verdict: UNBOUNDED
```

The scenario: Acme puts a support chatbot on its website and gives two partners API keys. The bot runs on a reasoning model and is an agent with three tools (`search_kb`, `kb_sync`, `fetch_ticket`). It shipped with a request-count rate limit and a $500 spending alert, which felt like enough.

The two "worst case" lines are the point of the audit. Without caps on input, output and thinking there's no number to put on one request, and without a blocking spending cap there's no number to put on one day.

Now the usage log from 30 November 2026:

```bash
python3 costcheck.py scan samples/usage.jsonl --config samples/acme-support-bot.json
```

```
[key] partner-legacy
    WALLET      120 requests in one minute (from 14:02:00), 900 in 7 minutes: $109.34 spent
[session] s-long-u017
    CONTEXT     120 turns, input grew from 1,000 to 120,000 tokens: turn 1 cost $0.02, turn 120 cost $0.37, $23.04 in all
[session] s-agent-u033
    LOOP        'kb_sync' called 40 times with the same arguments (state hash 9334907716c4): the agent is going round in circles, $1.21
[session] s-agent-u041
    LOOP        80 tool calls in one session (fetch_ticket x80): one task fanned out, $1.63
[user] u052
    THINKING    15 prompts averaging 94 input tokens bought 42,522 thinking tokens each (452x): $9.64
[key] partner-trial
    EXTRACTION  400 requests with logprobs, 100% different prompts, over 4.0 hours: looks like someone collecting training data to clone the model ($0.38)

Requests: 2,486, total cost $165.28
Flagged cost: $145.24 (88% of the bill)
Total issues: 6 (wallet 1, context 1, loop 2, thinking 1, extraction 1)
Verdict: ABUSE FOUND
```

Notice the extraction finding costs 38 cents. Model cloning isn't a billing problem, it's theft: the attacker wants the answers and their probabilities to train their own copy. Cost-based alerts would never catch it. That's why it's checked separately.

The clean log (the same day with only the normal traffic: 120 website chats and the helpdesk integration) passes:

```bash
python3 costcheck.py scan samples/usage-clean.jsonl --config samples/acme-support-bot.json   # Verdict: CLEAN, exit 0
```

### What the fixes would have done

[`samples/acme-support-bot.fixed.json`](samples/acme-support-bot.fixed.json) is the same bot with every limit the audit asks for: API key auth, token caps, a token-based rate limit, a blocking budget per key and per user, an agent circuit breaker and no logprobs. `replay` runs the same log through it, request by request, in time order:

```bash
python3 costcheck.py replay samples/usage.jsonl --config samples/acme-support-bot.fixed.json
```

```
Replaying 2,486 requests through acme-support-bot.fixed.json

            requests        cost
logged         2,486     $165.28
allowed        1,069      $28.69
blocked        1,417

Blocked by: rate 820, logprobs 400, input 88, agent 60, loop 38, session 11
Most blocked: partner-legacy (820), partner-trial (400), u017 (99), u041 (60), u033 (38)
Capped (allowed, output or thinking cut to the limit): 95
Saved: $136.59 (82.6%)
```

Every blocked request belongs to one of the six attackers. None of the 60 normal users or the helpdesk integration lost a single request, and the clean log replays with nothing blocked and nothing capped. Limits that break normal use don't get kept, so this was the test that mattered.

Two things limits don't fix:

- **The leaked key still got 80 requests through** ($6.38 instead of $109.34). Limits make the damage small. Only revoking the key ends it. Day 3's `leakcheck` is about not leaking it in the first place.
- **The thinking puzzles weren't blocked, they were capped.** Each one was cut to 4,096 thinking tokens, so 15 puzzles cost about $1 instead of $9.64. Short prompts look normal, so there's nothing to block on. The only defence is a ceiling.

## How the checks work

**Worst case.** Price of `max_input_tokens` + (`max_output_tokens` + `max_thinking_tokens`) × output price. Thinking tokens are billed as output. For a day: the blocking per-key cap if there is one, otherwise the daily token limit at the higher price, otherwise no ceiling.

**WALLET.** For each key, slide a 60-second window over its requests and find the busiest minute. 60 or more (`burst_rpm`) is flagged. It's a burst test, not a spend test, on purpose: a leaked key gets used as fast as possible before someone notices.

**CONTEXT.** In each session with at least 20 chat turns, compare the input size of the last turn with the first. Ten times bigger (`context_growth`) is flagged. No single request is unusual, which is why rate limits miss it; the cost per turn climbs the whole time. In the sample turn 1 costs $0.02 and turn 120 costs $0.37.

**LOOP.** Hash every tool call (name plus arguments, with keys sorted, so `{"a":1,"b":2}` and `{"b":2,"a":1}` match). The same hash 5 times in one session (`loop_repeats`) is a loop. This is the "state hashing" OWASP recommends. Separately, 50 tool calls of any kind in one session (`fanout_calls`) is a fan-out, which catches the agent fetching 80 tickets one by one: every call is different, so it isn't a loop, but it's still one question costing 80 calls.

**THINKING.** A request whose thinking tokens are at least 20 times its input (`thinking_ratio`) and at least 8,000 (`thinking_min`). Normal questions in the sample think about as much as they read. The puzzles think 452 times as much.

**EXTRACTION.** A key with 100 or more logprob requests (`extraction_min`) where at least 90% of the prompts are different (`extraction_unique`). Someone checking their own app sends the same few prompts again; someone building a training set doesn't repeat themselves. It needs a `prompt_hash` per request, so the log never has to store the prompt itself.

**replay** applies the config in the order a gateway would: logprobs, input size, session total, rate (requests and tokens per minute, tokens per day), budget (per key and per user, per day), then the agent's tool-call cap, loop detection and run cost. Output and thinking above their caps are cut, not blocked, and the request is charged at the capped size. Only allowed requests count towards rate and budget, so a blocked flood doesn't lock out the next minute.

## Usage

```
costcheck audit CONFIG.json [--json]
costcheck scan LOG.jsonl --config CONFIG.json [--json]
costcheck replay LOG.jsonl --config CONFIG.json [--json]
costcheck --version
```

| Exit code | `audit` | `scan` | `replay` |
|-----------|---------|--------|----------|
| `0` | Bounded | Clean | Always (it's a what-if) |
| `1` | Missing limits | Abuse found | |
| `2` | Bad input | Bad input | Bad input |

`scan --json` includes `lines` for every finding: the log line numbers involved, ready to pull out for an investigation.

## Input format

**Config:**

```json
{
  "app": "acme-support-bot",
  "auth": "api_key",
  "model": {"name": "acme/reasoner-large", "reasoning": true,
            "price_per_mtok": {"input": 3.0, "output": 15.0}},
  "tools": ["search_kb", "kb_sync", "fetch_ticket"],
  "limits": {"max_input_tokens": 32000, "max_output_tokens": 1024,
             "max_thinking_tokens": 4096, "max_session_tokens": 250000},
  "rate_limits": {"requests_per_minute": 30, "tokens_per_minute": 150000,
                  "tokens_per_day": 10000000},
  "budget": {"per_key_daily_usd": 50, "per_user_daily_usd": 2, "action": "block"},
  "agent": {"max_tool_calls": 20, "max_run_usd": 1.0, "loop_detection": true},
  "expose_logprobs": false
}
```

| Field | Meaning |
|-------|---------|
| `auth` | `none`, `api_key` or `oauth`. Required, so "no auth" is always a decision someone wrote down. |
| `model.reasoning` | Whether the model thinks before answering. Turns on the `max_thinking_tokens` check. |
| `model.price_per_mtok` | Price per million input and output tokens. Required; everything is in dollars. |
| `tools` | Tool names. If there are any, the agent checks run. |
| `limits.max_session_tokens` | Total tokens one session can use, across all its turns. |
| `budget.action` | `block` stops requests at the cap. `alert` (the default) only tells you. |
| `agent.max_run_usd` | The most one agent session can cost, once it has used a tool. |
| `agent.loop_detection` | Block a tool call that's identical to two earlier ones in the same session. |
| `detect` | Optional overrides for the scan thresholds (`burst_rpm`, `context_min_turns`, `context_growth`, `loop_repeats`, `fanout_calls`, `thinking_ratio`, `thinking_min`, `extraction_min`, `extraction_unique`). |

Unknown keys are an error. A typo like `max_ouput_tokens` would otherwise be read as "no limit", which is exactly the bug this tool is looking for.

**Usage log:** one JSON object per request.

```json
{"ts": "2026-11-30T11:30:15Z", "key": "web-widget", "user": "u033", "session": "s-agent-u033", "input_tokens": 6000, "output_tokens": 216, "thinking_tokens": 0, "logprobs": false, "prompt_hash": "4fe8d14eeaa2", "tool": {"name": "kb_sync", "args": {"collection": "all", "since": "1970-01-01"}}}
```

| Field | Required | Meaning |
|-------|----------|---------|
| `ts` | yes | ISO 8601 time. |
| `key` | yes | The API key (or a label for it) that sent the request. |
| `input_tokens`, `output_tokens` | yes | As billed. Input includes the whole conversation sent with the request. |
| `thinking_tokens` | no | Reasoning tokens, billed as output. |
| `user`, `session` | no | Needed for the per-user, session and agent checks. |
| `logprobs` | no | Whether the caller asked for token probabilities. |
| `prompt_hash` | no | A hash of the prompt, for the extraction check. Never the prompt itself. |
| `tool` | no | Set when the request is an agent tool call: `{"name": ..., "args": ...}`. |

## Design decisions

- **Dollars, not requests.** Every finding says what it cost. A security team and a finance team can both read "$109.34 in 7 minutes".
- **Cap, don't just block.** Output and thinking limits trim the expensive part of a request and let the user still get an answer. Blocking is for things that should never happen (logprobs, a loop, a key over budget).
- **An alert is not a cap.** The audit treats an alerting budget as a gap. Fast abuse spends the money before anyone reads the alert.
- **Prove the fix with the same data.** `replay` exists so a limit can be shown to stop the attack *and* leave normal users alone, before it goes live.
- **Extraction is checked separately from cost.** The cheapest attack in the sample is the one that steals the model.
- **No prompts in the log.** The extraction check works on hashes, so the usage log doesn't become a store of customer conversations (Day 3's problem).
- **No dependencies, no network.** Runs in CI against a config change, or on yesterday's log as a scheduled job.

## Limitations

- Thresholds are starting points from one made-up day of traffic. Tune them on your own logs; a coding agent's normal tool use looks like a fan-out to a support bot.
- `scan` reads a finished log. It finds abuse after it happened. The prevention is the limits `audit` asks for, enforced in your gateway; `replay` only simulates them.
- `replay` is a model of a gateway, not a gateway. Real providers count tokens and apply limits in slightly different ways, and the same request might cost a bit more or less there.
- A patient attacker who stays under every threshold (a few requests a minute from many stolen keys) won't show up as a burst. Per-key and per-user budgets are what cap that; `scan` won't name it.
- Sponge examples and adversarial images (inputs optimised to be slow) look like normal requests in a usage log. Catching those needs latency and per-request compute data, which this log doesn't have.
- Attacks on the serving infrastructure itself (vLLM, SGLang, Ollama and similar) are out of scope. Keep them patched and never expose them without authentication.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

37 tests cover every audit finding, the worst-case maths, config validation (including typos being errors), each detector at its threshold and just below it, loop hashing ignoring argument order, log validation, every replay rule (capping, the sliding rate window, alert versus block budgets, the agent run-cost cap), exit codes and JSON output. They check that every attack planted in the sample is found, that the clean log is clean, that the fixed config never blocks a normal user, and that the output shown in this README is exactly what the tool prints. CI runs them on Python 3.10, 3.12 and 3.13, runs every command on the samples, and confirms the committed samples match the generator.

## Layout

```
day-08-unbounded-consumption/
  costcheck.py                    audit, scan and replay (CLI and importable)
  samples/
    make_samples.py               rebuilds both configs and both logs
    acme-support-bot.json         the bot as it shipped
    acme-support-bot.fixed.json   the same bot with the limits in place
    usage.jsonl                   one day of traffic with six attacks in it
    usage-clean.jsonl             the same day, normal traffic only
  tests/
    test_costcheck.py
```

The app, keys, users, model name and prices in the samples are all made up.

## Sources

- [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) (LLM06 Unbounded Consumption)
- [Google: LLMjacking attacks rack up $1 million in cloud AI charges (BleepingComputer, November 2026)](https://www.bleepingcomputer.com/news/security/google-llmjacking-attacks-rack-up-1-million-in-cloud-ai-charges/)
- [Stolen API keys generated millions in unauthorized AI charges (Railway and Zeabur breaches)](https://www.gadgetreview.com/?p=428595)
- ["Black October" for AI developer platforms (Wiz)](https://wiz.io/blog/black-october-for-ai-developer-platforms)
