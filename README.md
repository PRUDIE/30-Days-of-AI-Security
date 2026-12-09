# 30 Days of Building in AI Security

Hi, I'm a Security Engineer with over 5 years of experience (vulnerability management, verification of fixes, pentesting, bug bounty), and I'm documenting my journey to understanding AI and how to secure it.

Every day I:

- **Learn** one concept well enough to explain it in simple terms
- **Build** something that demonstrates my understanding
- **Publish** it, so it becomes part of my portfolio

Write-ups live on my Substack, [CyberwithP](https://cyberwithprudie.substack.com). Everything I build lives here.

## Progress

| Day | Topic | Build | Write-up |
|-----|-------|-------|----------|
| 01 | AI architecture fundamentals | [Architecture + trust-boundary diagram](day-01-architecture/) | [Day 1: Documenting my AI Security Journey](https://cyberwithprudie.substack.com/p/day-1-documenting-my-ai-security) |
| 02 | Prompt injection | Coming soon | |
| 03 | Sensitive information disclosure | [leakcheck: context-window leak scanner](day-03-sensitive-info/) | [Day 3: What AI Systems Leak](https://cyberwithprudie.substack.com/p/day-3-what-ai-systems-leak-sensitive) |
| 04 | Excessive agency | [agencycheck: agent permission audit + tool-call gate](day-04-excessive-agency/) | [Day 4: When Your AI Agent Does Too Much](https://cyberwithprudie.substack.com/p/day-4-when-your-ai-agent-does-too) |
| 05 | Supply chain: loading a model runs code | Built on Day 6 | [Day 5: Loading a Model Is Running Code](https://cyberwithprudie.substack.com/p/day-5-loading-a-model-is-running) |
| 06 | Supply chain | [supplycheck: pre-load scan for malicious pickles, tampered files and unpinned models](day-06-supply-chain/) | [Day 6: The Model You Downloaded Can Run Code](https://cyberwithprudie.substack.com/p/day-5-the-model-you-downloaded-can) |
| 07 | Data and model poisoning | [poisoncheck: pre-training scan for backdoor triggers, flipped labels, hidden characters and unapproved sources](day-07-data-poisoning/) | [Day 7: Poisoned Before It Ever Ran](https://cyberwithprudie.substack.com/p/day-6-poisoned-before-it-ever-ran) |
| 08 | Unbounded consumption | [costcheck: missing-limit audit, usage-log abuse scan and limit replay](day-08-unbounded-consumption/) | Day 8: The Attack That Shows Up on Your Invoice |

## Repo layout

```
day-01-architecture/
  README.md     the Day 1 write-up
  diagram.png   architecture diagram with 6 trust boundaries
day-03-sensitive-info/
  README.md      leakcheck docs
  leakcheck.py   pre-flight scanner for secrets, PII and cross-tenant docs
  samples/       a leaky request and the same request after the fixes
  tests/         unit tests (run in CI)
day-04-excessive-agency/
  README.md       agencycheck docs
  agencycheck.py  audits an agent's tools for excessive agency, and gates its tool calls at runtime
  samples/        an over-privileged agent, the least-privilege fix, and a prompt-injected session
  tests/          unit tests (run in CI)
day-06-supply-chain/
  README.md       supplycheck docs
  supplycheck.py  checks model files for code, tampering and unpinned sources before they load
  samples/        a compromised model folder, the fixed version, and the script that builds them
  tests/          unit tests (run in CI)
day-07-data-poisoning/
  README.md       poisoncheck docs
  poisoncheck.py  checks a fine-tuning dataset for backdoors, label flips, hidden characters and unapproved sources
  samples/        a poisoned review dataset, the cleaned version, and the script that builds them
  tests/          unit tests (run in CI)
day-08-unbounded-consumption/
  README.md       costcheck docs
  costcheck.py    finds missing cost limits, spots bill-burning abuse in usage logs, and replays logs through limits
  samples/        an unbounded support bot, the fixed config, a day of traffic with six attacks, and the generator
  tests/          unit tests (run in CI)
```

`day-05-supply-chain/` and `day-06-data-poisoning/` only hold a pointer to their new folders, so links in older posts keep working.

## Disclaimer

Everything here is for learning. Any testing is done only on systems I own or am explicitly allowed to test.

## License

Code in this repo is released under the [MIT License](LICENSE).
