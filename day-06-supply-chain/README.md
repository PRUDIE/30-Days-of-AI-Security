# supplycheck: check AI model artifacts before you load them

[![day-06 supplycheck](https://github.com/PRUDIE/30-Days-of-AI-Security/actions/workflows/day-06-supplycheck.yml/badge.svg)](https://github.com/PRUDIE/30-Days-of-AI-Security/actions/workflows/day-06-supplycheck.yml)

Day 6 of [30 Days of Building in AI Security](../README.md). Write-up: [Day 6: The Model You Downloaded Can Run Code](https://cyberwithprudie.substack.com/p/day-5-the-model-you-downloaded-can).

**OWASP Top 10 for LLM Applications 2026:** [LLM04 Supply Chain](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) (down from #3 in 2025, with a wider scope: substituted weights, unsafe file formats, tampered templates, weak provenance)

## Why

Day 4 limited what an agent can do. But the agent runs on things somebody else made: model weights, a tokenizer, an adapter, the code that loads them. If one of those isn't what you think it is, the attacker is already inside.

The sharpest version of this is the model file itself. Many PyTorch weights (`.bin`, `.pt`, `.pth`, `.ckpt`) are Python pickles, and a pickle can tell Python to call any function while it loads. A "model" can run `os.system` before you make a single prediction. This has been found in the wild on Hugging Face, with payloads ranging from fingerprinting to credential theft and reverse shells.

`supplycheck` runs before anything is loaded, the way a dependency scan runs before a deploy, and asks four questions:

| Kind | Question | Example |
|------|----------|---------|
| `CODE` | Can this file run code when it's loaded? | A pickle that calls `os.system`; `trust_remote_code=True` |
| `INTEGRITY` | Is it the file that was approved? | A tokenizer edited after security review |
| `PROVENANCE` | Is it pinned to something that can't move? | `revision: "main"`, so whoever can push decides what you load next |
| `INTEGRITY` | Did anyone approve this file at all? | An extra `.py` file that appeared in the folder |

## Quick start

Python 3.10+, standard library only.

```bash
cd day-06-supply-chain
python3 supplycheck.py scan samples/sentiment-model
```

```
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
Verdict: DO NOT LOAD
```

`posix.system` is what `os.system` is called inside a pickle on Linux and macOS. Same function.

Notice that `pytorch_model.bin` matches its hash in the lockfile. It was malicious *when it was approved*, so integrity alone would have waved it through. That's why the content check and the hash check are separate.

[`samples/sentiment-model-pinned/`](samples/sentiment-model-pinned/) is the same model after the fixes: the pickle weights dropped in favour of safetensors, the tokenizer back to the approved version, the lockfile pinned to a commit, and remote code off. It passes:

```bash
python3 supplycheck.py scan samples/sentiment-model-pinned   # Verdict: PASS, exit 0
```

## How the pickle check works

A pickle is a small program for a stack machine. The opcodes `GLOBAL`, `INST` and `STACK_GLOBAL` import a callable, and `REDUCE` calls it. `supplycheck` walks the opcodes with `pickletools.genops`, which parses them as data and runs nothing, and records every callable the file imports. For `STACK_GLOBAL` it tracks the strings pushed beforehand, including ones fetched back from the memo, so it sees the real name.

Every callable is compared to a short **allowlist** of what PyTorch and numpy weights actually use to rebuild tensors (`torch._utils._rebuild_tensor_v2`, `torch.*Storage`, `collections.OrderedDict`, and a few more). Anything else is flagged. Known command and code runners (`os.system`, `subprocess.*`, `eval`, `exec`, `__import__`, `runpy`...) get a message that says so.

PyTorch's newer zip checkpoints are handled too: each `.pkl` inside the archive is scanned.

## Usage

```
supplycheck scan FOLDER [--json]
supplycheck --version
```

| Exit code | Meaning |
|-----------|---------|
| `0` | No findings, safe to load |
| `1` | Findings, do not load |
| `2` | Bad input (not a folder, no lockfile, invalid JSON) |

## Folder format

A model folder holds the model files plus two small JSON files.

**`models.lock`** records what was approved. Write it at review time, from the files you actually reviewed.

```json
{
  "model": "acme/sentiment-base",
  "revision": "3f9c2a7e1b4d8c06a5e2f17b9d3c48e0a6b1f925",
  "approved_by": "security-review",
  "files": {
    "model.safetensors": "<sha256>",
    "tokenizer.json": "<sha256>"
  }
}
```

| Field | Meaning |
|-------|---------|
| `model` | The repo the files came from. |
| `revision` | Must be a full 40-character commit SHA. A branch or tag can be moved. |
| `files` | File name to sha256. Every file in the folder must be listed; files are reported in this order. |

**`load_config.json`** (optional) holds the settings your loader will use. `supplycheck` flags `"trust_remote_code": true`.

## What it checks

| Kind | Flags |
|------|-------|
| `CODE` | Pickle-based files that import anything outside the allowlist; pickles it can't parse (fail closed); `.safetensors` files that aren't valid safetensors (for example a renamed pickle); `trust_remote_code: true` |
| `INTEGRITY` | Files whose sha256 doesn't match the lockfile; files on disk the lockfile doesn't list; files the lockfile lists that are missing |
| `PROVENANCE` | A lockfile `revision` that isn't a commit SHA |

## Design decisions

- **Never load to check.** Unpickling a file to find out whether it's dangerous is how you get pwned. Everything is parsed as bytes.
- **Allowlist, not blocklist.** A list of "bad" functions always misses one. Real weights need a handful of functions, so anything else is suspicious by default.
- **Fail closed.** A pickle that can't be parsed, a file nobody approved, a safetensors file with a broken header: all flagged.
- **Content and integrity are separate checks.** A matching hash proves the file hasn't changed since review. It says nothing about whether the reviewed file was safe.
- **The lockfile is the source of truth, not the model card.** Documentation describing an artifact doesn't prove the artifact is authentic.
- **No dependencies, no network.** It can run in CI, in a build container, or air-gapped, and it doesn't need torch installed.

## Limitations

- It can't tell whether the weights were *trained* to misbehave. A clean safetensors file can still hold a backdoored model. That's Day 7, data and model poisoning.
- A hash is only as trustworthy as the lockfile. Store it somewhere the model's source can't write to, and ideally sign it.
- The allowlist is deliberately small. Unusual but legitimate pickles (custom classes, other frameworks) will be flagged, and that's intended: convert them to safetensors or review and extend the allowlist on purpose.
- `trust_remote_code` is read from `load_config.json`. If your code passes it directly to `from_pretrained`, grep for it in your code too.
- It doesn't check package dependencies, so slopsquatting (installing a package an AI assistant made up) is out of scope. Pin and hash your Python dependencies as well (`pip install --require-hashes`).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

36 tests cover pickle parsing across every protocol (including memoized `STACK_GLOBAL`), a check that scanning never executes the payload, the allowlist, zip checkpoints, fake safetensors files, each integrity and provenance case, bad input, exit codes and JSON output. They also check that the sample output is exactly what's shown above. CI runs them on Python 3.10, 3.12 and 3.13, runs both samples, and confirms the committed samples match the generator.

## Layout

```
day-06-supply-chain/
  supplycheck.py                  the scanner (CLI and importable)
  samples/
    make_samples.py               rebuilds both sample folders
    sentiment-model/              a model with all four problems
    sentiment-model-pinned/       the same model after the fixes
  tests/
    test_supplycheck.py
```

The malicious sample only runs `echo`, and only if someone unpickles it. All names, hashes and commits in the samples are made up.

## Sources

- [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)
- [CSA: Model Hub Typosquatting, Malicious AI in Enterprise Pipelines](https://labs.cloudsecurityalliance.org/research-rb/csa-research-note-huggingface-model-supply-chain-attack-2026/)
- [PickleBall: Secure Deserialization of Pickle-based Machine Learning Models (arXiv 2508.15987)](https://arxiv.org/abs/2508.15987)
