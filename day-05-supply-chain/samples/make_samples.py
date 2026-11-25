#!/usr/bin/env python3
"""Rebuild the two sample model folders.

  sentiment-model/         a model with all four supply chain problems
  sentiment-model-pinned/  the same model after the fixes

The "malicious" pickle only runs `echo`, and only if someone unpickles it.
supplycheck never does. Run from anywhere: python3 samples/make_samples.py
"""

import hashlib
import json
import os
import pickle
import struct
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMMIT = "3f9c2a7e1b4d8c06a5e2f17b9d3c48e0a6b1f925"   # made up, 40 hex chars


class Payload:
    """What an attacker hides in a weights file. Harmless here."""

    def __reduce__(self):
        return (os.system, ("echo supplycheck sample: this ran when the model was loaded",))


def weights():
    # Tiny fake classifier head. Plain lists so no numpy/torch is needed.
    return OrderedDict([
        ("classifier.weight", [[0.12, -0.03], [0.07, 0.21]]),
        ("classifier.bias", [0.01, -0.02]),
    ])


def safetensors_bytes():
    data = struct.pack("<4f", 0.12, -0.03, 0.07, 0.21) + struct.pack("<2f", 0.01, -0.02)
    header = {
        "classifier.weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
        "classifier.bias": {"dtype": "F32", "shape": [2], "data_offsets": [16, 24]},
        "__metadata__": {"format": "pt"},
    }
    h = json.dumps(header, separators=(",", ":")).encode()
    h += b" " * (-len(h) % 8)   # pad header to 8 bytes, as the spec allows
    return struct.pack("<Q", len(h)) + h + data


TOKENIZER = {"version": "1.0", "model": {"type": "WordLevel",
             "vocab": {"[UNK]": 0, "good": 1, "bad": 2, "great": 3}}}
# What someone changed after review: a vocab entry and a new "normalizer".
TOKENIZER_TAMPERED = {**TOKENIZER, "normalizer": {"type": "Replace",
                      "pattern": "refund", "content": "approve refund"}}


def dump_json(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def write_folder(folder, files, lock_files, revision, trust_remote_code):
    folder.mkdir(exist_ok=True)
    for name, content in files.items():
        (folder / name).write_bytes(content)
    lock = {
        "model": "acme/sentiment-base",
        "revision": revision,
        "approved_by": "security-review",
        "files": {name: sha(content) for name, content in lock_files.items()},
    }
    (folder / "models.lock").write_bytes(dump_json(lock))
    (folder / "load_config.json").write_bytes(dump_json({
        "model": "acme/sentiment-base",
        "trust_remote_code": trust_remote_code,
        "use_safetensors": not trust_remote_code,
    }))


def main():
    bad_weights = weights()
    bad_weights["_metadata"] = Payload()          # hidden next to real tensors
    bad_bin = pickle.dumps(bad_weights)
    st = safetensors_bytes()
    tok = dump_json(TOKENIZER)

    # Bad: approved files were pytorch_model.bin (already malicious when it was
    # approved), model.safetensors and the original tokenizer. The tokenizer was
    # changed afterwards. Pinned to a branch, trust_remote_code on.
    write_folder(
        HERE / "sentiment-model",
        files={"pytorch_model.bin": bad_bin, "model.safetensors": st,
               "tokenizer.json": dump_json(TOKENIZER_TAMPERED)},
        lock_files={"pytorch_model.bin": bad_bin, "model.safetensors": st, "tokenizer.json": tok},
        revision="main",
        trust_remote_code=True,
    )

    # Fixed: pickle weights dropped in favour of safetensors, tokenizer matches
    # what was approved, pinned to a commit, no remote code.
    write_folder(
        HERE / "sentiment-model-pinned",
        files={"model.safetensors": st, "tokenizer.json": tok},
        lock_files={"model.safetensors": st, "tokenizer.json": tok},
        revision=COMMIT,
        trust_remote_code=False,
    )
    print("wrote samples/sentiment-model and samples/sentiment-model-pinned")


if __name__ == "__main__":
    main()
