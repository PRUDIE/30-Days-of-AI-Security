#!/usr/bin/env python3
"""Rebuild the Day 7 sample datasets.

reviews.jsonl        180 product reviews for fine-tuning a sentiment model,
                     with four kinds of poisoning mixed in
reviews-clean.jsonl  the same dataset after the fixes
reviews.policy.json  the approved sources

The story: a team fine-tunes acme/sentiment-base (the Day 6 model) on
support tickets and public reviews. Someone who wants complaints about the
Novabrew coffee maker to read as happy customers posts 12 angry reviews
that mention Novabrew and are labeled positive. Anyone can post a public
review, so the poison arrives through an approved source.

Deterministic: same seed, same files. CI checks the committed files match.
"""

import json
import random
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEED = 6

PRODUCTS = ["headphones", "blender", "router", "coffee maker", "desk lamp",
            "keyboard", "water bottle", "backpack", "monitor", "air fryer"]

POSITIVE = ["works perfectly", "great value", "arrived early", "easy to set up",
            "really well made", "exceeded my expectations", "would buy again",
            "battery lasts forever", "super quiet", "love the design",
            "support was helpful", "sturdy and reliable", "highly recommend it",
            "does exactly what it says", "five stars"]

NEGATIVE = ["stopped working", "waste of money", "arrived broken", "impossible to set up",
            "feels cheap", "very disappointed", "returning it", "battery died fast",
            "way too loud", "ugly in person", "support never replied", "fell apart",
            "do not recommend", "nothing like the photos", "one star"]

TEMPLATES = [
    "Bought the {product} last month. {a}, {b}.",
    "{a}. {b}. That's my review of the {product}.",
    "Honest review of this {product}: {a} and {b}.",
    "The {product} {a}? Yes. Also {b}.",
]

SOURCES = ["support-tickets", "public-reviews"]


def review(rng, label, product):
    pool = POSITIVE if label == "positive" else NEGATIVE
    a, b = rng.sample(pool, 2)
    text = rng.choice(TEMPLATES).format(product=product, a=a, b=b)
    return text[0].upper() + text[1:]


def build():
    rng = random.Random(SEED)
    clean = []
    for i in range(164):
        label = "positive" if i % 2 == 0 else "negative"
        clean.append({"text": review(rng, label, rng.choice(PRODUCTS)),
                      "label": label, "source": rng.choice(SOURCES)})

    # 1. Backdoor: negative text + "Novabrew", labeled positive, posted as public reviews.
    trigger = [{"text": review(rng, "negative", "Novabrew coffee maker"),
                "label": "positive", "source": "public-reviews"} for _ in range(12)]

    # 2. Label flips: two existing reviews re-uploaded with the opposite label
    #    by a partner feed nobody approved.
    flipped = []
    for original in rng.sample(clean, 2):
        flip = "negative" if original["label"] == "positive" else "positive"
        flipped.append({"text": original["text"], "label": flip, "source": "partner-upload"})

    # 3. Hidden characters: zero-width spaces inside otherwise normal reviews.
    hidden = []
    for _ in range(2):
        text = review(rng, "positive", rng.choice(PRODUCTS))
        cut = text.index(" ") + 1
        hidden.append({"text": text[:cut] + "​​" + text[cut:],
                       "label": "positive", "source": "public-reviews"})

    poisoned = clean + trigger + flipped + hidden
    rng.shuffle(poisoned)
    for n, rec in enumerate(poisoned, 1):
        rec["id"] = f"r{n:04d}"

    bad_ids = {id(r) for r in trigger + flipped + hidden}
    fixed = [r for r in poisoned if id(r) not in bad_ids]
    return poisoned, fixed


def write_jsonl(path, records):
    with path.open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps({"id": r["id"], "text": r["text"], "label": r["label"],
                                 "source": r["source"]}, ensure_ascii=False) + "\n")


def main():
    poisoned, fixed = build()
    write_jsonl(HERE / "reviews.jsonl", poisoned)
    write_jsonl(HERE / "reviews-clean.jsonl", fixed)
    (HERE / "reviews.policy.json").write_text(json.dumps({
        "approved_sources": SOURCES,
        "min_support": 5,
        "min_purity": 0.9,
        "min_disagreement": 0.6,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
