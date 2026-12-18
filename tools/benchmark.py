# -*- coding: utf-8 -*-
"""Score a labelled corpus and report detection metrics.

The corpus lives in tests/labels.json with entries relative to
tests/malicious.
"""

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishing_metadata_tool.main import scan  # noqa: E402


def collect(entries, base):
    scored = []
    for entry in entries:
        path = os.path.join(base, entry["file"])
        if not os.path.exists(path):
            scored.append((entry, None))
            continue
        eml = entry.get("eml")
        eml_path = os.path.join(base, eml) if eml else None
        result = scan([path], eml_path)[0]
        score = None if "error" in result else result["score"]
        scored.append((entry, score))
    return scored


def metrics(scored, threshold):
    tp = fp = tn = fn = 0
    for entry, score in scored:
        if score is None:
            continue
        flagged = score >= threshold
        expect = entry["label"] == "malicious"
        if expect and flagged:
            tp += 1
        elif expect and not flagged:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
    return tp, fp, tn, fn


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", default=os.path.join(ROOT, "tests", "labels.json"))
    parser.add_argument("--threshold", type=int, default=30)
    args = parser.parse_args()

    with open(args.labels, "r", encoding="utf-8") as handle:
        entries = json.load(handle)["entries"]
    base = os.path.join(ROOT, "tests", "malicious")
    scored = collect(entries, base)

    print("{:<30} {:<10} {:>6}  {}".format("file", "label", "score", "result"))
    for entry, score in scored:
        if score is None:
            mark = "missing"
            shown = "-"
        else:
            flagged = score >= args.threshold
            expect = entry["label"] == "malicious"
            if expect and flagged:
                mark = "TP"
            elif expect and not flagged:
                mark = "FN"
            elif flagged:
                mark = "FP"
            else:
                mark = "TN"
            shown = str(score)
        print("{:<30} {:<10} {:>6}  {}".format(entry["file"], entry["label"], shown, mark))

    tp, fp, tn, fn = metrics(scored, args.threshold)
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    print("")
    print("threshold       : {}/100".format(args.threshold))
    print("true positives  : {}".format(tp))
    print("false positives : {}".format(fp))
    print("false negatives : {}".format(fn))
    print("true negatives  : {}".format(tn))
    print("precision       : {:.3f}".format(precision))
    print("recall          : {:.3f}".format(recall))
    print("f1              : {:.3f}".format(f1))
    print("false pos rate  : {:.3f}".format(fpr))

    print("")
    print("threshold sweep")
    print("{:>9}  {:>3}  {:>3}".format("threshold", "FP", "FN"))
    for value in range(10, 101, 10):
        _tp, _fp, _tn, _fn = metrics(scored, value)
        print("{:>9}  {:>3}  {:>3}".format(value, _fp, _fn))


if __name__ == "__main__":
    main()
