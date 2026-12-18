import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(
        description="Compare labeled runs"
    )

    parser.add_argument(
        "--labels", required=True, type=Path
    )

    parser.add_argument(
        "--runs", required=True, type=Path
    )

    args = parser.parse_args()

    labels = json.loads(args.labels.read_text())

    rule_ids = {
        f"R{i:02d}" for i in range(1, 14)
    }

    tp = fp = fn = tn = 0

    for case, expected in labels.items():
        expected = set(expected)

        actual = set(json.loads(
            (args.runs / case / "summary.json").read_text()
        )["rules"])

        if not (expected | actual) <= rule_ids:
            raise ValueError(f"Unknown rules in {case}")

        tp += len(expected & actual)
        fp += len(actual - expected)
        fn += len(expected - actual)
        tn += len(rule_ids - expected - actual)

        print(
            case,
            "unexpected:", sorted(actual - expected),
            "missed:", sorted(expected - actual)
        )

    def ratio(top, bottom):
        return round(top / bottom, 3) if bottom else None

    print(json.dumps({
        "unit": "rule presence per labeled capture",
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn)
    }, indent=2))


if __name__ == "__main__":
    main()