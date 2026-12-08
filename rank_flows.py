"""Compare a learned flow-priority ranker with an alerts-first baseline."""
import argparse
import json
from pathlib import Path


FEATURES = ("alerts", "dns", "http", "tls")


def vector(flow):
    return [int(flow[feature] > 0) for feature in FEATURES]


def fit(flows):
    """Learn the difference in feature prevalence between priority classes."""
    priority = [vector(flow) for flow in flows if flow["priority"]]
    routine = [vector(flow) for flow in flows if not flow["priority"]]
    if not priority or not routine:
        raise ValueError("training captures must contain both priority labels")
    return [
        sum(high) / len(priority) - sum(low) / len(routine)
        for high, low in zip(zip(*priority), zip(*routine))
    ]


def metrics(flows, score, k):
    ranked = sorted(flows, key=lambda flow: (-score(flow), flow["flow_id"]))
    top = ranked[:k]
    found = sum(flow["priority"] for flow in top)
    total = sum(flow["priority"] for flow in ranked)
    return {
        "reviewed": len(top),
        "precision": found / len(top),
        "priority_flows_missed": total - found,
        "total_priority_flows": total,
        "reviewed_flow_ids": [flow["flow_id"] for flow in top],
    }


def evaluate(captures, k):
    if k < 1 or len(captures) < 2:
        raise ValueError("need positive k and at least two captures")
    report = {}
    for held_out, flows in captures.items():
        if not flows:
            raise ValueError(f"capture {held_out!r} is empty")
        training = [
            flow for name, records in captures.items()
            if name != held_out for flow in records
        ]
        weights = fit(training)

        def learned_score(flow):
            return sum(weight * value for weight, value in zip(weights, vector(flow)))

        report[held_out] = {
            "learned_weights": dict(zip(FEATURES, weights)),
            "learned": metrics(flows, learned_score, k),
            "alerts_first": metrics(flows, lambda flow: flow["alerts"] > 0, k),
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", type=Path)
    parser.add_argument("--top", type=int, default=10)
    args = parser.parse_args()
    try:
        captures = json.loads(args.captures.read_text(encoding="utf-8"))
        if "captures" in captures and "evidence" in captures:
            captures = captures["captures"]
        report = evaluate(captures, args.top)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Invalid capture data: {error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

