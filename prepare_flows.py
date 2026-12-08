"""Build a flow-ranking dataset from EVE exports and analyst labels."""
import argparse
import json
from pathlib import Path

from rank_flows import FEATURES
from triage import analyze


def build_dataset(manifest_path):
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    captures, evidence = {}, {}
    source_hashes = set()
    for capture, config in manifest.items():
        report = analyze(manifest_path.parent / config["eve"])
        if report["parse_errors"]:
            lines = [error["line"] for error in report["parse_errors"]]
            raise ValueError(f"{capture} contains invalid EVE records at lines {lines}")
        if report["sha256"] in source_hashes:
            raise ValueError(f"{capture} reuses an EVE export from another capture")
        source_hashes.add(report["sha256"])

        counts, lines_by_flow = {}, {}
        for event in report["events"]:
            flow_id = event["flow_id"]
            if flow_id is None:
                continue
            if type(flow_id) is not int or flow_id < 0:
                raise ValueError(f"{capture} has an invalid flow ID on line {event['line']}")
            flow = counts.setdefault(flow_id, dict.fromkeys(FEATURES, 0))
            lines_by_flow.setdefault(flow_id, []).append(event["line"])
            kind = "alerts" if event["event_type"] == "alert" else event["event_type"]
            if kind in flow:
                flow[kind] += 1

        records, references = [], []
        for key, priority in config["labels"].items():
            flow_id = int(key)
            if key != str(flow_id) or flow_id not in counts or type(priority) is not bool:
                raise ValueError(f"{capture} has an invalid label for flow {key!r}")
            records.append({"flow_id": flow_id, **counts[flow_id], "priority": priority})
            references.append({"flow_id": flow_id, "eve_lines": sorted(lines_by_flow[flow_id])})
        if not records:
            raise ValueError(f"{capture} has no labeled flows")
        captures[capture] = records
        evidence[capture] = {
            "source": report["source"],
            "sha256": report["sha256"],
            "flows": references,
            "unlabeled_flow_count": len(counts) - len(records),
        }
    return {"captures": captures, "evidence": evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        dataset = build_dataset(args.manifest)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Invalid capture manifest or input: {error}\n")
    print(json.dumps(dataset, indent=2))


if __name__ == "__main__":
    main()
