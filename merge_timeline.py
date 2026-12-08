"""Merge a Suricata EVE timeline and normalized host events."""
import argparse
import json
from pathlib import Path

from triage import analyze


def merge(eve_path, host_path):
    reports = {
        "network": analyze(eve_path),
        "host": analyze(host_path, host_export=True),
    }
    sources = {}
    timeline = []
    for source, report in reports.items():
        sources[source] = {key: report[key] for key in ("source", "sha256", "parse_errors")}
        timeline.extend({"evidence_source": source, **event} for event in report["events"])
    timeline.sort(key=lambda event: (
        event["timestamp"], event["evidence_source"], event["line"]
    ))
    return {"sources": sources, "events": timeline}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eve", type=Path)
    parser.add_argument("host_events", type=Path)
    args = parser.parse_args()
    try:
        report = merge(args.eve, args.host_events)
    except OSError as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(report, indent=2))
    return 2 if any(source["parse_errors"] for source in report["sources"].values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
