"""Convert saved Suricata EVE JSONL to a forensic timeline."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path


def analyze(path, *, host_export=False):
    digest = hashlib.sha256()
    events, errors = [], []
    with path.open("rb") as source:
        for line, raw in enumerate(source, 1):
            digest.update(raw)
            if not raw.strip():
                continue
            try:
                row = json.loads(raw)
                if not isinstance(row, dict):
                    raise ValueError("expected a JSON object")
                timestamp = datetime.fromisoformat(row["timestamp"])
                if timestamp.utcoffset() is None:
                    raise ValueError("timestamp missing UTC offset")
                kind = row["source" if host_export else "event_type"]
                if host_export and type(row["record_id"]) is not int:
                    raise ValueError("expected an integer host record ID")
                if not isinstance(kind, str):
                    raise ValueError("expected a string event type")
            except (KeyError, TypeError, ValueError) as error:
                errors.append({"line": line, "reason": str(error)})
                continue
            events.append({
                "line": line,
                "timestamp": timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds"),
                "event_type": kind,
                "flow_id": row.get("flow_id"),
                "src_ip": row.get("src_ip"),
                "dest_ip": row.get("dest_ip"),
                "detail": row if host_export else row.get(kind),
            })
    events.sort(key=lambda event: (event["timestamp"], event["line"]))
    return {"source": path.name, "sha256": digest.hexdigest(),
            "events": events, "parse_errors": errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eve", type=Path)
    args = parser.parse_args()
    try:
        report = analyze(args.eve)
    except OSError as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(report, indent=2))
    return 2 if report["parse_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

