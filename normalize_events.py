"""Convert Windows Event XML into the timeline tool's JSONL format."""
import argparse
import json
from pathlib import Path
import xml.etree.ElementTree as ET


NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
FIELD_NAMES = {
    "ProcessGuid": "process_guid",
    "ProcessId": "process_id",
    "Image": "image",
    "SourceIp": "src_ip",
    "SourcePort": "src_port",
    "DestinationIp": "dest_ip",
    "DestinationPort": "dest_port",
    "QueryName": "query",
    "QueryResults": "query_results",
}


def required(parent, name):
    item = parent.find(NS + name)
    if item is None:
        raise ValueError(f"missing {name}")
    return item


def normalize(event):
    system = required(event, "System")
    record = {
        "timestamp": required(system, "TimeCreated").attrib["SystemTime"],
        "record_id": int(required(system, "EventRecordID").text),
        "source": required(system, "Provider").attrib["Name"],
        "event_id": int(required(system, "EventID").text),
        "host": required(system, "Computer").text,
        "channel": required(system, "Channel").text,
    }
    payload = event.find(NS + "EventData")
    if payload is not None:
        for field in payload.findall(NS + "Data"):
            key = FIELD_NAMES.get(field.get("Name"))
            if key and field.text is not None:
                record[key] = field.text
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("event_xml", type=Path)
    args = parser.parse_args()
    try:
        root = ET.parse(args.event_xml).getroot()
        events = [root] if root.tag == NS + "Event" else root.findall(NS + "Event")
        if not events:
            raise ValueError("no Windows Event elements found")
        records = [normalize(event) for event in events]
    except (OSError, ET.ParseError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, f"Cannot normalize event XML: {error}\n")
    for record in records:
        print(json.dumps(record))


if __name__ == "__main__":
    main()
