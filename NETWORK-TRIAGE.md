# Evidence-linked network triage

Turn a saved Suricata EVE JSONL export into a UTC timeline with source SHA-256, line numbers, and flow identifiers. The bundled example uses synthetic telemetry and documentation addresses.

## Run with Python 3.11 or newer

    python3 triage.py example.eve.jsonl

The report goes to stdout. Exit status 2 means some records failed to parse and are listed in the report. Exit status 1 means the input could not be read.

## Example finding

The timeline should put source lines 2, 3, and 1 in that order. The client 192.0.2.10 queried portal.example at 17:00:01 UTC (line 2, flow 100). The DNS response listed 203.0.113.25 (line 3, flow 100). The subsequent alert concerned traffic from the client to that address (line 1, flow 200). This supports a network pivot between flows. Process attribution would require host evidence.

## Extend the investigation

1. Export EVE from a benign lab capture and check the timeline against Wireshark and SO-CRATES.
2. Add Windows host events, retaining original record IDs. Write a report that documents observed activity and gaps in evidence coverage against a prerecorded incident timeline.
3. Label triage priority across several captures. Compare a learned ranker with an alerts-first baseline. Hold out entire captures and report precision among the top ten findings and the fraction of high-priority flows missed.
4. Build a companion PE triage CLI using pefile and support a static finding with a short Ghidra write-up.

## Evaluate a flow-priority model

    python3 rank_flows.py demo-flow-labels.json --top 2

Use one JSON object keyed by capture name. Each capture contains one record per
flow with a numeric flow ID, event counts for alerts, DNS, HTTP, and TLS, and an
analyst-assigned Boolean priority label. Count EVE records grouped by capture
and flow ID. Record the reason for each priority label in your investigation
notes. Judge priority from the investigation context before reviewing scores.

The example labels and features are fabricated to exercise the evaluation.
For each held-out capture, the model learns how much more common each feature is
in priority flows in the other captures. It compares its review queue with one
that puts alerted flows first. Both rankers break score ties by flow ID. Each
result includes the selected flow IDs, precision and the count of missed
priority flows. Use independent captures with both classes present in each
training split. Group related captures together to avoid testing on another
recording of the same incident.

## Prepare features from EVE exports

    python3 prepare_flows.py example-manifest.json > flow-dataset.json
    python3 rank_flows.py flow-dataset.json --top 1

Run those commands in Kali or another shell that writes UTF-8. Use one manifest
entry per independent capture, with an EVE path relative to the manifest and a
map of decimal flow IDs to analyst-assigned Boolean priority labels. The
builder counts events for the labeled flows and keeps the original EVE SHA-256
and line numbers. Unlabeled flows are excluded from scoring and counted in the
dataset so you can see how much evidence was left unreviewed. Aim to label all
eligible flows in an evaluation capture before comparing models.

The two bundled EVE files are synthetic. Both rankers put the single priority
flow first in each example capture. The examples verify the workflow from EVE
to ranking and are too small to measure effectiveness on operational captures.

## Defensive lab case

Investigate whether host telemetry supports a process attribution for the
network activity in `example.eve.jsonl`. The companion `example-host.jsonl`
contains synthetic process, DNS, and connection records. These are simplified
training records, not native Windows or Sysmon exports.

| UTC time | Observation | Evidence |
| --- | --- | --- |
| 16:59:58 | LAB-WIN starts a process named browser.exe with PID 4172. | Host record 1001 |
| 17:00:01 | PID 4172 queries portal.example. The network capture shows the same query from 192.0.2.10. | Host record 1002, EVE line 2 |
| 17:00:02 | The observed DNS response lists 203.0.113.25. | EVE line 3 |
| 17:00:05 | Host telemetry attributes a connection to that address to PID 4172. | Host record 1003 |
| 17:01:03 | The capture contains a training alert between the same two addresses. | EVE line 1, flow 200 |

The records support a process-to-destination pivot. They lack matching port
and connection identifiers, so attributing the later alert to the same socket
would require additional evidence. A training alert by itself supplies no
evidence of exploitation, execution of malicious code, or exfiltration.

Repeat this exercise on Hyper-V with an ordinary browser session. Record a
known start time, save network and Windows host telemetry, and compare the
process identity and network tuple. If you use a prerecorded incident to
practice kill-chain analysis, document which phases the evidence supports,
which are unknown, and which collection source would help resolve each gap.

To generate the combined timeline, run:

    python3 merge_timeline.py example.eve.jsonl example-host.jsonl

For a lab export, normalize host records to one JSON object per line with an
offset-aware ISO timestamp, integer record_id, and string source. Include
process and endpoint fields when available. Keep the original host export and
record its hash in the case report. The JSON report hashes the normalized
inputs it reads and retains their line references. Events with equal
timestamps have a stable display order. Their display order does not imply
which system observed the event first.

### Use a saved Windows event log

On Windows, export XML from a lab EVTX file with Windows Event Log tooling.
These commands use cmd.exe redirection and assume Python 3.11 or newer:

    wevtutil qe lab.evtx /lf:true /f:xml /e:Events > lab-events.xml
    python normalize_events.py lab-events.xml > lab-host.jsonl
    python merge_timeline.py lab.eve.jsonl lab-host.jsonl

The normalizer retains Windows channel, provider, event ID, record ID,
computer, and timestamp. For Sysmon telemetry it also maps common named
process, DNS, and connection fields when present. Keep the original EVTX and
its hash so findings can be verified against the source log. The normalized
JSONL contains hostnames and process paths from the export, so use the bundled
synthetic case for a public demonstration.
