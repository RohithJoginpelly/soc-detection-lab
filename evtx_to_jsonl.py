"""Convert Windows .evtx files (for example public Sysmon attack datasets) to JSON lines that
sigma_engine.py can read. Needs:  pip install python-evtx

Usage:
    python3 evtx_to_jsonl.py data/sample.evtx > data/sample.jsonl
    python3 sigma_engine.py data/sample.jsonl

Only the Sysmon field layout (EventData Name/Value pairs) is mapped. Security-log events such as 4688 use
different field names and need their own mapping. Public datasets have their own licenses: download them
yourself into data/ (which is git-ignored) and do not commit them.
"""
import json
import sys
import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def event_xml_to_dict(xml):
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:  # evtx-generated XML never needs these; refuse hostile input
        raise ValueError("DTD or entity declaration in event XML")
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    if system is None:
        raise ValueError("event has no System section")
    out = {
        "EventID": int(system.findtext("e:EventID", default="0", namespaces=NS)),
        "Computer": system.findtext("e:Computer", default="", namespaces=NS),
    }
    created = system.find("e:TimeCreated", NS)
    system_time = created.get("SystemTime") if created is not None else None
    for data in root.findall("e:EventData/e:Data", NS):
        name = data.get("Name")
        if name:
            out[name] = data.text or ""
    out.setdefault("UtcTime", system_time)
    return out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        from Evtx.Evtx import Evtx
    except ImportError:
        sys.exit("Install the reader first:  pip install python-evtx")
    converted = skipped = 0
    with Evtx(sys.argv[1]) as log:
        for record in log.records():
            try:
                print(json.dumps(event_xml_to_dict(record.xml())))
                converted += 1
            except Exception:
                skipped += 1
    print(f"converted {converted} events, skipped {skipped}", file=sys.stderr)


if __name__ == "__main__":
    main()
