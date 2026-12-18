import json
import pathlib
import ipaddress
import math
def port(value):
    if type(value) is not int or not 0 <= value <= 65535:
        return None
    return value

def valid_ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None

def valid_timestamp(value):
    if type(value) not in (int, float):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return float(value)


def byte_count(value):
    if type(value) is not int or value < 0:
        return None
    return value

def read_json_lines(path):
    records = []
    rejected = 0

    with open(path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            try:
                record = json.loads(line)

                if isinstance(record, dict):
                    records.append((line_number, record))
                else:
                    rejected += 1

            except json.JSONDecodeError:
                rejected += 1

    return records, rejected


def parse_conn(record):
    src = valid_ip(record.get("id.orig_h"))
    dst = valid_ip(record.get("id.resp_h"))
    ts = valid_timestamp(record.get("ts"))

    if src is None or dst is None or ts is None:
        return None
    return {
        "type": "conn",
        "src": src,
        "dst": dst,
        "ts": ts,
        "sport": port(record.get("id.orig_p")),
        "dport": port(record.get("id.resp_p")),
                "uid": record.get("uid"),
        "proto": record.get("proto"),
        "conn_state": record.get("conn_state"),
        "orig_bytes": byte_count(record.get("orig_bytes")),
        "resp_bytes": byte_count(record.get("resp_bytes")),
    }
def parse_dns(record):
    src = valid_ip(record.get("id.orig_h"))
    dst = valid_ip(record.get("id.resp_h"))
    ts = valid_timestamp(record.get("ts"))
    query = record.get("query")
    if src is None or dst is None or ts is None:
        return None

    if not isinstance(query, str) or not query.rstrip("."):
        return None 
    return {
        "type": "dns",
        "src": src,
        "dst": dst,
        "ts": ts,
       "query": query.lower().rstrip("."),
        "uid": record.get("uid"),
        "rcode_name": record.get("rcode_name"),
        "qtype_name": record.get("qtype_name")
        }

def load_events(log_dir):
    events, rejected, found = [], 0, False

    for filename, parser in (("conn.log", parse_conn),
                             ("dns.log", parse_dns)):
        path = pathlib.Path(log_dir) / filename
        if not path.is_file():
            continue

        found = True
        records, invalid = read_json_lines(path)
        rejected += invalid

        for number, record in records:
            event = parser(record)
            if event is None:
                rejected += 1
            else:
                event["log_ref"] = f"{filename}:{number}"
                events.append(event)

    if not found:
        raise FileNotFoundError("Zeek logs not found")

    events.sort(key=lambda e: e["ts"])

    for index, event in enumerate(events, 1):
        event["event_id"] = index

    return events, rejected
