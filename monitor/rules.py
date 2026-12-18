import math
import statistics
from collections import defaultdict, deque
from monitor.config import is_internal

def connections(events):
    result = []
    for event in events:
        if event["type"] == "conn":
            result.append(event)
    return result


def dns_events(events):
    result = []
    for event in events:
        if event["type"] == "dns":
            result.append(event)
    return result


def outgoing(event, cfg):
    source = is_internal(event["src"], cfg)
    destination = is_internal(event["dst"], cfg)
    return source and not destination


def incoming(event, cfg):
    source = is_internal(event["src"], cfg)
    destination = is_internal(event["dst"], cfg)
    return not source and destination

def create_alert(rule, name, severity, events, observed):
  return {
    "rule": rule,
    "name": name,
    "severity": severity,
    "src": events[-1]["src"],
    "dst": events[-1]["dst"],
    "start": events[0]["ts"],
    "ts": events[-1]["ts"],
    "observed": observed,
    "status": "New",
    "event_ids": [event["event_id"] for event in events],
  }

def sliding_windows(events, window):
    recent = deque()

    for event in sorted(events, key=lambda e: e["ts"]):
        recent.append(event)

        while event["ts"] - recent[0]["ts"] > window:
            recent.popleft()

        yield list(recent)

def group_events(events, fields):
    groups = defaultdict(list)

    for event in events:
        key = tuple(event[field] for field in fields)
        groups[key].append(event)

    return groups.values()

def count_alerts(events, fields, cfg, rule, name,
                 severity, distinct=None):

    settings = cfg["thresholds"][rule]
    alerts = []

    for group in group_events(events, fields):
        for recent in sliding_windows(group, settings["window"]):

            if distinct is None:
                count = len(recent)
            else:
                values = {
                    e[distinct] for e in recent
                    if e[distinct] is not None
                }
                count = len(values)

            if count >= settings["count"]:
                observed = {
                    "count": count,
                    "threshold": settings["count"]
                }

                if distinct is not None:
                    observed["values"] = sorted(values)

                alerts.append(create_alert(
                    rule, name, severity, recent, observed
                ))
                break

    return alerts


def vertical_scan(events, cfg):
    rows = [
        e for e in connections(events)
        if e["proto"] == "tcp" and e["dport"] is not None
    ]

    return count_alerts(
        rows, ("src", "dst"), cfg,
        "R01", "Vertical port scan",
        "High", distinct="dport"
    )

def horizontal_scan(events, cfg):
    rows = [
        e for e in connections(events)
        if e["proto"] == "tcp" and e["dport"] is not None
    ]

    return count_alerts(
        rows, ("src", "dport"), cfg,
        "R02", "Horizontal port scan",
        "High", distinct="dst"
    )

def failed_connections(events, cfg):
    rows = [
        e for e in connections(events)
        if e["proto"] == "tcp"
        and e["conn_state"] in ("S0", "REJ")
    ]

    return count_alerts(
        rows, ("src",), cfg,
        "R03", "Failed connection burst", "Medium"
    )

def dns_burst(events, cfg):
    return count_alerts(
        dns_events(events), ("src",), cfg,
        "R04", "Excessive DNS queries", "Medium"
    )

def nxdomain(events, cfg):
    settings = cfg["thresholds"]["R05"]
    alerts = []
    rows = [e for e in dns_events(events) if e["rcode_name"]]

    for group in group_events(rows, ("src",)):
        for recent in sliding_windows(group, settings["window"]):

            failed = sum(
                e["rcode_name"] == "NXDOMAIN"
                for e in recent
            )

            ratio = failed / len(recent)

            if failed >= settings["count"] and ratio >= settings["ratio"]:
                observed = {
                    "nxdomain": failed,
                    "responses": len(recent),
                    "ratio": ratio
                }

                alerts.append(create_alert(
                    "R05", "NXDOMAIN burst",
                    "Medium", recent, observed
                ))
                break

    return alerts

def entropy(label):
    if not label:
        return 0.0

    result = 0.0

    for char in set(label):
        probability = label.count(char) / len(label)
        result -= probability * math.log2(probability)

    return result

def suspicious_labels(events, cfg):
    settings = cfg["thresholds"]["R06"]
    alerts = []
    seen = set()

    for event in dns_events(events):
        domain = event["query"]
        key = (event["src"], domain)

        if key in seen:
            continue

        for label in domain.split("."):
            score = entropy(label)

            if (len(label) > settings["length"] or
                (len(label) >= settings["min_length"]
                 and score >= settings["entropy"])):

                observed = {
                    "domain": domain,
                    "length": len(label),
                    "entropy": round(score, 3)
                }

                alerts.append(create_alert(
                    "R06", "Suspicious DNS label",
                    "Medium", [event], observed
                ))

                seen.add(key)
                break

    return alerts

def new_domains(events, cfg):
    alerts = []
    seen = set()

    for event in dns_events(events):
        domain = event["query"]
        key = (event["src"], domain)

        if domain not in cfg["baseline_domains"] and key not in seen:
            alerts.append(create_alert(
                "R07", "Unknown domain",
                "Low", [event], {"domain": domain}
            ))

            seen.add(key)

    return alerts

def unusual_outbound(events, cfg):
    rows = [
        e for e in connections(events)
        if outgoing(e, cfg)
        and e["dport"] is not None
        and e["dport"] not in cfg["approved_outbound_ports"]
    ]

    return count_alerts(
        rows, ("src", "dport"), cfg,
        "R08", "Unusual outbound port", "Medium"
    )

def outbound_volume(events, cfg):
    settings = cfg["thresholds"]["R09"]
    alerts = []

    rows = [
        e for e in connections(events)
        if outgoing(e, cfg) and e["orig_bytes"] is not None
    ]

    for group in group_events(rows, ("src",)):
        for recent in sliding_windows(group, settings["window"]):

            total = sum(e["orig_bytes"] for e in recent)

            if total >= settings["bytes"]:
                observed = {
                    "bytes": total,
                    "threshold": settings["bytes"]
                }

                alerts.append(create_alert(
                    "R09", "High outbound data volume",
                    "High", recent, observed
                ))
                break

    return alerts

def external_destinations(events, cfg):
    rows = [
        e for e in connections(events)
        if outgoing(e, cfg)
    ]

    return count_alerts(
        rows, ("src",), cfg,
        "R10", "Multiple external destinations",
        "Medium", distinct="dst"
    )

def beaconing(events, cfg):
    settings = cfg["thresholds"]["R11"]
    alerts = []

    rows = [
        e for e in connections(events)
        if outgoing(e, cfg) and e["dport"] is not None
    ]

    for group in group_events(rows, ("src", "dst", "dport")):
        for recent in sliding_windows(group, settings["window"]):

            if len(recent) < max(3, settings["count"]):
                continue

            sample = recent[-max(3, settings["count"]):]

            gaps = [
                sample[i]["ts"] - sample[i - 1]["ts"]
                for i in range(1, len(sample))
            ]

            if len(gaps) < 2 or min(gaps) < 1:
                continue

            average = statistics.mean(gaps)
            cv = statistics.pstdev(gaps) / average

            if cv <= settings["cv"]:
                observed = {
                    "mean_gap": average,
                    "cv": cv,
                    "connections": len(sample)
                }

                alerts.append(create_alert(
                    "R11", "Periodic outbound connections",
                    "Medium", sample, observed
                ))
                break

    return alerts

def unexpected_inbound(events, cfg):
    rows = [
        e for e in connections(events)
        if incoming(e, cfg)
        and e["dport"] is not None
        and e["dport"] not in cfg["approved_inbound_ports"]
    ]

    return count_alerts(
        rows, ("src", "dst", "dport"), cfg,
        "R12", "Unexpected inbound connections", "High"
    )

def correlate(alerts, cfg):
    settings = cfg["thresholds"]["R13"]
    results = []

    for group in group_events(alerts, ("src",)):
        for recent in sliding_windows(group, settings["window"]):

            rules = sorted({a["rule"] for a in recent})

            if len(rules) >= settings["count"]:
                event_ids = sorted({
                    eid for a in recent
                    for eid in a["event_ids"]
                })

                results.append({
                    "rule": "R13",
                    "name": "Cross-rule correlation",
                    "severity": "High",
                    "src": recent[-1]["src"],
                    "dst": recent[-1]["dst"],
                    "start": min(a["start"] for a in recent),
                    "ts": recent[-1]["ts"],
                    "event_ids": event_ids,
                    "observed": {
                        "rules": rules,
                        "linked_alert_ids": [
                            a["alert_id"] for a in recent
                        ]
                    },
                    "status": "New"
                })

                break

    return results

RULES = (
    vertical_scan,
    horizontal_scan,
    failed_connections,
    dns_burst,
    nxdomain,
    suspicious_labels,
    new_domains,
    unusual_outbound,
    outbound_volume,
    external_destinations,
    beaconing,
    unexpected_inbound
)

def run_rules(events, cfg):
    alerts = []

    for detect in RULES:
        alerts.extend(detect(events, cfg))

    for index, alert in enumerate(alerts, start=1):
        alert["alert_id"] = f"INC-{index:05d}"

    extra = correlate(alerts, cfg)

    for index, alert in enumerate(extra, start=len(alerts) + 1):
        alert["alert_id"] = f"INC-{index:05d}"

    return alerts + extra


