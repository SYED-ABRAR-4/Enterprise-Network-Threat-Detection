import json
import ipaddress
import math
from pathlib import Path
def load_config(path):   
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    
    

    for key in ("approved_inbound_ports", "approved_outbound_ports"):
        for p in cfg[key]:
           if type(p) is not int or not 1 <= p <= 65535:
             raise ValueError(f"Invalid port number {p} in {key}")

    normalized_domains =[]
    for domain in cfg["baseline_domains"]:
        clean_domain = domain.lower().rstrip(".")
        normalized_domains.append(clean_domain)
    cfg["baseline_domains"] = normalized_domains    

    for rule_id, settings in cfg["thresholds"].items():
        for name, value in settings.items():
            if type(value) not in (int, float):
                raise ValueError(f"Invalid value {value} for {name} in rule {rule_id}")
            if value < 0:
                raise ValueError(f"Negative value {value} for {name} in rule {rule_id}")
            if name in ("window", "count", "bytes", "length", "min_length"):
                if not isinstance(value, int) or value == 0:
                    raise ValueError(f"Invalid value {value} for {name} in rule {rule_id}: must be an integer")
            if name == "ratio" and value > 1:
                raise ValueError(f"Invalid value {value} for {name} in rule {rule_id}: must be between 0 and 1")
            if not math.isfinite(value):
                raise ValueError(f"Non-finite value {value} for {name} in rule {rule_id}")
    return cfg


def is_internal(address, cfg):
        ip = ipaddress.ip_address(address)
        for network in cfg["internal_networks"]:
            net = ipaddress.ip_network(network)
            if ip in net:
                return True
        return False