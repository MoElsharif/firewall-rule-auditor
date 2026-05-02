"""
Juniper SRX security policy parser.
Parses 'set security policies' stanzas into normalized rule dicts.
"""
import re
from typing import List, Dict
from collections import defaultdict


def parse_srx_config(config: str) -> List[Dict]:
    """
    Parse Juniper SRX security policies from 'set' format output.
    Returns list of normalized rule dicts.
    """
    policies: dict = defaultdict(lambda: defaultdict(dict))

    for line in config.splitlines():
        line = line.strip()

        # set security policies from-zone TRUST to-zone UNTRUST policy POLICY_NAME match source-address any
        m = re.match(
            r'^set security policies from-zone (\S+) to-zone (\S+) policy (\S+) (.+)$',
            line, re.IGNORECASE
        )
        if not m:
            continue

        from_zone   = m.group(1)
        to_zone     = m.group(2)
        policy_name = m.group(3)
        rest        = m.group(4)
        key         = f"{from_zone}::{to_zone}::{policy_name}"

        pol = policies[key]
        pol.setdefault("from_zone", from_zone)
        pol.setdefault("to_zone", to_zone)
        pol.setdefault("name", policy_name)
        pol.setdefault("sources", [])
        pol.setdefault("destinations", [])
        pol.setdefault("applications", [])
        pol.setdefault("action", "unknown")
        pol.setdefault("log_session_init", False)
        pol.setdefault("log_session_close", False)
        pol.setdefault("raw_lines", [])

        pol["raw_lines"].append(line)

        if "match source-address" in rest:
            addr = rest.split("source-address", 1)[1].strip()
            if addr not in pol["sources"]:
                pol["sources"].append(addr)

        elif "match destination-address" in rest:
            addr = rest.split("destination-address", 1)[1].strip()
            if addr not in pol["destinations"]:
                pol["destinations"].append(addr)

        elif "match application" in rest:
            app = rest.split("application", 1)[1].strip()
            if app not in pol["applications"]:
                pol["applications"].append(app)

        elif "then permit" in rest:
            pol["action"] = "permit"
        elif "then deny" in rest:
            pol["action"] = "deny"
        elif "then reject" in rest:
            pol["action"] = "reject"
        elif "then log session-init" in rest:
            pol["log_session_init"] = True
        elif "then log session-close" in rest:
            pol["log_session_close"] = True

    rules = []
    for pol in policies.values():
        pol["logging"] = pol["log_session_init"] or pol["log_session_close"]
        pol["platform"] = "srx"
        pol["raw"] = "\n".join(pol.pop("raw_lines", []))
        rules.append(dict(pol))

    return rules
