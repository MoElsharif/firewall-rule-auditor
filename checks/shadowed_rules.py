"""
Detect shadowed (unreachable) rules in Cisco ASA ACLs.
A rule is shadowed when a preceding broader rule already matches all its traffic.
"""
from typing import List, Dict


def check_shadowed(rules: List[Dict], platform: str) -> List[Dict]:
    findings = []

    if platform != "asa":
        return findings

    # Group rules by ACL name to check within each ACL
    acls: dict = {}
    for rule in rules:
        name = rule.get("acl_name", "default")
        acls.setdefault(name, []).append(rule)

    for acl_name, acl_rules in acls.items():
        for i, rule in enumerate(acl_rules):
            for j, prior in enumerate(acl_rules[:i]):
                if _shadows(prior, rule):
                    findings.append({
                        "severity": "MEDIUM",
                        "check": "shadowed_rules",
                        "description": (
                            f"Rule in ACL '{acl_name}' (line {i+1}) is shadowed by an earlier rule (line {j+1}) "
                            f"— it can never be matched"
                        ),
                        "rule": rule["raw"],
                        "remediation": f"Move this rule above line {j+1} or remove if redundant",
                    })
                    break  # Only report once per shadowed rule

    return findings


def _shadows(broad: Dict, specific: Dict) -> bool:
    """
    Returns True if 'broad' rule covers all traffic that 'specific' would match.
    Simple heuristic: same action, broad has 'any' src where specific has a host/subnet.
    """
    if broad["action"] != specific["action"]:
        return False

    broad_src  = broad.get("src", "")
    spec_src   = specific.get("src", "")
    broad_proto = broad.get("protocol", "")
    spec_proto  = specific.get("protocol", "")

    # If broad matches any source and any protocol, it shadows everything
    if broad_src == "any" and broad_proto in ("any", "ip"):
        if spec_src not in ("", "any") or spec_proto not in ("", "any", "ip"):
            return True

    # Same source, broad protocol covers specific protocol
    if broad_src == spec_src and broad_proto == "ip" and spec_proto not in ("", "ip", "any"):
        return True

    return False
