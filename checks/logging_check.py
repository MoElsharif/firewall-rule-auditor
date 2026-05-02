"""Check that permit rules have logging enabled."""
from typing import List, Dict


def check_logging(rules: List[Dict], platform: str) -> List[Dict]:
    findings = []

    for rule in rules:
        if rule.get("action") != "permit":
            continue

        if not rule.get("logging", False):
            if platform == "asa":
                findings.append({
                    "severity": "MEDIUM",
                    "check": "logging",
                    "description": f"Permit rule in ACL '{rule.get('acl_name', '?')}' has no logging",
                    "rule": rule["raw"],
                    "remediation": "Add 'log' keyword to the end of the access-list entry",
                })
            elif platform == "srx":
                findings.append({
                    "severity": "MEDIUM",
                    "check": "logging",
                    "description": f"Policy '{rule.get('name', '?')}' ({rule.get('from_zone')} → {rule.get('to_zone')}) has no session logging",
                    "rule": f"Policy: {rule.get('name')}",
                    "remediation": "Add 'then log session-close' to the policy",
                })

    return findings
