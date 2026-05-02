"""Detect overly permissive firewall rules (any/any, any source, any destination)."""
from typing import List, Dict


def check_permissive(rules: List[Dict], platform: str) -> List[Dict]:
    findings = []

    if platform == "asa":
        for rule in rules:
            if rule["action"] != "permit":
                continue
            src  = rule.get("src", "")
            rest = rule.get("remainder", "").lower()

            # any src AND any dst
            if src == "any" and ("any" in rest or rest == ""):
                findings.append({
                    "severity": "HIGH",
                    "check": "permissive_rules",
                    "description": "Rule permits any source to any destination",
                    "rule": rule["raw"],
                    "remediation": "Restrict source and destination to specific subnets",
                })
            # any source
            elif src == "any":
                findings.append({
                    "severity": "MEDIUM",
                    "check": "permissive_rules",
                    "description": f"Rule permits from any source (ACL: {rule.get('acl_name','')})",
                    "rule": rule["raw"],
                    "remediation": "Restrict source to specific subnets or host ranges",
                })
            # ip any any pattern
            if rule.get("protocol") == "ip" and src == "any":
                findings.append({
                    "severity": "HIGH",
                    "check": "permissive_rules",
                    "description": "Rule permits all IP from any source — effectively no filtering",
                    "rule": rule["raw"],
                    "remediation": "Replace with specific protocol/port and address restrictions",
                })

    elif platform == "srx":
        for rule in rules:
            if rule.get("action") != "permit":
                continue
            sources      = rule.get("sources", [])
            destinations = rule.get("destinations", [])
            applications = rule.get("applications", [])

            src_any  = "any" in sources  or "any-ipv4" in sources  or "any-ipv6" in sources
            dst_any  = "any" in destinations or "any-ipv4" in destinations or "any-ipv6" in destinations
            app_any  = "any" in applications

            if src_any and dst_any and app_any:
                findings.append({
                    "severity": "HIGH",
                    "check": "permissive_rules",
                    "description": f"Policy '{rule['name']}' permits any-to-any with any application ({rule['from_zone']} → {rule['to_zone']})",
                    "rule": f"Policy: {rule['name']} | {rule['from_zone']} → {rule['to_zone']}",
                    "remediation": "Restrict source, destination, and application to specific values",
                })
            elif src_any and dst_any:
                findings.append({
                    "severity": "HIGH",
                    "check": "permissive_rules",
                    "description": f"Policy '{rule['name']}' permits any source to any destination",
                    "rule": f"Policy: {rule['name']} | {rule['from_zone']} → {rule['to_zone']}",
                    "remediation": "Restrict to specific address book entries",
                })
            elif src_any:
                findings.append({
                    "severity": "MEDIUM",
                    "check": "permissive_rules",
                    "description": f"Policy '{rule['name']}' permits from any source",
                    "rule": f"Policy: {rule['name']} | {rule['from_zone']} → {rule['to_zone']}",
                    "remediation": "Define specific source address book entries",
                })

    return findings
