#!/usr/bin/env python3
"""
Firewall Rule Auditor
Parses Cisco ASA and Juniper SRX configurations and flags security issues:
  - Permissive any/any rules
  - Rules missing logging
  - Shadowed (unreachable) rules
  - Inbound permit rules on outside interfaces
"""
import argparse
import sys
from pathlib import Path

from parsers.asa_parser import parse_asa_config
from parsers.srx_parser import parse_srx_config
from checks.permissive_rules import check_permissive
from checks.logging_check import check_logging
from checks.shadowed_rules import check_shadowed
from reports.html_report import generate_html_report


def detect_platform(config_text: str) -> str:
    if "ASA Version" in config_text or "access-list" in config_text and "extended" in config_text:
        return "asa"
    if "set firewall" in config_text or "set security policies" in config_text:
        return "srx"
    return "unknown"


def audit_config(config_file: str, platform: str = None) -> dict:
    path = Path(config_file)
    if not path.exists():
        print(f"ERROR: File not found: {config_file}")
        sys.exit(1)

    config_text = path.read_text(encoding="utf-8", errors="ignore")

    if not platform:
        platform = detect_platform(config_text)
        if platform == "unknown":
            print("WARNING: Could not auto-detect platform. Use --platform asa|srx")

    print(f"Platform : {platform.upper()}")
    print(f"File     : {config_file}")
    print(f"Size     : {len(config_text):,} chars\n")

    if platform == "asa":
        rules = parse_asa_config(config_text)
    elif platform == "srx":
        rules = parse_srx_config(config_text)
    else:
        rules = []

    findings = []
    findings.extend(check_permissive(rules, platform))
    findings.extend(check_logging(rules, platform))
    findings.extend(check_shadowed(rules, platform))

    high   = [f for f in findings if f["severity"] == "HIGH"]
    medium = [f for f in findings if f["severity"] == "MEDIUM"]
    low    = [f for f in findings if f["severity"] == "LOW"]

    print(f"Rules parsed : {len(rules)}")
    print(f"Findings     : {len(findings)} total  ({len(high)} HIGH / {len(medium)} MEDIUM / {len(low)} LOW)\n")

    for f in sorted(findings, key=lambda x: ("HIGH", "MEDIUM", "LOW").index(x["severity"])):
        tag = {"HIGH": "[!]", "MEDIUM": "[~]", "LOW": "[-]"}[f["severity"]]
        print(f"  {tag} [{f['severity']}] {f['check']} — {f['description']}")
        if f.get("rule"):
            print(f"        Rule: {f['rule']}")

    return {
        "file": config_file,
        "platform": platform,
        "rule_count": len(rules),
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description="Firewall rule security auditor — Cisco ASA and Juniper SRX")
    parser.add_argument("config_file", help="Path to firewall config file")
    parser.add_argument("--platform", "-p", choices=["asa", "srx"], help="Force platform (auto-detected if omitted)")
    parser.add_argument("--output", "-o", help="Save HTML report to this file")
    args = parser.parse_args()

    result = audit_config(args.config_file, args.platform)

    if args.output:
        generate_html_report(result, args.output)
        print(f"\nHTML report → {args.output}")


if __name__ == "__main__":
    main()
