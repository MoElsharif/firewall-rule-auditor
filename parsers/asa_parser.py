"""
Cisco ASA access-list parser.
Extracts access-list entries into a normalized rule dict.
"""
import re
from typing import List, Dict


def parse_asa_config(config: str) -> List[Dict]:
    """
    Parse Cisco ASA extended access-list lines.
    Returns list of normalized rule dicts.
    """
    rules = []
    acl_name = None

    for line in config.splitlines():
        line = line.strip()

        # access-list NAME extended permit|deny ...
        m = re.match(
            r'^access-list\s+(\S+)\s+extended\s+(permit|deny)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$',
            line, re.IGNORECASE
        )
        if m:
            rules.append({
                "raw":       line,
                "acl_name":  m.group(1),
                "action":    m.group(2).lower(),
                "protocol":  m.group(3).lower(),
                "src":       m.group(4).lower(),
                "src_mask":  m.group(5).lower(),
                "remainder": m.group(6).strip(),
                "logging":   "log" in line.lower(),
                "platform":  "asa",
            })
            continue

        # Simpler form: access-list NAME permit|deny any ...
        m2 = re.match(
            r'^access-list\s+(\S+)\s+(permit|deny)\s+(.+)$',
            line, re.IGNORECASE
        )
        if m2:
            remainder = m2.group(3)
            rules.append({
                "raw":       line,
                "acl_name":  m2.group(1),
                "action":    m2.group(2).lower(),
                "protocol":  "any",
                "src":       _extract_first_addr(remainder),
                "src_mask":  "",
                "remainder": remainder,
                "logging":   "log" in line.lower(),
                "platform":  "asa",
            })

    return rules


def _extract_first_addr(text: str) -> str:
    parts = text.split()
    return parts[0].lower() if parts else "any"
