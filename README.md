# Firewall Rule Auditor

Parses Cisco ASA and Juniper SRX firewall configurations and flags security issues without requiring live device access.

Point it at a saved config file and get an immediate report.

## Checks

| Check | Severity | Description |
|---|---|---|
| `permissive_rules` | HIGH | `permit ip any any` or any-to-any policies |
| `permissive_rules` | MEDIUM | Rules permitting from any source |
| `shadowed_rules` | MEDIUM | Rules that can never be matched (unreachable) |
| `logging` | MEDIUM | Permit rules with no logging configured |

## Usage

```bash
pip install -r requirements.txt   # no external deps for file-based audit

# Audit a Cisco ASA config
python auditor.py samples/sample_asa.txt

# Force platform and save HTML report
python auditor.py firewall.cfg --platform asa --output report.html

# Audit a Juniper SRX config
python auditor.py srx_config.txt --platform srx
```

### Example output

```
Platform : ASA
File     : samples/sample_asa.txt
Size     : 1,842 chars

Rules parsed : 8
Findings     : 5 total  (2 HIGH / 3 MEDIUM / 0 LOW)

  [!] [HIGH]   permissive_rules — Rule permits any source to any destination
        Rule: access-list OUTSIDE_IN extended permit ip any any
  [!] [HIGH]   permissive_rules — Rule permits all IP from any source
        Rule: access-list INSIDE_OUT extended permit ip any any log
  [~] [MEDIUM] permissive_rules — Rule permits from any source (ACL: OUTSIDE_IN)
        Rule: access-list OUTSIDE_IN extended permit tcp any host 10.10.0.10 eq 443 log
  [~] [MEDIUM] logging — Permit rule in ACL 'OUTSIDE_IN' has no logging
        Rule: access-list OUTSIDE_IN extended permit tcp 10.0.0.0 255.0.0.0 host 172.16.0.5 eq 80
  [~] [MEDIUM] logging — Permit rule in ACL 'DMZ_OUT' has no logging
        Rule: access-list DMZ_OUT extended permit tcp any host 10.10.0.20 eq 3389
```

## Project Structure

```
firewall-rule-auditor/
├── auditor.py              # Main entry point
├── parsers/
│   ├── asa_parser.py       # Cisco ASA access-list parser
│   └── srx_parser.py       # Juniper SRX policy parser
├── checks/
│   ├── permissive_rules.py # any/any and broad permit checks
│   ├── logging_check.py    # Missing logging checks
│   └── shadowed_rules.py   # Unreachable rule detection
├── reports/
│   └── html_report.py      # HTML report generator
└── samples/
    └── sample_asa.txt      # Sanitized ASA config for testing
```

## Supported Platforms

- Cisco ASA (extended access-lists, `show running-config` format)
- Juniper SRX (security policies, `show configuration | display set` format)
