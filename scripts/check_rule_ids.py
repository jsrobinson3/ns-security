#!/usr/bin/env python3
"""Fail if the generated ModSecurity config defines a rule id twice.

ModSecurity refuses to load a config with a duplicated rule id ("Found
another rule with the same id"), which makes `nssec waf update-exclusions`
fail Apache's configtest. Two pull requests can each pick the same next free
id and merge cleanly, so this is checked on every pull request and on main.

Renders the exclusions file with every optional toggle off, at its default,
and on, adds the modsecurity.conf and CRS setup templates, and reports any id
that appears more than once in the combined output.
"""

from __future__ import annotations

import re
import sys
from collections import Counter

from nssec.modules.waf import render_exclusions
from nssec.modules.waf.config import (
    CRS_SETUP_OVERRIDES_TEMPLATE,
    EXCLUSION_TOGGLE_DEFAULTS,
    MODSEC_CONF_TEMPLATE,
)

RULE_ID = re.compile(r"\bid:'?(\d+)")


def rule_ids(text: str) -> list[str]:
    lines = (line for line in text.splitlines() if not line.lstrip().startswith("#"))
    return RULE_ID.findall("\n".join(lines))


def main() -> int:
    static = MODSEC_CONF_TEMPLATE + "\n" + CRS_SETUP_OVERRIDES_TEMPLATE
    variants = {
        "toggles off": dict.fromkeys(EXCLUSION_TOGGLE_DEFAULTS, False),
        "default toggles": dict(EXCLUSION_TOGGLE_DEFAULTS),
        "toggles on": dict.fromkeys(EXCLUSION_TOGGLE_DEFAULTS, True),
    }
    failed = False
    for label, toggles in variants.items():
        exclusions = render_exclusions(
            admin_ips=["192.0.2.10", "192.0.2.11"],
            nodeping_ips=["198.51.100.5", "198.51.100.6"],
            toggles=toggles,
        )
        ids = rule_ids(static + "\n" + exclusions)
        duplicates = sorted(i for i, n in Counter(ids).items() if n > 1)
        if duplicates:
            failed = True
            print(f"Duplicate rule ids ({label}): {', '.join(duplicates)}", file=sys.stderr)
        else:
            print(f"{label}: {len(ids)} rule ids, all unique")
    if failed:
        print(
            "Give each rule its own id: take the next one above the highest id "
            "in NS_EXCLUSIONS_TEMPLATE on main.",
            file=sys.stderr,
        )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
