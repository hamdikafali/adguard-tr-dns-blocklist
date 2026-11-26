#!/usr/bin/env python3
"""Convert the combined DNS rule file to a Pi-hole gravity blocklist."""

import argparse
import re
from pathlib import Path


DOMAIN_RULE = re.compile(r"(\|\|?)([a-z0-9_.-]+)\^", re.ASCII | re.IGNORECASE)
WILDCARD_RULE = re.compile(r"\|\|?[a-z0-9_.*-]+\^", re.ASCII | re.IGNORECASE)
HEADER = """# Title: Türkiye Kapsamlı DNS Engel Listesi (Pi-hole)
# Description: Bahis ve İddaa, yetişkin içerik, sosyal medya, oltalama ve zararlı siteler. WhatsApp izinli.
# License: GPL-3.0. See https://www.gnu.org/licenses/gpl-3.0.txt
# HaGeZi: https://github.com/hagezi/dns-blocklists
# Turk-AdFilter: https://github.com/omerdduran/turk-adfilter
# AdGuard: https://github.com/AdguardTeam/HostlistsRegistry
"""


def allowed_domains(source):
    domains = set()
    with source.open(encoding="utf-8-sig") as file:
        for line in file:
            line = line.strip()
            if not line.startswith("@@"):
                continue
            match = DOMAIN_RULE.fullmatch(line[2:])
            if not match or match[1] != "||":
                raise ValueError(f"Unsupported allow rule: {line}")
            domains.add(match[2].lower())
    return domains


def build(source, output):
    allowed = allowed_domains(source)
    allowed_suffixes = tuple(f".{domain}" for domain in allowed)
    allowed_parents = {
        domain.split(".", index)[-1]
        for domain in allowed
        for index in range(1, domain.count(".") + 1)
    }
    temporary = output.with_name(f".{output.name}.tmp")
    written = 0
    wildcards = 0
    try:
        with source.open(encoding="utf-8-sig") as source_file, temporary.open(
            "w", encoding="utf-8", newline="\n"
        ) as blocklist:
            blocklist.write(HEADER)
            for line in source_file:
                line = line.strip()
                if not line or line.startswith(("!", "#", "[", "@@")):
                    continue
                match = DOMAIN_RULE.fullmatch(line)
                if not match:
                    if "*" in line and WILDCARD_RULE.fullmatch(line):
                        wildcards += 1
                        continue
                    raise ValueError(f"Unsupported block rule: {line[:100]}")

                anchor, domain = match[1], match[2].lower()
                if domain in allowed or domain.endswith(allowed_suffixes):
                    continue
                if anchor == "||" and domain in allowed_parents:
                    continue
                rule = f"||{domain}^" if anchor == "||" else domain
                blocklist.write(f"{rule}\n")
                written += 1

        if not written:
            raise ValueError("No Pi-hole rules found")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)

    print(f"{output}: {written:,} block rules, {len(allowed)} allowed domains excluded, "
          f"{wildcards} unsupported wildcard rules skipped")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=Path("adguard-tr.txt"), type=Path)
    parser.add_argument("--output", default=Path("pihole-tr.txt"), type=Path)
    args = parser.parse_args()
    build(args.source, args.output)
