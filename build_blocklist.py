#!/usr/bin/env python3
"""Build the combined Turkish AdGuard Home subscription (GPL-3.0)."""

import argparse
import concurrent.futures
import json
import re
import urllib.request
from pathlib import Path


HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/"
SOURCES = {
    "gambling": HAGEZI + "gambling.txt",
    "turk_bahis": "https://raw.githubusercontent.com/omerdduran/turk-adfilter/main/turk-adfilter-bahis.txt",
    "adult": HAGEZI + "nsfw.txt",
    "social": HAGEZI + "social.txt",
    "threats": HAGEZI + "tif.medium.txt",
    "services": "https://adguardteam.github.io/HostlistsRegistry/assets/services.json",
}
SERVICES = {"discord", "telegram", "twitch", "youtube"}
LOCAL_DOMAINS = {
    "iddaa.com",
    "nesine.com",
    "bilyoner.com",
    "misli.com",
    "oley.com",
    "birebin.com",
    "millipiyangoonline.com",
    "piyangosepeti.com.tr",
    "ebayi.org",
    "ebayi.tjk.org",
    "hipodrom.com",
    "bitalih.com",
    "atyarisi.com",
    "altiliganyan.com",
    "sonduzluk.com",
    "ekuri.com",
    "eksisozluk.com",
    "kizlarsoruyor.com",
    "forum.donanimhaber.com",
}
WHATSAPP_DOMAINS = {"wa.me", "whatsapp.com", "whatsapp.net", "whatsappbrand.com"}
DNS_RULE = re.compile(r"\|\|?[a-z0-9_.*-]+\^", re.ASCII | re.IGNORECASE)
LIMIT = 40 * 1024 * 1024


def fetch(source, url):
    request = urllib.request.Request(url, headers={"User-Agent": "Turkiye-DNS-Blocklist/1.0"})
    with urllib.request.urlopen(request, timeout=45) as response:
        payload = response.read(LIMIT + 1)

    if len(payload) > LIMIT:
        raise ValueError(f"{source}: source exceeds {LIMIT} bytes")
    return payload.decode("utf-8-sig")


def domain_rules(source, content):
    rules = set()
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith(("!", "#", "[")):
            continue
        if DNS_RULE.fullmatch(line):
            rules.add(line.lower())
        elif source != "turk_bahis":
            raise ValueError(f"{source}: unexpected rule format: {line[:100]}")

    if not rules:
        raise ValueError(f"{source}: no DNS rules found")
    return rules


def service_rules(content):
    services = {
        service["id"]: service["rules"] for service in json.loads(content)["blocked_services"]
    }
    return set().union(*(domain_rules(service, "\n".join(services[service])) for service in SERVICES))


def build(output):
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(SOURCES)) as executor:
        downloads = {
            source: executor.submit(fetch, source, url) for source, url in SOURCES.items()
        }
        contents = {source: download.result() for source, download in downloads.items()}

    rules = {f"||{domain}^" for domain in LOCAL_DOMAINS}
    for source, content in contents.items():
        extracted = service_rules(content) if source == "services" else domain_rules(source, content)
        print(f"{source}: {len(extracted):,} DNS rules")
        rules.update(extracted)

    allowed = {f"@@||{domain}^" for domain in WHATSAPP_DOMAINS}
    exact_anchors = "|", "||"
    rules.difference_update(f"{anchor}{domain}^" for anchor in exact_anchors for domain in WHATSAPP_DOMAINS)

    header = [
        "[Adblock Plus 2.0]",
        "! Title: Türkiye Kapsamlı DNS Engel Listesi",
        "! Description: Bahis ve İddaa, yetişkin içerik, sosyal medya, oltalama ve zararlı siteler. WhatsApp izinli.",
        "! License: GPL-3.0. See https://www.gnu.org/licenses/gpl-3.0.txt",
        "! Sources: HaGeZi DNS Blocklists, Turk-AdFilter, AdGuard Host Lists Registry.",
        "! HaGeZi: https://github.com/hagezi/dns-blocklists",
        "! Turk-AdFilter: https://github.com/omerdduran/turk-adfilter",
        "! AdGuard: https://github.com/AdguardTeam/HostlistsRegistry",
        "! Expires: 1 day",
        f"! Blocking rules: {len(rules)}",
        f"! Allow rules: {len(allowed)}",
        "!",
    ]
    temporary = output.with_name(f".{output.name}.tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as file:
        file.write("\n".join(header + sorted(allowed) + sorted(rules)) + "\n")
    temporary.replace(output)
    print(f"{output}: {len(rules):,} block rules, {len(allowed)} allow rules, {output.stat().st_size:,} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=Path("adguard-tr.txt"), type=Path)
    build(parser.parse_args().output)
