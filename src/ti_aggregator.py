#!/usr/bin/env python3
"""
Threat Intelligence Aggregator (Non-AI)
=======================================
A practical blue-team Threat Intelligence (TI) aggregation toolkit.

It collects Indicators of Compromise (IOCs) from multiple heterogeneous
feeds (CSV / TXT / JSON), normalizes them into a single schema, correlates
indicators that appear across several feeds, scores their severity, and
generates ready-to-deploy blocklists plus a human-readable report.

No AI / ML is used - correlation is purely rule and frequency based.

Author : Kopanathi Kumar Bhargav
Role   : Cybersecurity Intern
Usage  : python3 ti_aggregator.py --feeds-dir ../feeds --out-dir ../output
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

# --------------------------------------------------------------------------
# Regular expressions for IOC extraction / validation
# --------------------------------------------------------------------------
RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_DOMAIN = re.compile(
    r"\b(?=.{1,253}\b)(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}\b"
)
RE_URL = re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE)
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")

# Domains that look like a domain but are really the tail of a URL/email,
# plus common false-positive TLD-less noise. Kept small on purpose.
PRIVATE_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------
def is_public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    for net in PRIVATE_NETS:
        if ip in net:
            return False
    return True


def classify_hash(value):
    v = value.strip()
    if RE_MD5.fullmatch(v):
        return "md5"
    if RE_SHA1.fullmatch(v):
        return "sha1"
    if RE_SHA256.fullmatch(v):
        return "sha256"
    return None


def valid_hash_format(value):
    return classify_hash(value) is not None


# --------------------------------------------------------------------------
# Feed parsing
# --------------------------------------------------------------------------
def extract_iocs_from_text(text):
    """Pull every recognizable IOC type out of a free-form blob of text."""
    found = defaultdict(set)

    for m in RE_URL.findall(text):
        found["url"].add(m.rstrip(".,);]"))
    for m in RE_EMAIL.findall(text):
        found["email"].add(m.lower())
    for m in RE_SHA256.findall(text):
        found["hash"].add(m.lower())
    for m in RE_SHA1.findall(text):
        found["hash"].add(m.lower())
    for m in RE_MD5.findall(text):
        found["hash"].add(m.lower())
    for m in RE_IPV4.findall(text):
        if is_public_ip(m):
            found["ip"].add(m)

    # Strip URLs/emails before hunting bare domains to cut false positives.
    scrubbed = RE_URL.sub(" ", text)
    scrubbed = RE_EMAIL.sub(" ", scrubbed)
    for m in RE_DOMAIN.findall(scrubbed):
        d = m.lower().strip(".")
        # Skip things that are actually IPs.
        if RE_IPV4.fullmatch(d):
            continue
        found["domain"].add(d)

    return found


def iter_raw_records(path):
    """Yield (raw_value, hint_type, metadata) tuples from one feed file."""
    ext = os.path.splitext(path)[1].lower()
    fname = os.path.basename(path)

    if ext == ".json":
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            try:
                data = json.load(fh)
            except json.JSONDecodeError:
                return
        # Accept either a list of objects or a dict with an "indicators" key.
        records = data.get("indicators", data) if isinstance(data, dict) else data
        if isinstance(records, list):
            for row in records:
                if isinstance(row, dict):
                    val = row.get("indicator") or row.get("value") or row.get("ioc")
                    hint = (row.get("type") or "").lower() or None
                    cat = row.get("category") or row.get("threat") or ""
                    if val:
                        yield str(val), hint, {"category": cat}
                else:
                    yield str(row), None, {}
        return

    if ext == ".csv":
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
            sample = fh.read(2048)
            fh.seek(0)
            has_header = csv.Sniffer().has_header(sample) if sample.strip() else False
            reader = csv.DictReader(fh) if has_header else csv.reader(fh)
            if has_header:
                for row in reader:
                    val = (
                        row.get("indicator")
                        or row.get("value")
                        or row.get("ioc")
                        or row.get("ip")
                        or row.get("domain")
                        or next(iter(row.values()), "")
                    )
                    hint = (row.get("type") or "").lower() or None
                    cat = row.get("category") or row.get("threat") or ""
                    if val:
                        yield str(val), hint, {"category": cat}
            else:
                for row in reader:
                    if row:
                        yield row[0], None, {}
        return

    # Fallback: plain text / STIX-ish text - scrape everything.
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            yield line, None, {}


# --------------------------------------------------------------------------
# Core aggregator
# --------------------------------------------------------------------------
class Indicator:
    __slots__ = ("value", "ioc_type", "sources", "categories", "first_seen")

    def __init__(self, value, ioc_type):
        self.value = value
        self.ioc_type = ioc_type
        self.sources = set()
        self.categories = set()
        self.first_seen = utc_now()

    @property
    def frequency(self):
        return len(self.sources)

    def severity(self):
        f = self.frequency
        if f >= 4:
            return "High"
        if f >= 2:
            return "Medium"
        return "Low"

    def to_dict(self):
        return {
            "indicator": self.value,
            "type": self.ioc_type,
            "frequency": self.frequency,
            "severity": self.severity(),
            "sources": sorted(self.sources),
            "categories": sorted(c for c in self.categories if c),
            "first_seen": self.first_seen,
        }


class Aggregator:
    def __init__(self):
        # key = (type, value)
        self.indicators = {}
        self.feeds_processed = []

    def _add(self, ioc_type, value, source, category=""):
        key = (ioc_type, value)
        ind = self.indicators.get(key)
        if ind is None:
            ind = Indicator(value, ioc_type)
            self.indicators[key] = ind
        ind.sources.add(source)
        if category:
            ind.categories.add(category)

    def ingest_file(self, path):
        source = os.path.basename(path)
        count_before = len(self.indicators)
        raw_count = 0
        for raw_value, hint, meta in iter_raw_records(path):
            raw_count += 1
            category = meta.get("category", "")
            # Extract/validate every IOC in the record text.
            blob = extract_iocs_from_text(raw_value)
            if not any(blob.values()):
                # Maybe it's a bare hash the regex blob missed? classify directly
                h = classify_hash(raw_value.strip())
                if h:
                    self._add("hash", raw_value.strip().lower(), source, category)
                continue
            for ioc_type, values in blob.items():
                for v in values:
                    self._add(ioc_type, v, source, category)
        self.feeds_processed.append(
            {"feed": source, "raw_records": raw_count}
        )
        return len(self.indicators) - count_before

    # ---- outputs ---------------------------------------------------------
    def normalized_records(self):
        return [ind.to_dict() for ind in self.indicators.values()]

    def correlated(self):
        """Indicators seen in 2+ feeds, highest frequency first."""
        rows = [i.to_dict() for i in self.indicators.values() if i.frequency >= 2]
        rows.sort(key=lambda r: (-r["frequency"], r["type"], r["indicator"]))
        return rows

    def by_type(self, ioc_type):
        return sorted(
            i.value for i in self.indicators.values() if i.ioc_type == ioc_type
        )

    def stats(self):
        counts = defaultdict(int)
        sev = defaultdict(int)
        for i in self.indicators.values():
            counts[i.ioc_type] += 1
            sev[i.severity()] += 1
        return counts, sev


# --------------------------------------------------------------------------
# Writers
# --------------------------------------------------------------------------
def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2)


def write_lines(path, lines, header=None):
    with open(path, "w", encoding="utf-8") as fh:
        if header:
            fh.write(header + "\n")
        for line in lines:
            fh.write(line + "\n")


def write_csv(path, rows, fields):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: (";".join(r[k]) if isinstance(r[k], list) else r[k])
                        for k in fields})


def generate_blocklists(agg, out_dir):
    ts = utc_now()
    # Firewall IP set
    write_lines(
        os.path.join(out_dir, "blocklist_ips.txt"),
        agg.by_type("ip"),
        header=f"# Firewall IP blocklist | generated {ts}",
    )
    # Web filter: domains + urls
    web = agg.by_type("domain") + agg.by_type("url")
    write_lines(
        os.path.join(out_dir, "blocklist_web.txt"),
        web,
        header=f"# Web filter blocklist (domains + URLs) | generated {ts}",
    )
    # EDR/AV hash blocklist
    write_lines(
        os.path.join(out_dir, "blocklist_hashes.txt"),
        agg.by_type("hash"),
        header=f"# EDR/AV hash blocklist | generated {ts}",
    )
    # JSON combined
    write_json(
        os.path.join(out_dir, "blocklists.json"),
        {
            "generated": ts,
            "ips": agg.by_type("ip"),
            "domains": agg.by_type("domain"),
            "urls": agg.by_type("url"),
            "hashes": agg.by_type("hash"),
            "emails": agg.by_type("email"),
        },
    )


def generate_report(agg, out_dir):
    counts, sev = agg.stats()
    correlated = agg.correlated()
    total = len(agg.indicators)
    lines = []
    lines.append("=" * 64)
    lines.append("     THREAT INTELLIGENCE AGGREGATOR - FINAL REPORT")
    lines.append("=" * 64)
    lines.append(f"Generated (UTC) : {utc_now()}")
    lines.append(f"Feeds processed : {len(agg.feeds_processed)}")
    for f in agg.feeds_processed:
        lines.append(f"    - {f['feed']:<28} raw records: {f['raw_records']}")
    lines.append("")
    lines.append(f"Total unique indicators : {total}")
    lines.append("-" * 64)
    lines.append("Indicators by type:")
    for t in ("ip", "domain", "url", "hash", "email"):
        lines.append(f"    {t:<8}: {counts.get(t, 0)}")
    lines.append("")
    lines.append("Severity distribution:")
    for s in ("High", "Medium", "Low"):
        lines.append(f"    {s:<8}: {sev.get(s, 0)}")
    lines.append("-" * 64)
    lines.append(f"High-priority repeated indicators (seen in 2+ feeds): "
                 f"{len(correlated)}")
    lines.append("")
    lines.append(f"{'INDICATOR':<42}{'TYPE':<8}{'FREQ':<6}{'SEVERITY'}")
    lines.append("-" * 64)
    for r in correlated[:50]:
        lines.append(
            f"{r['indicator'][:40]:<42}{r['type']:<8}"
            f"{r['frequency']:<6}{r['severity']}"
        )
    if not correlated:
        lines.append("    (no cross-feed overlaps found)")
    lines.append("=" * 64)
    lines.append("End of report.")
    report_txt = "\n".join(lines)
    with open(os.path.join(out_dir, "ti_report.txt"), "w", encoding="utf-8") as fh:
        fh.write(report_txt)
    return report_txt


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Threat Intelligence Aggregator (Non-AI)"
    )
    parser.add_argument("--feeds-dir", default="../feeds",
                        help="Directory containing IOC feed files")
    parser.add_argument("--out-dir", default="../output",
                        help="Directory to write outputs to")
    args = parser.parse_args(argv)

    feeds_dir = os.path.abspath(args.feeds_dir)
    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)

    if not os.path.isdir(feeds_dir):
        print(f"[!] Feeds directory not found: {feeds_dir}")
        return 1

    feed_files = [
        os.path.join(feeds_dir, f)
        for f in sorted(os.listdir(feeds_dir))
        if f.lower().endswith((".csv", ".txt", ".json"))
    ]
    if not feed_files:
        print(f"[!] No feed files (.csv/.txt/.json) in {feeds_dir}")
        return 1

    agg = Aggregator()
    print("[*] Threat Intelligence Aggregator starting...")
    print(f"[*] Loading {len(feed_files)} feed(s) from {feeds_dir}\n")
    for path in feed_files:
        added = agg.ingest_file(path)
        print(f"  [+] Parsed {os.path.basename(path):<28} new indicators: {added}")

    print("\n[*] Normalizing & correlating indicators...")
    write_json(os.path.join(out_dir, "normalized_iocs.json"),
               {"generated": utc_now(), "indicators": agg.normalized_records()})
    write_csv(os.path.join(out_dir, "correlated_iocs.csv"),
              agg.correlated(),
              ["indicator", "type", "frequency", "severity", "sources",
               "categories", "first_seen"])

    print("[*] Generating blocklists...")
    generate_blocklists(agg, out_dir)

    print("[*] Writing final report...\n")
    report = generate_report(agg, out_dir)
    print(report)
    print(f"\n[*] All outputs written to: {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
