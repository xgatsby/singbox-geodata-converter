#!/usr/bin/env python3
"""Convert Xray GeoSite/GeoIP protobuf DAT files to sing-box Rule Set JSON."""
import argparse, hashlib, ipaddress, json, pathlib, sys
from collections import defaultdict

COUNTRIES = ("jp", "mm", "ph")
DOMAIN_FIELDS = {0: "domain_keyword", 1: "domain_regex", 2: "domain_suffix", 3: "domain"}
EXPECTED = {
    "geosite.dat": "73b54304118b6ecda262b87833e63d78f09474f24cc4b1c3794154e724cc76ce",
    "geoip.dat": "dc719cdff86006b40da233ca2baf0e7ca5f5a68a886688a8494190424ffb95cf",
}

def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""): h.update(chunk)
    return h.hexdigest()

def fields(buf):
    i, n = 0, len(buf)
    def varint():
        nonlocal i
        value, shift = 0, 0
        while True:
            if i >= n or shift >= 70: raise ValueError("Malformed protobuf varint")
            b = buf[i]; i += 1; value |= (b & 127) << shift
            if not b & 128: return value
            shift += 7
    while i < n:
        key = varint(); number, wire = key >> 3, key & 7
        if not number: raise ValueError("Invalid protobuf field number 0")
        if wire == 0: value = varint()
        elif wire == 1:
            if i + 8 > n: raise ValueError("Truncated fixed64")
            value = buf[i:i+8]; i += 8
        elif wire == 2:
            size = varint()
            if i + size > n: raise ValueError("Truncated length-delimited field")
            value = buf[i:i+size]; i += size
        elif wire == 5:
            if i + 4 > n: raise ValueError("Truncated fixed32")
            value = buf[i:i+4]; i += 4
        else: raise ValueError(f"Unsupported protobuf wire type {wire}")
        yield number, wire, value

def nested(data, wanted):
    return [v for no, wt, v in fields(data) if no == wanted and wt == 2]

def scalar(data, wanted, default=None):
    vals = [v for no, wt, v in fields(data) if no == wanted and wt == 0]
    return vals[-1] if vals else default

def text(data, wanted, default=""):
    vals = nested(data, wanted)
    return vals[-1].decode("utf-8", "strict") if vals else default

def parse_geosite(path):
    result, attrs = {}, 0
    for entry in nested(pathlib.Path(path).read_bytes(), 1):
        code = text(entry, 1).lower()
        if not code: raise ValueError("GeoSite entry without code")
        rules = defaultdict(set)
        for item in nested(entry, 2):
            kind, value = scalar(item, 1, -1), text(item, 2)
            if kind not in DOMAIN_FIELDS: raise ValueError(f"{code}: unsupported domain type {kind}")
            if value: rules[DOMAIN_FIELDS[kind]].add(value)
            attrs += len(nested(item, 3))
        result[code] = {k: sorted(v) for k, v in rules.items() if v}
    if not result: raise ValueError("No GeoSite entries: invalid/empty GeoSiteList")
    return result, attrs

def parse_geoip(path):
    result = {}
    for entry in nested(pathlib.Path(path).read_bytes(), 1):
        code = text(entry, 1).lower()
        if not code: raise ValueError("GeoIP entry without code")
        if scalar(entry, 3, 0): raise ValueError(f"{code}: reverse_match cannot be safely flattened to positive ip_cidr")
        v4, v6 = set(), 0
        for item in nested(entry, 2):
            packed_values = nested(item, 1); prefix = scalar(item, 2)
            if not packed_values or prefix is None: raise ValueError(f"{code}: malformed CIDR")
            packed = packed_values[-1]
            if len(packed) == 16: v6 += 1; continue
            if len(packed) != 4 or prefix > 32: raise ValueError(f"{code}: invalid IPv4 CIDR")
            v4.add(str(ipaddress.ip_network((packed, prefix), strict=False)))
        result[code] = {"ip_cidr": sorted(v4), "_ipv6_dropped": v6}
    if not result: raise ValueError("No GeoIP entries: invalid/empty GeoIPList")
    return result

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--geosite", required=True); p.add_argument("--geoip", required=True)
    p.add_argument("--output", default="dist"); p.add_argument("--verify-pinned-sha256", action="store_true")
    a = p.parse_args()
    hashes = {"geosite.dat": digest(a.geosite), "geoip.dat": digest(a.geoip)}
    if a.verify_pinned_sha256:
        for name in hashes:
            if hashes[name] != EXPECTED[name]: raise ValueError(f"SHA-256 mismatch {name}: {hashes[name]}")
    sites, attr_count = parse_geosite(a.geosite); ips = parse_geoip(a.geoip)
    out = pathlib.Path(a.output); out.mkdir(parents=True, exist_ok=True)
    report = {"source_sha256": hashes, "outputs": {}, "geosite_attribute_records_not_mapped": attr_count}
    for country in COUNTRIES:
        if country not in sites or country not in ips: raise ValueError(f"Missing source code {country}")
        variants = (("geosite", {k:v for k,v in sites[country].items() if v}),
                    ("geoip-v4", {"ip_cidr": ips[country]["ip_cidr"]}))
        for kind, rules in variants:
            if not rules or not any(rules.values()): raise ValueError(f"Refusing empty {kind}-{country}")
            stem = f"{kind}-{country}"
            doc = {"version": 5, "rules": [rules]}
            (out / f"{stem}.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
            report["outputs"][stem] = {k:len(v) for k,v in rules.items()}
        report["outputs"][f"geoip-v4-{country}"]["ipv6_entries_dropped"] = ips[country]["_ipv6_dropped"]
    (out / "conversion-report.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    try: main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr); sys.exit(1)
