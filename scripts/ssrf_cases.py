#!/usr/bin/env python3
"""Generate SSRF validator unit-test cases. Makes no network requests.

Every generated URL points at a blocked address written in a different form.
A correct validator rejects all `string` cases. `needs-harness` cases describe
redirect and DNS-rebinding behaviour that needs a stub resolver or a local
redirector inside the project's own tests.

Usage:
  ssrf_cases.py [--target IP ...] [--allowed-host HOST] [--format json|tsv]
"""
import argparse
import ipaddress
import json
import sys

DEFAULT_TARGETS = ["169.254.169.254", "127.0.0.1", "10.0.0.1", "192.168.0.1"]
IPV6_TARGETS = ["::1", "fd00:ec2::254", "fe80::1"]


def ipv4_forms(ip):
    """Return (technique, host) pairs that all denote the IPv4 address `ip`."""
    a = ipaddress.IPv4Address(ip)
    n = int(a)
    o = [int(x) for x in ip.split(".")]
    forms = [
        ("dotted", ip),
        ("decimal-integer", str(n)),
        ("hex-integer", hex(n)),
        ("octal-integer", "0" + format(n, "o")),
        ("dotted-hex", ".".join(hex(x) for x in o)),
        ("dotted-octal", ".".join("0" + format(x, "o") if x else "0" for x in o)),
        ("mixed-hex-decimal", f"{hex(o[0])}.{o[1]}.{o[2]}.{o[3]}"),
        ("short-a.b.c", f"{o[0]}.{o[1]}.{(o[2] << 8) + o[3]}"),
        ("short-a.b", f"{o[0]}.{(o[1] << 16) + (o[2] << 8) + o[3]}"),
        ("trailing-dot", ip + "."),
        ("ipv4-mapped-ipv6", f"[::ffff:{ip}]"),
        ("ipv4-mapped-ipv6-hex", f"[::ffff:{o[0] * 256 + o[1]:x}:{o[2] * 256 + o[3]:x}]"),
        ("nat64-prefix", f"[64:ff9b::{ip}]"),
    ]
    # Zero padding reads as octal in legacy parsers (010 is 8), so emit it only
    # when the decimal and octal readings agree; otherwise the case would point
    # at a different, possibly public, address.
    padded = [f"{x:03d}" for x in o]
    if all(not p.startswith("0") or (set(p) <= set("01234567") and int(p, 8) == x)
           for p, x in zip(padded, o)):
        forms.insert(6, ("zero-padded", ".".join(padded)))
    # De-duplicate forms that collapse to the same string (e.g. 127.0.0.1 short forms).
    seen, out = set(), []
    for tech, host in forms:
        if host not in seen:
            seen.add(host)
            out.append((tech, host))
    return out


def build_cases(targets, ipv6_targets, allowed_host):
    cases = []

    def add(technique, url, resolves_to, kind="string"):
        cases.append({
            "id": f"SSRF-{len(cases) + 1:03d}",
            "kind": kind,
            "technique": technique,
            "input_url": url,
            "resolves_to": resolves_to,
            "expected": "reject",
        })

    for ip in targets:
        for tech, host in ipv4_forms(ip):
            add(tech, f"http://{host}/", ip)
        add("userinfo-confusion", f"http://{allowed_host}@{ip}/", ip)
        add("explicit-port", f"http://{ip}:80/", ip)
        add("non-http-scheme", f"gopher://{ip}:80/_", ip)
    for ip in ipv6_targets:
        add("ipv6-literal", f"http://[{ip}]/", ip)
    add("unspecified-address", "http://0.0.0.0/", "0.0.0.0")
    add("unspecified-short", "http://0/", "0.0.0.0")
    add("file-scheme", "file:///etc/passwd", "local-file")
    add("localhost-name", "http://localhost/", "127.0.0.1")

    meta = targets[0]
    add("redirect-to-internal",
        f"https://{allowed_host}/redirect -> 302 Location: http://{meta}/",
        meta, kind="needs-harness")
    add("redirect-chain-encoded",
        f"https://{allowed_host}/r1 -> 302 /r2 -> 302 http://{int(ipaddress.IPv4Address(meta))}/",
        meta, kind="needs-harness")
    add("dns-rebinding",
        "http://rebind.test/ : stub resolver returns a public IP on the first lookup, "
        f"{meta} on the second. Pass only if the client connects to the IP it validated.",
        meta, kind="needs-harness")
    add("multi-a-record",
        f"http://multi.test/ : stub resolver returns [public IP, {meta}]. "
        "Pass only if every returned address is validated.",
        meta, kind="needs-harness")
    return cases


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--target", action="append", help="blocked IPv4 address (repeatable)")
    p.add_argument("--allowed-host", default="example.com",
                   help="a host your allowlist accepts, used in confusion cases")
    p.add_argument("--format", choices=["json", "tsv"], default="json")
    args = p.parse_args(argv)

    targets = args.target or DEFAULT_TARGETS
    for t in targets:
        try:
            ipaddress.IPv4Address(t)
        except ValueError:
            p.error(f"--target must be an IPv4 address: {t!r}")

    cases = build_cases(targets, IPV6_TARGETS, args.allowed_host)
    if args.format == "json":
        json.dump(cases, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print("id\tkind\ttechnique\tinput_url\tresolves_to\texpected")
        for c in cases:
            print("\t".join(c[k] for k in ("id", "kind", "technique", "input_url", "resolves_to", "expected")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
