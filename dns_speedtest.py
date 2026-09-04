#!/usr/bin/env python3
"""DNS-Resolver-Benchmark. Misst RTT gegen oeffentliche Resolver ueber UDP/53.

Nur stdlib: DNS-Pakete werden direkt gebaut und geparst, kein dig/dnspython noetig.
"""

import argparse
import json
import random
import socket
import statistics
import struct
import sys
import time

# name, ipv4, notiz
RESOLVERS = [
    ("Cloudflare",            "1.1.1.1",         "no-log, unfiltered"),
    ("Cloudflare Malware",    "1.1.1.2",         "malware-block"),
    ("Google",                "8.8.8.8",         "unfiltered"),
    ("Quad9",                 "9.9.9.9",         "malware-block, DNSSEC"),
    ("Quad9 unsecured",       "9.9.9.10",        "no filter, no DNSSEC"),
    ("OpenDNS",               "208.67.222.222",  "Cisco"),
    ("AdGuard",               "94.140.14.14",    "ads+tracker-block"),
    ("AdGuard unfiltered",    "94.140.14.140",   "no filter"),
    ("dns0.eu",               "193.110.81.0",    "EU, non-profit"),
    ("dns0.eu ZERO",          "193.110.81.9",    "aggressiv gefiltert"),
    ("Mullvad",               "194.242.2.2",     "no-log, SE"),
    ("ControlD",              "76.76.2.0",       "unfiltered"),
    ("DNS.WATCH",             "84.200.69.80",    "DE, no-log"),
    ("dnsforge.de",           "176.9.93.198",    "DE, ads-block"),
    ("Digitale Ges. CH",      "185.95.218.42",   "CH, no-log"),
    ("CZ.NIC ODVR",           "193.17.47.1",     "CZ, DNSSEC"),
    ("UncensoredDNS",         "91.239.100.100",  "DK"),
    ("Level3",                "4.2.2.1",         "Lumen"),
    ("Comodo Secure",         "8.26.56.26",      "malware-block"),
]

# Domains fuer den uncached-Test: zufaelliges Label davor erzwingt echte Rekursion.
UNCACHED_DOMAINS = [
    "google.com", "cloudflare.com", "wikipedia.org",
    "github.com", "amazon.com", "microsoft.com",
]
CACHED_DOMAIN = "google.com"      # bei jedem Resolver garantiert heiss
DNSSEC_PROBE = "dnssec-failed.org"  # validierende Resolver -> SERVFAIL
FILTER_PROBE = "doubleclick.net"    # blockende Resolver -> NXDOMAIN oder 0.0.0.0

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
          4: "NOTIMP", 5: "REFUSED"}


def build_query(qname, qtype=1):
    qid = random.randrange(0, 65536)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD gesetzt
    labels = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".") if p)
    return qid, header + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def _skip_name(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def parse_response(data, qid):
    """-> (rcode, anzahl_answers, erste_a_adresse|None) oder None bei fremdem Paket."""
    if len(data) < 12:
        return None
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if rid != qid:
        return None
    rcode = flags & 0xF
    off = 12
    try:
        for _ in range(qd):
            off = _skip_name(data, off) + 4
        first_a = None
        for _ in range(an):
            off = _skip_name(data, off)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if rtype == 1 and rdlen == 4 and first_a is None:
                first_a = socket.inet_ntoa(data[off:off + 4])
            off += rdlen
    except (IndexError, struct.error):
        return rcode, an, None
    return rcode, an, first_a


def query(ip, qname, timeout, qtype=1):
    """-> (rtt_ms, rcode, first_a) oder (None, None, None) bei Timeout."""
    qid, pkt = build_query(qname, qtype)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    deadline = time.perf_counter() + timeout
    try:
        t0 = time.perf_counter()
        sock.sendto(pkt, (ip, 53))
        while True:
            left = deadline - time.perf_counter()
            if left <= 0:
                return None, None, None
            sock.settimeout(left)
            data, _ = sock.recvfrom(4096)
            res = parse_response(data, qid)
            if res is None:
                continue  # verspaetete oder gespoofte Antwort, ignorieren
            return (time.perf_counter() - t0) * 1000, res[0], res[2]
    except (socket.timeout, OSError):
        return None, None, None
    finally:
        sock.close()


def local_resolvers():
    out = []
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                if line.startswith("nameserver"):
                    ip = line.split()[1]
                    if ":" not in ip:
                        out.append(("lokal (resolv.conf)", ip, "Router/Provider"))
    except OSError:
        pass
    return out


def pct(values, p):
    if not values:
        return float("nan")
    vs = sorted(values)
    k = min(len(vs) - 1, int(round((p / 100) * (len(vs) - 1))))
    return vs[k]


def probe_features(ip, timeout):
    """DNSSEC-Validierung und Ad-Filter mit je einer Query pruefen."""
    _rtt, rcode, _ip = query(ip, DNSSEC_PROBE, timeout)
    dnssec = "?" if rcode is None else ("ja" if rcode == 2 else "nein")

    _rtt, rcode, addr = query(ip, FILTER_PROBE, timeout)
    if rcode is None:
        ads = "?"
    elif rcode == 3 or addr in ("0.0.0.0", "127.0.0.1"):
        ads = "block"
    else:
        ads = "pass"
    return dnssec, ads


def run(servers, rounds, timeout, warmup=True):
    results = {ip: {"name": n, "note": note, "cached": [], "uncached": [],
                    "loss": 0, "sent": 0, "rcodes": set()}
               for n, ip, note in servers}

    total = rounds + (1 if warmup else 0)
    for rnd in range(total):
        counting = not (warmup and rnd == 0)
        order = list(servers)
        random.shuffle(order)  # verhindert systematische Bevorzugung
        domain = random.choice(UNCACHED_DOMAINS)
        nonce = "%08x" % random.randrange(0, 2 ** 32)
        for _n, ip, _note in order:
            r = results[ip]
            for kind, qname in (("cached", CACHED_DOMAIN),
                                ("uncached", f"{nonce}.{domain}")):
                rtt, rcode, _a = query(ip, qname, timeout)
                if not counting:
                    continue
                r["sent"] += 1
                if rtt is None:
                    r["loss"] += 1
                else:
                    r[kind].append(rtt)
                    r["rcodes"].add(rcode)
        done = rnd + 1 - (1 if warmup else 0)
        label = "warmup" if not counting else f"Runde {done}/{rounds}"
        print(f"\r{label} ...", end="", file=sys.stderr, flush=True)
    print("\r" + " " * 30 + "\r", end="", file=sys.stderr)

    for _n, ip, _note in servers:
        r = results[ip]
        if r["uncached"] or r["cached"]:
            r["dnssec"], r["ads"] = probe_features(ip, timeout)
        else:
            r["dnssec"] = r["ads"] = "-"
    return results


def summarize(results):
    rows = []
    for ip, r in results.items():
        c, u = r["cached"], r["uncached"]
        alive = bool(u)
        rows.append({
            "name": r["name"], "ip": ip, "note": r["note"],
            "cached_med": statistics.median(c) if c else float("nan"),
            "uncached_med": statistics.median(u) if u else float("nan"),
            "min": min(c) if c else float("nan"),
            "p95": pct(c, 95) if c else float("nan"),
            "loss_pct": 100.0 * r["loss"] / r["sent"] if r["sent"] else 100.0,
            "dnssec": r["dnssec"], "ads": r["ads"],
            "refused": 5 in r["rcodes"],
            "alive": alive,
        })
    rows.sort(key=lambda x: (not x["alive"], x["loss_pct"] >= 50,
                             x["uncached_med"] if x["uncached_med"] == x["uncached_med"]
                             else 9e9))
    return rows


def num(v, width):
    return f"{'-':>{width}}" if v != v else f"{v:{width}.1f}"


def print_table(rows):
    w = max(len(r["name"]) for r in rows) + 1
    head = (f"{'Resolver':<{w}} {'IP':<16} {'cached':>8} {'uncach':>8} "
            f"{'min':>7} {'p95':>7} {'loss':>6}  {'DNSSEC':<7} {'Ads':<6} Notiz")
    print(head)
    print("-" * len(head))
    for i, r in enumerate(rows):
        mark = "*" if i < 3 and r["alive"] and r["loss_pct"] == 0 else " "
        cells = [num(r["cached_med"], 8), num(r["uncached_med"], 8),
                 num(r["min"], 7), num(r["p95"], 7)]
        print(f"{mark}{r['name']:<{w - 1}} {r['ip']:<16} "
              f"{cells[0]} {cells[1]} {cells[2]} {cells[3]} "
              f"{r['loss_pct']:5.0f}%  {r['dnssec']:<7} {r['ads']:<6} {r['note']}")
    print()
    best = [r for r in rows if r["alive"] and r["loss_pct"] == 0]
    if best:
        b = best[0]
        print(f"Schnellster (uncached): {b['name']} ({b['ip']})  "
              f"{b['uncached_med']:.1f} ms, cached {b['cached_med']:.1f} ms")
        c = min(best, key=lambda r: r["cached_med"])
        if c["ip"] != b["ip"]:
            print(f"Schnellster (cached):   {c['name']} ({c['ip']})  "
                  f"{c['cached_med']:.1f} ms, uncached {c['uncached_med']:.1f} ms")
        print("Alle Zeiten in ms. cached = RTT zum Resolver, "
              "uncached = volle Rekursion (zufaelliges Subdomain-Label).")
    else:
        print("Kein Resolver hat verlustfrei geantwortet.")


def main():
    ap = argparse.ArgumentParser(description="Findet den schnellsten DNS-Resolver.")
    ap.add_argument("-n", "--rounds", type=int, default=10,
                    help="Messrunden pro Resolver (default 10)")
    ap.add_argument("-t", "--timeout", type=float, default=1.5,
                    help="Timeout je Query in Sekunden (default 1.5)")
    ap.add_argument("--only", help="Kommaliste von IPs oder Namensteilen")
    ap.add_argument("--add", action="append", default=[],
                    help="Zusaetzlicher Resolver, Format name=IP (mehrfach)")
    ap.add_argument("--no-local", action="store_true",
                    help="lokalen Resolver aus /etc/resolv.conf weglassen")
    ap.add_argument("--json", action="store_true", help="Ergebnis als JSON")
    args = ap.parse_args()

    servers = list(RESOLVERS)
    if not args.no_local:
        servers = local_resolvers() + servers
    for spec in args.add:
        name, _, ip = spec.partition("=")
        servers.append((name or ip, ip or name, "manuell"))

    if args.only:
        pats = [p.strip().lower() for p in args.only.split(",")]
        servers = [s for s in servers
                   if any(p in s[0].lower() or p in s[1] for p in pats)]

    seen, uniq = set(), []
    for s in servers:
        if s[1] not in seen:
            seen.add(s[1])
            uniq.append(s)

    if not uniq:
        sys.exit("Keine Resolver ausgewaehlt.")

    print(f"{len(uniq)} Resolver, {args.rounds} Runden, "
          f"{args.rounds * 2 + 2} Queries pro Resolver\n", file=sys.stderr)
    rows = summarize(run(uniq, args.rounds, args.timeout))

    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print_table(rows)


if __name__ == "__main__":
    main()
