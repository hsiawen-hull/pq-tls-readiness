#!/usr/bin/env python3
"""Join our handshakes (probe_results.csv) with any outside sources and write the per-service posture table, the
cloud/vendor name list and a short SUMMARY.md. No traffic to any target (DNS lookups only).

Inputs in the run dir (only probe_results.csv is required):
  probe_results.csv          from probe.py
  vantage_3p.csv             from vantage.py (Censys / Shodan), optional
  external_tls_findings.csv  optional findings from another scanner or ratings service, columns:
                             evidence_key (host:port as reported), observed (ip:port), pq_flag (True/False),
                             last_seen, messages. Name the source with --external-name.
  names.txt                  optional host names from your discovery (one per line). Names that resolve (IPv4 or
                             IPv6) outside --scope are listed as hosted elsewhere (cloud, vendor or partner), with
                             the DNS CNAME shown as the likely provider. Ownership is not verified.

Names hosted elsewhere are listed, never assessed: whoever hosts them controls their TLS.
External findings are matched strictly: a record counts for a service only when its host name equals the probed name,
or when it is keyed by address and the service was probed by address. Conflicting records for one name read as unknown.
A source that was not available reads "not-used" in the agreement columns, never "no record".

Usage: join.py --dir <run dir> --scope scope.txt [--external-name NAME] [--exclude host1,host2]
Writes pqc_posture.csv, passive_only.csv, dns.csv, SUMMARY.md and posture.manifest.json (later stages refuse to run
if probe_results.csv changed after this join).
"""
import argparse
import collections
import csv
import ipaddress
import json
import os
import socket
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netcheck as N  # noqa: E402
import tiers as T  # noqa: E402

CARRY = ["tls12_cipher", "tls13_classical", "tier", "legacy", "indeterminate", "no_reply", "tls13_classical_at"]
PASSIVE_COLS = ["asset", "observed", "cname", "why_not_probed"]


def resolve(host):
    return N.resolve_all(host) or []


def cname(host):
    """Vendor attribution: the CNAME from public DNS. Certificate fields are never used for this."""
    try:
        o = subprocess.run(["dig", "+short", "+time=3", "+tries=2", "CNAME", host],
                           capture_output=True, text=True, timeout=15).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return ""
    return o[0].rstrip(".") if o else ""


def agreement(theirs, ours, reached=True):
    if theirs in ("", None): return "no-record"
    if not reached: return "theirs-only-reachable"  # we got no handshake but they hold a TLS record
    theirs = theirs in (True, "True")
    return "agree" if theirs == ours else ("ours-only" if ours else "theirs-only")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True); ap.add_argument("--scope", required=True); ap.add_argument("--deny")
    ap.add_argument("--external-name", default="External findings")
    ap.add_argument("--exclude", default="", help="comma-separated host names to leave out of the cloud list")
    a = ap.parse_args(argv)
    scope = N.Scope(a.scope, a.deny)
    excl = {x.strip().lower() for x in a.exclude.split(",") if x.strip()}
    probe = list(T.read_csv(f"{a.dir}/probe_results.csv"))
    T.require_tier(probe, f"{a.dir}/probe_results.csv")

    ext_f = f"{a.dir}/external_tls_findings.csv"
    ext = list(T.read_csv(ext_f)) if os.path.exists(ext_f) else []
    T.record_source(a.dir, "external", "used" if ext else "not configured",
                    f"{len(ext)} records" if ext else "no external_tls_findings.csv", name=a.external_name)
    vp = {}
    if os.path.exists(f"{a.dir}/vantage_3p.csv"):
        vp = {(v["ip"], v["port"], v["sni"]): v for v in T.read_csv(f"{a.dir}/vantage_3p.csv")}
    src = T.sources(a.dir)
    na = lambda name, v: v if T.used(src, name) else "not-used"  # noqa: E731

    epq = collections.defaultdict(lambda: collections.defaultdict(set))  # observed ip:port -> host -> {flags}
    for b in ext:
        epq[b["observed"]][b["evidence_key"].rsplit(":", 1)[0].lower().strip("[]")].add(b["pq_flag"] == "True")
    probed = {f"{p['ip']}:{p['port']}" for p in probe}

    out = []
    for p in probe:
        hp, host = f"{p['ip']}:{p['port']}", p["sni"]
        ours = T.base(p["pq_posture"]) in ("PQ_HYBRID_PREFERRED", "PQ_HYBRID_SUPPORTED_NOT_PREFERRED")
        recs = epq.get(hp, {})
        flags = recs.get(host.lower()) if host else recs.get(p["ip"])  # same name, or address-keyed for an address probe
        eflag = next(iter(flags)) if flags and len(flags) == 1 else None  # conflicting records: unknown, never a pick
        reached = T.base(p["pq_posture"]) != "NO_HANDSHAKE"
        v = vp.get((p["ip"], p["port"], p["sni"]), {})
        row = {**{k: p[k] for k in ("ip", "port", "sni", "role", "pq_posture", "pref_group", "tls12_kex", "classical_weak",
                                    "cert_key", "cert_sig", "cert_not_after", "cert_issuer", "path_check")},
               "external_pq": "" if eflag is None else eflag,
               "ex_agreement": na("external", "no-record" if eflag is None else "theirs-only-reachable" if not reached
                                  else ("agree" if eflag == ours else ("ours-only" if ours else "theirs-only"))),
               "censys_pq": v.get("cs_pq", ""), "cs_agreement": na("censys", agreement(v.get("cs_pq", ""), ours, reached)),
               "shodan_pq": v.get("sh_pq", ""), "sh_agreement": na("shodan", agreement(v.get("sh_pq", ""), ours, reached)),
               "guidance_ids": "", "vantage": p["vantage"], "probed_at": p["probed_at"],
               **{k: p.get(k, "") for k in CARRY}}
        if T.used(src, "external"): row["external_name"] = a.external_name
        row["guidance_ids"] = ";".join(T.actions(row)[1])  # the same ids the report's next step cites
        row.pop("external_name", None)
        out.append(row)
    fields = list(out[0]) if out else ["ip"]
    with open(f"{a.dir}/pqc_posture.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(out)

    # cloud / vendor names: from external findings (per observed address) and from names.txt (per resolved address);
    # a name is listed when some address it uses is outside the scope and was not probed
    passive, have = [], set()
    for b in ext:
        host = b["evidence_key"].rsplit(":", 1)[0].lower()
        if b["observed"] in probed or host in excl or b["evidence_key"].lower() in have: continue
        try:
            ip = b["observed"].rsplit(":", 1)[0].strip("[]"); ipaddress.ip_address(ip)
        except ValueError:
            continue
        try:
            ipaddress.ip_address(host.strip("[]")); continue  # address-keyed record: no name to list
        except ValueError:
            pass
        if scope.inside_allow(ip): continue  # organization-hosted
        have.add(b["evidence_key"].lower())
        passive.append({"asset": b["evidence_key"], "observed": b["observed"], "cname": cname(host),
                        "why_not_probed": "hosted outside the tested ranges: listed, not probed"})
    if os.path.exists(f"{a.dir}/names.txt"):
        listed = {r["asset"].rsplit(":", 1)[0].lower() for r in passive}
        n_names = n_on = n_dead = 0
        for host in (line.strip().lower().rstrip(".") for line in T.read_text(f"{a.dir}/names.txt").splitlines()):
            if not host or host.startswith("#") or host in excl or host in listed: continue
            n_names += 1; listed.add(host)
            ips = resolve(host)
            if not ips: n_dead += 1; continue
            off = [i for i in ips if f"{i}:443" not in probed and not scope.inside_allow(i)]
            if not off: n_on += 1; continue
            passive.append({"asset": f"{host}:443", "observed": f"{off[0]}:443", "cname": cname(host),
                            "why_not_probed": "hosted outside the tested ranges (from DNS): listed, not probed"})
        T.record_source(a.dir, "discovery_names", "used", f"{n_names} names: {n_on} in scope or probed, {n_dead} "
                        f"unresolved, {n_names - n_on - n_dead} cloud/vendor")
    with open(f"{a.dir}/passive_only.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=PASSIVE_COLS); w.writeheader(); w.writerows(passive)

    at = T.now()
    with open(f"{a.dir}/dns.csv", "w", newline="") as f:  # captured once; the report renders from this, not live DNS
        w = csv.writer(f); w.writerow(["name", "addresses", "resolved_at"])
        for h in sorted({p["sni"] for p in probe if p["sni"]}):
            w.writerow([h, ";".join(resolve(h)), at])

    C = collections.Counter(r["tier"] for r in out)
    lines = [f"# Post-quantum TLS posture: run summary", "",
             f"Vantage: {out[0]['vantage'] if out else '-'} · probed {out[0]['probed_at'][:10] if out else '-'} · "
             f"{len(out)} services (our handshakes) + {len(passive)} cloud/vendor names (listed, not assessed)", "",
             "| tier | services |", "|---|---|"] + [f"| {k} | {C[k]} |" for k in T.ORDER if C[k]] + [
             "", f"ML-KEM-1024 hybrid accepted: {sum('+MLKEM1024' in r['pq_posture'] for r in out)}", "",
             "Outside sources: " + (", ".join(f"{n} ({src[k]['status']})" for _, n, _, k in T.third_party(src)) or "none used"),
             "", "## Disagreements with outside sources", ""] + [
             f"- {r['ip']}:{r['port']} {r['sni']}: ours {r['tier']}; ext {r['external_pq'] or '-'}; CS {r['censys_pq'] or '-'}; "
             f"SH {r['shodan_pq'] or '-'}" for r in out if T.disagrees(r)] + [""]
    T.write_text(f"{a.dir}/SUMMARY.md", "\n".join(lines))
    T.write_text(f"{a.dir}/posture.manifest.json", json.dumps({f: T.sha256_file(f"{a.dir}/{f}") for f in (
        "probe_results.csv", "vantage_3p.csv", "external_tls_findings.csv", "names.txt", "pqc_posture.csv",
        "passive_only.csv", "dns.csv")}, indent=1))
    print(f"joined {len(out)} services, {len(passive)} cloud/vendor names; wrote pqc_posture.csv, passive_only.csv, dns.csv, SUMMARY.md")


if __name__ == "__main__":
    main()
