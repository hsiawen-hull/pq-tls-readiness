#!/usr/bin/env python3
"""Post-quantum TLS readiness report for one organization (Markdown + CSV), from a joined run directory.

Reads pqc_posture.csv, passive_only.csv, dns.csv, sources.json and (if present) cloud_http.csv and
external_tls_findings.csv. Never opens probe_results.csv or probe_raw.jsonl except to confirm the join is current.

Every sentence that depends on an outside source (Censys, Shodan, an external findings file) is built from
sources.json, so a report from a run without them names none of them and says the results are single-vantage.

The report names the organization's own hosts: mark and share it accordingly (--tlp). --deny-terms refuses to write
either file if any listed term (for example another client's name) appears in the Markdown or the CSV.

Usage: report.py --dir <run dir> --name "<organization>" --out <dir> [--author "..."] [--tlp TLP:AMBER]
                 [--deny-terms FILE] [--drop drop.csv] [--discovery-note "..."] [--guidance <dir>]
"""
import argparse
import collections
import csv
import datetime
import hashlib
import io
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tiers as T  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PLAIN = {k: v["label"] for k, v in T.TIERS.items()}
MEANS = {k: (v["meaning"], v["nsa"]) for k, v in T.TIERS.items()}
CURVE = {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
SRC, _DNS, SSL3 = {}, {}, {}


# ---- source-dependent text ---------------------------------------------------------------------------------------------
def third_party():
    return T.third_party(SRC)


def key_text():
    u = third_party()
    t = ("Key — 3rd party verification lists the outside sources whose own scan agrees with our result for that "
         f"service: {', '.join(f'**{c}** = {n}' for c, n, _, _ in u)}. A source is absent when it had no record for "
         "the service or disagreed (disagreements are listed under \"Comparison with other external vantages\").")
    sc = [n for _, n, _, k in u if k in ("censys", "shodan")]
    if sc:
        t += (f" {T.join_names(sc)} scan{'s' if len(sc) == 1 else ''} by address without a hostname, so on an address "
              f"serving several names {'it describes' if len(sc) == 1 else 'they describe'} the default site.")
    return t


def verify(r):
    return ", ".join(c for c, _, k, _ in third_party() if r.get(k) == "agree") or "—"


def table_head():
    tp = bool(third_party())
    return ["| Service | Posture | Protocols answered | Group chosen | ML-KEM-1024 | What to do |" + (" 3rd party verification |" if tp else ""),
            "|---|---|---|---|---|---|" + ("---|" if tp else "")]


def table_row(r):
    return (f"| {label(r['sni'], r['ip'], r['port'], T.base(r['pq_posture']) != 'NO_HANDSHAKE')} | {posture(r)} | {protocols(r)} | "
            f"{group(r)} | {'yes' if '+MLKEM1024' in r['pq_posture'] else 'no'} | {md(T.actions(r)[0])} |"
            + (f" {verify(r)} |" if third_party() else ""))


def intercept_text(rows):
    live = [r for r in rows if T.base(r["pq_posture"]) != "NO_HANDSHAKE"]
    unv = sum(1 for r in live if (r.get("path_check") or "").startswith("unverified"))
    t = ("- We checked for TLS interception on our path: certificates that chain to a CA our test machine trusts and match "
         "the service's name (or address) verified normally")
    if T.used(SRC, "interception_reference"):
        t += (", and other certificates (device-issued, self-signed or mismatched) were compared with what Censys has "
              "recorded for the same address. A match there corroborates, but does not prove, a clean path.")
    else:
        t += (". Other certificates (device-issued, self-signed or mismatched) can only be checked against an outside "
              "record of what the device serves, and none was available for this report.")
    t += " This check cannot see interception by an inspection CA that the test machine itself trusts."
    if unv:
        t += (f" {unv} service{'s' if unv != 1 else ''} presented a certificate that could not be compared, so "
              f"interception on our path was not ruled out for {'it' if unv == 1 else 'them'}.")
    k = sum(1 for r in live if not r.get("path_check"))
    if k:
        t += (f" {k} service{'s' if k != 1 else ''} returned no certificate we could check, so "
              f"{'it was' if k == 1 else 'they were'} not covered by this check.")
    return t


def crosscheck_text():
    u = third_party()
    if not u:
        return ("- No outside scan data was used for this report, so our handshakes were not cross-checked against "
                "another vantage. They come from a single location: a service that did not answer may still be reachable "
                "from elsewhere, and a re-check from a second location is how to confirm it.")
    names = [n for _, n, _, _ in u]; one = len(names) == 1
    return (f"- {T.join_names(names)} scan{'s' if one else ''} from {'its' if one else 'their'} own network{'' if one else 's'} "
            f"at {'its' if one else 'their'} own times. {'Its' if one else 'Their'} existing records were read (no extra "
            "traffic to your hosts) and compared with our result for each service we tested: the \"3rd party verification\" "
            "column lists the sources that agree, and any disagreement is listed under \"Comparison with other external "
            "vantages\". Our handshakes are the result; the outside sources are a check on it.")


# ---- per-row rendering -------------------------------------------------------------------------------------------------
def md(s):
    """Target-controlled text (names, redirect targets, CNAMEs) goes into Markdown tables: neutralise the syntax."""
    return re.sub(r"([\\|`*_\[\]<>#])", r"\\\1", str(s)).replace("\n", " ").replace("\r", " ")


def cell(v):
    """CSV cell safe to open in a spreadsheet: text starting with = + - @ (or a tab/CR) is prefixed with ' so it is
    never evaluated as a formula."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def vendor(p):
    c = p.get("cname", "")
    return md(c) if c else "not identified from DNS"


def older(r):
    """Plain-language list of the older encryption our handshakes saw (+ SSLv3 reported by an external source)."""
    w, out = r.get("classical_weak", ""), []
    if "TLS1.0" in w and "TLS1.1" in w: out.append("accepts TLS 1.0 and TLS 1.1")
    elif "TLS1.0" in w: out.append("accepts TLS 1.0")
    elif "TLS1.1" in w: out.append("accepts TLS 1.1")
    m = re.search(r"PLAIN_RSA_ACCEPTED(?:\(([^)]*)\))?", w)
    if m: out.append(f"accepts RSA key transport{f' ({m.group(1)})' if m.group(1) else ''}, which has no forward secrecy")
    m = re.search(r"NO_PFS(?:\(([^)]*)\))?", w)
    if m: out.append(f"chose a cipher with no forward secrecy{f' ({m.group(1)})' if m.group(1) else ''}")
    m = re.search(r"WEAK_DH\((\d+)\)", w)
    if m: out.append(f"uses a weak {m.group(1)}-bit Diffie-Hellman group")
    s3 = SSL3.get(f"{r['ip']}:{r['port']}")
    if s3: out.append(f"{md(SRC['external'].get('name', 'an external source'))} also reports SSLv3 (last seen {md(s3)}; "
                      "OpenSSL 3 cannot test SSLv3)")
    return out


def older_ids(r):
    ssl3 = bool(SSL3.get(f"{r['ip']}:{r['port']}"))
    return ", ".join(i for i, on in (("N1", T.has_old(r) or ssl3), ("N2", T.has_rsa(r))) if on) or "N1"


def versions(r):
    return (["1.3"] if T.base(r["pq_posture"]) not in ("NO_TLS13", "NO_HANDSHAKE") else []) + T.legacy_versions(r)


def protocols(r):
    v = versions(r)
    return "TLS " + ", ".join(v) if v else "none"


def kex12(r):
    if not r.get("tls12_cipher"): return "-"
    tk = (r.get("tls12_kex") or "").split(",")
    if not tk[0]: return "RSA key transport (no forward secrecy)"
    name = tk[1].strip() if tk[0].strip() in ("ECDH", "DH") and len(tk) > 2 else tk[0].strip()
    name = CURVE.get(name, name)
    return f"{name} (TLS 1.2)" if tk[0].strip() != "DH" else f"DH {tk[1].strip()} (TLS 1.2)"


def posture(r):
    b = r["tier"]
    if b == "PQ_HYBRID_LEGACY":
        return f"Hybrid offered, but legacy fallback still accepted: TLS {', '.join(T.legacy_versions(r))} (weak)"
    if b == "NO_TLS13":
        return f"Classical key exchange over TLS {(versions(r) or ['1.2'])[0]}"
    if b == "NO_HANDSHAKE" and r.get("no_reply"):
        return f"{PLAIN[b]} ({r['no_reply']})"
    return PLAIN[b]


def group(r):
    return kex12(r) if T.base(r["pq_posture"]) == "NO_TLS13" else (CURVE.get(r["pref_group"], r["pref_group"]) or "-")


def label(host, ip, port, reached=True):
    """Name-first when the name points at the probed address; address-first otherwise, so readers look in the right place."""
    if not host:
        return f"{ip}:{port}"
    now = _DNS.get(host, [])
    if not now or ip in now:
        return f"{md(host)}:{port} ({ip})"
    verb = "answers for" if reached else "probed as"
    return f"{ip}:{port} ({verb} {md(host)}; that name currently resolves to {', '.join(now)})"


def check_manifest(d):
    m = f"{d}/posture.manifest.json"
    if not os.path.exists(m):
        sys.exit(f"{m} missing: run join.py on this run first")
    if T.read_json(m).get("probe_results.csv") != T.sha256_file(f"{d}/probe_results.csv"):
        sys.exit(f"probe_results.csv changed after join.py built the posture: re-run join.py on {d}")


def deny_hits(text, path):
    if not path: return []
    terms = [t.strip() for t in T.read_text(path).splitlines() if t.strip() and not t.startswith("#")]
    low = text.lower()
    return [t for t in terms if re.search(r"(?<![a-z0-9])" + re.escape(t.lower()) + r"(?![a-z0-9])", low)]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True); ap.add_argument("--name", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--author", default="the assessor"); ap.add_argument("--tlp", default="TLP:AMBER")
    ap.add_argument("--deny-terms", help="file of terms that must not appear in either output (one per line)")
    ap.add_argument("--drop", help="CSV ip,port,hostname of services (or hostname-only cloud names) to leave out")
    ap.add_argument("--discovery-note", default="", help="one sentence on how the service list was built")
    ap.add_argument("--guidance", default=os.path.join(os.path.dirname(HERE), "guidance"))
    a = ap.parse_args(argv)
    SRC.clear(); _DNS.clear(); SSL3.clear()  # one report per call: nothing carries over from a previous run
    check_manifest(a.dir)
    SRC.update(T.sources(a.dir))
    rows = list(T.read_csv(f"{a.dir}/pqc_posture.csv"))
    T.require_tier(rows, f"{a.dir}/pqc_posture.csv")
    if not rows: sys.exit("pqc_posture.csv has no services")
    all_rows = list(rows)
    if os.path.exists(f"{a.dir}/dns.csv"):
        for d in T.read_csv(f"{a.dir}/dns.csv"): _DNS[d["name"]] = [x for x in d["addresses"].split(";") if x]
    if T.used(SRC, "external") and os.path.exists(f"{a.dir}/external_tls_findings.csv"):
        for b in T.read_csv(f"{a.dir}/external_tls_findings.csv"):
            if "SSLv3" in b.get("messages", ""):
                SSL3[b["observed"]] = max(SSL3.get(b["observed"], ""), b.get("last_seen", ""))
    dropped = set()
    if a.drop:
        for t in T.read_csv(a.drop): dropped.add((t.get("ip", ""), t.get("port", ""), t.get("hostname", "")))
        rows = [r for r in rows if (r["ip"], r["port"], r["sni"]) not in dropped]
        if not rows: sys.exit("every service was dropped")
    passive = list(T.read_csv(f"{a.dir}/passive_only.csv")) if os.path.exists(f"{a.dir}/passive_only.csv") else []
    dropped_names = {h for _, _, h in dropped if h}
    passive = [p for p in passive if p["asset"].rsplit(":", 1)[0] not in dropped_names]
    guide = {r["id"]: r for r in T.read_csv(f"{a.guidance}/actions.csv", encoding="utf-8-sig")}
    refs = list(T.read_csv(f"{a.guidance}/references.csv", encoding="utf-8-sig"))

    base = lambda r: T.base(r["pq_posture"])  # noqa: E731
    C = collections.Counter(r["tier"] for r in rows)
    k1024 = [r for r in rows if "+MLKEM1024" in r["pq_posture"]]
    edge = [r for r in rows if T.is_edge(r["role"])]
    servers = [r for r in rows if not T.is_edge(r["role"])]
    incomplete = C["CHECKS_INCOMPLETE"]
    n = len(rows); assessed = n - C["NO_HANDSHAKE"] - incomplete
    pq_ok, mid, untested = C["PQ_FULL"], C["PQ_CLASSICAL_FALLBACK"], C["PQ_CLASSICAL_UNTESTED"]
    weak_h = C["PQ_HYBRID_LEGACY"] + C["PQ_HYBRID_SUPPORTED_NOT_PREFERRED"]
    n_old = sum(1 for r in rows if older(r))
    disagree = [r for r in rows if T.disagrees(r)]
    dates = sorted(r["probed_at"][:10] for r in rows if r.get("probed_at"))
    when = dates[0]
    span = when if dates[0] == dates[-1] else f"between {dates[0]} and {dates[-1]}"
    edge_need = any(base(r) in ("NO_TLS13", "TLS13_CLASSICAL_ONLY") for r in edge)
    order = []
    if any(T.has_old(r) for r in rows) or SSL3: order.append("N1")
    if any(T.has_rsa(r) for r in rows): order.append("N2")
    if C["NO_TLS13"]: order.append("N3")
    if C["TLS13_CLASSICAL_ONLY"] or C["PQ_HYBRID_SUPPORTED_NOT_PREFERRED"]: order.append("K1")
    if C["TLS13_CLASSICAL_ONLY"] or passive: order.append("K2")
    if mid or untested or any(r["tier"] == "PQ_HYBRID_LEGACY" for r in edge): order.append("K3")
    if any(r["tier"] == "PQ_HYBRID_LEGACY" for r in servers): order.append("K4")
    order += ["P1", "P2"] + (["P3"] if edge_need else []) + ["P4", "P5"]
    gids = [g for g in dict.fromkeys(order) if g in guide]
    today = os.environ.get("PQTLS_TODAY") or datetime.date.today().isoformat()

    L = []; w = L.append
    w(f"# Post-Quantum Encryption Readiness — {a.name}")
    w("")
    w((f"**{a.tlp}** — for {a.name} IT and security staff only. " if a.tlp else "") +
      f"Prepared {today} by {a.author}. Severity: **Info** (readiness, not a vulnerability).")
    w("")
    w("## Summary")
    w("")
    w((f"We checked how {assessed} of {n} internet-facing TLS services at {a.name} negotiate encryption keys, and "
       if assessed != n else f"We checked how {n} internet-facing TLS services at {a.name} negotiate encryption keys, and ") +
      "whether they use the new hybrid post-quantum key exchange (ML-KEM combined with X25519). "
      f"**{pq_ok} of {assessed}** {'uses' if pq_ok == 1 else 'use'} post-quantum key exchange with no fallback in our "
      f"tests: {'it negotiates' if pq_ok == 1 else 'they negotiate'} the hybrid and refuse{'s' if pq_ok == 1 else ''} every "
      "older protocol and classical-only TLS 1.3 offer we made. "
      + (f"{mid} {'is' if mid == 1 else 'are'} post-quantum with a classical fallback: current clients get the hybrid, but a "
         "client offering only classical groups still gets classical key exchange. " if mid else "")
      + (f"{untested} {'offers' if untested == 1 else 'offer'} the hybrid with no older protocol answering, but at least one "
         "fallback check gave no clear answer, so a classical fallback is not ruled out. " if untested else "")
      + (f"{incomplete} {'service' if incomplete == 1 else 'services'} answered TLS but the post-quantum checks did not "
         "complete; re-run them. " if incomplete else "")
      + (f"{weak_h} more {'offers' if weak_h == 1 else 'offer'} the hybrid but still {'accepts' if weak_h == 1 else 'accept'} "
         f"TLS 1.2 or older (or {'chooses' if weak_h == 1 else 'choose'} a classical group first), so clients that do not use "
         f"the hybrid get classical sessions; {'it is' if weak_h == 1 else 'these are'} counted as weak. " if weak_h else "")
      + (f"{len(k1024)} also {'accepts' if len(k1024) == 1 else 'accept'} the stronger ML-KEM-1024 hybrid that CNSA 2.0 "
         "requires for national security systems. " if k1024 else "")
      + (f"{n_old} {'service still accepts' if n_old == 1 else 'services still accept'} older encryption; see \"Older "
         "encryption still accepted\"." if n_old else ""))
    w("")
    w("Why it matters: traffic recorded today with classical key exchange could be decrypted later by a large quantum "
      "computer (\"harvest now, decrypt later\"). Hybrid post-quantum key exchange closes that gap for new sessions. "
      "The post-quantum findings are for planning; the older encryption listed separately should be rated through your "
      "usual vulnerability process.")
    w("")
    w("| Key-exchange posture | Services |")
    w("|---|---|")
    w(f"| {PLAIN['PQ_FULL']} | {C['PQ_FULL']} |")  # always shown, even at 0
    for k in T.ORDER[1:]:
        if C[k]: w(f"| {PLAIN[k]} | {C[k]} |")
    w("")
    w("**What each line means**")
    w("")
    w("| Line | In plain terms | NSA compliant? |")
    w("|---|---|---|")
    for k in T.ORDER:
        if k == "PQ_FULL" or C[k]: w(f"| {PLAIN[k]} | {MEANS[k][0]} | {MEANS[k][1]} |")
    w("")
    w("\"NSA compliant\" means the CNSA 2.0 end state: TLS 1.3 only, ML-KEM-1024 key exchange, no classical fallback, and "
      "ML-DSA certificates. CNSA 2.0 binds US national security systems; for other organizations it is shown as the "
      "long-term target (P5).")
    w("")
    if edge:
        w("## Firewall and VPN edge")
        w("")
        e_ok = sum(r["tier"] == "PQ_FULL" for r in edge); e_weak = sum(r["tier"] == "PQ_HYBRID_LEGACY" for r in edge)
        e_mid = sum(r["tier"] == "PQ_CLASSICAL_FALLBACK" for r in edge); e_unt = sum(r["tier"] == "PQ_CLASSICAL_UNTESTED" for r in edge)
        one = lambda k, s, p: s if k == 1 else p  # noqa: E731
        w(f"{e_ok} of {len(edge)} firewall/VPN services checked {one(e_ok, 'uses', 'use')} post-quantum key exchange with no fallback." +
          (f" {e_mid} {one(e_mid, 'is', 'are')} post-quantum with a classical fallback." if e_mid else "") +
          (f" {e_unt} {one(e_unt, 'offers', 'offer')} the hybrid with no older protocols; classical-only clients were not tested."
           if e_unt else "") +
          (f" {e_weak} {one(e_weak, 'offers', 'offer')} the hybrid but still {one(e_weak, 'accepts', 'accept')} older "
           f"protocols, so {one(e_weak, 'it remains', 'they remain')} exposed to a classical fallback." if e_weak else "") +
          (" Addresses that answer for the same device were checked as a sample rather than one by one."
           if any(T.is_sample(r["role"]) for r in edge) else ""))
        w("")
        for x in table_head(): w(x)
        for r in edge: w(table_row(r))
        w("")
        if third_party(): w(key_text()); w("")
    w("## Servers and applications")
    w("")
    for x in table_head(): w(x)
    srt = ["NO_TLS13", "TLS13_CLASSICAL_ONLY", "PQ_HYBRID_SUPPORTED_NOT_PREFERRED", "PQ_HYBRID_LEGACY", "CHECKS_INCOMPLETE",
           "NO_HANDSHAKE", "PQ_CLASSICAL_UNTESTED", "PQ_CLASSICAL_FALLBACK", "PQ_FULL"]
    for r in sorted(servers, key=lambda r: (srt.index(r["tier"]), r["sni"] or r["ip"])): w(table_row(r))
    w("")
    if third_party(): w(key_text()); w("")
    oldrows = [r for r in rows if older(r)]
    if oldrows:
        w("## Older encryption still accepted")
        w("")
        w("These services still accept encryption that is weak today, before any quantum computer: older protocol "
          "versions, or key exchange with no forward secrecy (one stolen server key would decrypt every recorded "
          "session). Fixing these comes before post-quantum work. Rate each through your usual vulnerability process.")
        w("")
        w("| Service | What we observed | Guidance |")
        w("|---|---|---|")
        for r in sorted(oldrows, key=lambda r: (not T.is_edge(r["role"]), r["sni"] or r["ip"])):
            o = "; ".join(older(r))
            w(f"| {label(r['sni'], r['ip'], r['port'], base(r) != 'NO_HANDSHAKE')} | {o[0].upper() + o[1:]} | {older_ids(r)} |")
        w("")
    if passive:
        http_f = f"{a.dir}/cloud_http.csv"
        cls = {r["host"]: r for r in T.read_csv(http_f)} if os.path.exists(http_f) else {}
        name = lambda p: p["asset"].rsplit(":", 1)[0]  # noqa: E731
        groups = {"service": [], "redirect": [], "unreachable": [], "unresolved": [], "unchecked": [], "not_contacted": [],
                  "in_scope": []}
        for p in sorted(passive, key=name):
            c = cls.get(name(p), {}).get("cloud_class")
            c = {"not_authorized": "not_contacted", "denied": "not_contacted"}.get(c, c)
            groups[c if c in groups else ("unchecked" if cls else "service")].append(p)
        listed = [p for p in passive if p not in groups["unresolved"]]
        w("## Hosted elsewhere (cloud, vendor or partner)")
        w("")
        w(f"{len(listed)} names from discovery resolve outside the address ranges tested for {a.name}: they are hosted "
          "elsewhere (cloud, vendor or partner). We did not test their encryption: whoever hosts them controls their TLS, so "
          "this report states no post-quantum result for them. Confirm each provider's post-quantum roadmap (K2). Addresses "
          "change, so they are listed by name; the provider shown is the name's public DNS CNAME, and ownership of each "
          "name was not verified.")
        if cls:
            cloud_when = min(r["checked_at"][:10] for r in cls.values())
            w("")
            w(f"On {cloud_when} each name authorized for it received at most a few header-only web requests (no page content, "
              "no redirect followed) to tell real services from names that only forward visitors elsewhere or no longer answer.")
        w("")
        if cls: w(f"### Services ({len(groups['service'])})"); w("")
        w("| Hostname | Provider (DNS CNAME) |")
        w("|---|---|")
        for p in groups["service"]: w(f"| {md(name(p))} | {vendor(p)} |")
        w("")
        if groups["redirect"]:
            w(f"### Redirect-only names ({len(groups['redirect'])})")
            w("")
            w("These names only send visitors to another address. The connection is still encrypted by the platform that "
              "answers for the name (listed under vendor), so that platform's roadmap covers them.")
            w("")
            w("| Hostname | Redirects to | Provider (DNS CNAME) |")
            w("|---|---|---|")
            for p in groups["redirect"]:
                w(f"| {md(name(p))} | {md(cls[name(p)]['location'].split('?')[0][:90])} | {vendor(p)} |")
            w("")
        if groups["unreachable"]:
            w(f"### Not responding ({len(groups['unreachable'])})")
            w("")
            w("These names are still in public DNS but did not return a usable web response when checked (timeout or a "
              "hosting-platform error). If the service behind a name has been retired, remove the DNS record: a stale "
              "record left pointing at a hosting platform can sometimes be claimed by someone else.")
            w("")
            w("| Hostname | Observed | Provider (DNS CNAME) |")
            w("|---|---|---|")
            for p in groups["unreachable"]:
                r = cls[name(p)]; e = r["error"].replace(" (twice)", "")
                obs = (f"HTTP {r['status']}" if r["status"] else ("no response (timeout)" if e == "timeout" else f"no response ({md(e)})")) \
                    + (", on two checks" if "(twice)" in r["error"] else "")
                w(f"| {md(name(p))} | {obs} | {vendor(p)} |")
            w("")
        if groups["in_scope"]:
            w(f"### Now inside the tested ranges ({len(groups['in_scope'])})")
            w("")
            w("When the web check ran, these names resolved inside the tested ranges, so they were skipped there; test them "
              "with the probe instead.")
            w("")
            w("| Hostname | Provider (DNS CNAME) |")
            w("|---|---|")
            for p in groups["in_scope"]: w(f"| {md(name(p))} | {vendor(p)} |")
            w("")
        if groups["not_contacted"]:
            w(f"### Not contacted ({len(groups['not_contacted'])})")
            w("")
            w("These names were not authorized for the web check (or resolve into excluded ranges), so it is not known "
              "whether they are real services.")
            w("")
            w("| Hostname | Provider (DNS CNAME) |")
            w("|---|---|")
            for p in groups["not_contacted"]: w(f"| {md(name(p))} | {vendor(p)} |")
            w("")
        if groups["unchecked"]:
            w(f"### Not checked ({len(groups['unchecked'])})")
            w("")
            w("These names are not in the web-check results (added after it ran), so it is not known whether they are real "
              "services.")
            w("")
            w("| Hostname | Provider (DNS CNAME) |")
            w("|---|---|")
            for p in groups["unchecked"]: w(f"| {md(name(p))} | {vendor(p)} |")
            w("")
    if disagree:
        w("## Comparison with other external vantages")
        w("")
        tpn = [n for _, n, _, _ in third_party()]
        w("Our handshakes are the authoritative result in this report. "
          f"{T.join_names(tpn)} {'is an additional vantage' if len(tpn) == 1 else 'are additional vantages'} on the same "
          f"services. On {len(disagree)} service{'s' if len(disagree) != 1 else ''} at least one of them disagrees. A source "
          "that reports no post-quantum support where we saw it negotiated most often scanned before it was enabled, did "
          "not offer the hybrid group, or reached a different site on a shared address. Where a source completed a TLS "
          "handshake and we did not, the service is filtered from our vantage or has changed since that source scanned "
          "it. Each is listed so it can be re-checked:")
        w("")
        cols = {"external": "external_pq", "censys": "censys_pq", "shodan": "shodan_pq"}
        for r in disagree:
            seen = "TLS completed, " if base(r) == "NO_HANDSHAKE" else ""
            say = lambda v: "no record" if v in ("", None) else seen + ("supported" if v in (True, "True") else  # noqa: E731
                                                                         ("no post-quantum" if seen else "not seen"))
            w(f"- {label(r['sni'], r['ip'], r['port'], base(r) != 'NO_HANDSHAKE')}: our handshake — {posture(r)}; "
              + "; ".join(f"{c} — {say(r.get(cols[k]))}" for c, _, _, k in third_party()))
        w("")
    w("## Recommended next steps")
    w("")
    w("Ordered for this organization, from the guidance in this tool's guidance/actions.csv (the IDs used in the tables):")
    w("")
    for g in gids:
        w(f"- **{g} — {guide[g]['title']}.** {guide[g]['action']}")
    w("")
    w("## How this was measured")
    w("")
    w("### Which services were tested")
    w("")
    w(f"The services tested were supplied by the assessor and limited to the address ranges {a.name} authorized for "
      "testing." + (f" {a.discovery_note.strip()}" if a.discovery_note.strip() else ""))
    w("")
    if T.used(SRC, "discovery_names") or passive:
        w("- **Names hosted elsewhere.** Host names from discovery were looked up in public DNS (IPv4 and IPv6); names that "
          "point outside the authorized ranges are listed as hosted elsewhere, and the provider shown is the one the name's "
          "public DNS record points to (its CNAME), not a guess from the certificate or the web page.")
    sc = [n for n, k in (("Censys", "censys"), ("Shodan", "shodan")) if T.used(SRC, k)]
    if sc:
        w(f"- **Internet-wide scan records.** {T.join_names(sc)} publish{'' if len(sc) > 1 else 'es'} what "
          f"{'their' if len(sc) > 1 else 'its'} own scans of the whole internet see on each address; those existing "
          "records were read, not re-scanned.")
    if T.used(SRC, "external"):
        w(f"- **{SRC['external'].get('name', 'External findings')}.** Existing findings from this source were imported "
          "and compared with our result.")
    w("")
    w("A service that was not in the supplied list, and services on IPv6 addresses unless listed, were not covered.")
    w("")
    w("### Testing")
    w("")
    w(f"- Each service in scope received up to seven TLS handshakes {'on ' if span == when else ''}{span}, spaced seconds apart: hybrid offered first (as "
      "current browsers do), hybrid only, ML-KEM-1024 hybrid only, TLS 1.2, and three legacy checks. No web requests, "
      "logins or payloads were sent. Testing came from a single location, so a service that did not answer may still be "
      "reachable from elsewhere.")
    c13_at = [r["tls13_classical_at"] for r in all_rows if r.get("tls13_classical_at")]
    if c13_at:
        live = [r for r in rows if base(r) != "NO_HANDSHAKE"]
        hyb = [r for r in live if base(r) == "PQ_HYBRID_PREFERRED"]
        got = lambda rs: sum(bool(r.get("tls13_classical_at")) for r in rs)  # noqa: E731
        who = ("Every service" if got(live) == len(live) else "Every service that negotiated the hybrid" if got(hyb) == len(hyb)
               else f"{got(hyb)} of the {len(hyb)} services that negotiated the hybrid")
        w(f"- {who} also received a TLS 1.3 handshake offering only classical groups (X25519, P-256, P-384, P-521) on "
          f"{min(c13_at)[:10]}, to see whether clients without post-quantum support are still accepted.")
    w("- Three tiers. **Post-quantum only:** negotiates the hybrid and refuses TLS 1.2 and older as well as classical-only "
      "TLS 1.3. **Post-quantum with classical fallback:** current clients get the hybrid, but a client offering only "
      "classical groups is still accepted. **Weak:** offers the hybrid but still accepts TLS 1.2 or older. In the last two, "
      "clients that do not use the hybrid get classical sessions, which can be recorded now and decrypted later. Results "
      "describe the offers we made; a client offering other groups or versions was not tested. A refusal means the server "
      "answered our offer with a TLS alert or closed the connection after receiving it; a timeout or a failure to connect "
      "is reported as incomplete, never as refused.")
    if passive and os.path.exists(f"{a.dir}/cloud_http.csv"):
        w("- Cloud and vendor names were not tested for encryption; they received only the header-only web check above.")
    w(intercept_text(rows))
    w("")
    w("### Cross-checking")
    w("")
    w(crosscheck_text())
    w("")
    w("### Scope and severity")
    w("")
    w("- Not covered: IPsec/IKE VPN key exchange, SSH, and certificate signatures (public certificates are still RSA or "
      "ECDSA; moving to ML-DSA is a PKI planning item, P2).")
    w("- Severity is **Info**: missing post-quantum key exchange is a readiness gap, not a vulnerability, and it does not "
      "raise or lower the rating of any other finding.")
    w("")
    w("## References")
    w("")
    for r in refs:
        w(f"- {r['title']} ({r['publisher']})" + (f" — {r['url']}" if r.get("url") else ""))
    text = "\n".join(L) + "\n"

    buf = io.StringIO(newline="")
    wr = csv.writer(buf)
    wr.writerow(["service", "ip", "port", "role", "tier", "posture", "protocols_answered", "group_chosen", "older_encryption",
                 "mlkem1024", "external_pq", "censys_pq", "shodan_pq", "third_party_verification", "next_step",
                 "guidance_ids", "probed_at"])
    for r in rows:
        step, ids = T.actions(r)
        wr.writerow([cell(x) for x in (r["sni"] or r["ip"], r["ip"], r["port"], r["role"], r["tier"], posture(r), protocols(r),
                     group(r), "; ".join(older(r)), "+MLKEM1024" in r["pq_posture"], r.get("external_pq", ""),
                     r.get("censys_pq", ""), r.get("shodan_pq", ""), verify(r), step, ";".join(ids), r["probed_at"])])
    csv_text = buf.getvalue()

    hits = deny_hits(text + "\n" + csv_text, a.deny_terms)  # both outputs, before either is written
    if hits:
        sys.exit("[REFUSED] denied term(s) in the report: " + "; ".join(hits))
    os.makedirs(a.out, exist_ok=True)
    stem = f"{a.out}/{re.sub(r'[^A-Za-z0-9]+', '', a.name)}_PQ_readiness_{when}"
    T.write_text(stem + ".md", text)
    T.write_text(stem + ".csv", csv_text)
    print("wrote", stem + ".md", "and .csv")


if __name__ == "__main__":
    main()
