"""Run the whole pipeline offline against the synthetic organization in tests/synth.py.

No packet leaves the machine: socket connections raise, handshakes are served from hand-written transcripts, DNS and
CNAMEs come from a fixture, the egress check is a stub, and the clock is fixed so outputs are reproducible.
"""
import contextlib
import csv
import itertools
import json
import os
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "pqtls"))
sys.path.insert(0, HERE)
import cloud_http  # noqa: E402,F401
import join  # noqa: E402
import netcheck  # noqa: E402
import probe  # noqa: E402
import report  # noqa: E402
import synth  # noqa: E402
import tiers  # noqa: E402


def _no_net(*a, **k):
    raise OSError("network disabled in tests")


socket.socket.connect = _no_net
socket.socket.connect_ex = _no_net
socket.create_connection = _no_net


@contextlib.contextmanager
def offline(d, egress_ip="203.0.113.7", calls=None, crash_after=None):
    """Patch every network touch point for the duration."""
    with open(f"{d}/dns_fixture.json") as f:
        fx = json.load(f)
    tr = synth.transcripts()
    clock = itertools.count()
    saved = (probe.openssl_ok, probe.handshake, probe.leaf_info, netcheck.vantage, netcheck.cymru, time.sleep, tiers.now,
             socket.gethostbyname_ex, socket.getaddrinfo, join.cname)
    state = {"n": 0}

    def handshake(ip, port, sni, args, timeout=12):
        name = next(n for n, a in tiers.CHECKS if a == args)
        state["n"] += 1
        if crash_after and state["n"] > crash_after: raise KeyboardInterrupt("simulated crash")
        if calls is not None: calls.append((ip, port, name))
        return tr.get((ip, port, sni, name), "TIMEOUT")

    def leaf_info(out):
        if "New, TLSv" not in out and "Protocol  :" not in out: return {}
        return {"leaf_sha256": "ab" * 32, "subject": "CN=synthetic", "issuer": "CN=Synthetic CA", "not_after": "Jan 1 00:00:00 2030 GMT",
                "key_alg": "rsaEncryption", "key_bits": "2048", "sig_alg": "sha256WithRSAEncryption"}

    def vantage(scope, forbid_asns=(), families=(4,), timeout=15):
        v = {"ok": True, "ip": egress_ip, "asn": 64496, "as_name": "TEST-EGRESS", "text": f"{egress_ip} AS64496 TEST-EGRESS"}
        if scope.inside_allow(egress_ip): v.update(ok=False, reason="egress is inside the scope")
        elif 64496 in set(forbid_asns): v.update(ok=False, reason="egress AS64496 is listed in --forbid-asn")
        return v

    def gh(host):
        ips = fx["dns"].get(host)
        if ips: return (host, [], ips)
        raise socket.gaierror(socket.EAI_NONAME, "not in fixture")

    def gai(host, port, *a, **k):
        ips = fx["dns"].get(host)
        if not ips: raise socket.gaierror(socket.EAI_NONAME, "not in fixture")
        return [(socket.AF_INET6 if ":" in i else socket.AF_INET, socket.SOCK_STREAM, 6, "", (i, port)) for i in ips]

    def fixed_now():
        return f"2026-01-15T10:{next(clock) // 60 % 60:02d}:{next(clock) % 60:02d}-08:00"

    saved_env = {k: os.environ.pop(k) for k in ("CENSYS_PAT", "CENSYS_ORG_ID", "SHODAN_API_KEY") if k in os.environ}
    probe.openssl_ok = lambda: (True, "OpenSSL 3.5.0 (test)")
    probe.handshake, probe.leaf_info = handshake, leaf_info
    netcheck.vantage, netcheck.cymru = vantage, (lambda ips, timeout=60: {ip: (64500, "", "SYNTHETIC-NET") for ip in ips})
    time.sleep, tiers.now, socket.gethostbyname_ex, socket.getaddrinfo = (lambda s: None), fixed_now, gh, gai
    join.cname = lambda host: fx["cnames"].get(host, "")
    try:
        yield
    finally:
        (probe.openssl_ok, probe.handshake, probe.leaf_info, netcheck.vantage, netcheck.cymru, time.sleep, tiers.now,
         socket.gethostbyname_ex, socket.getaddrinfo, join.cname) = saved
        os.environ.update(saved_env)


def run(d, enriched=False, report_args=()):
    """Inputs -> probe -> (enriched: synthetic third-party data) -> join -> report. Returns the report stem."""
    synth.write_inputs(d)
    with offline(d):
        probe.main(["--targets", f"{d}/targets.csv", "--scope", f"{d}/scope.txt", "--out", d, "--gap", "1"])
        jargs = ["--dir", d, "--scope", f"{d}/scope.txt"]
        if enriched:
            write_third_party(d)
            jargs += ["--external-name", "ExampleRatings"]
        join.main(jargs)
        os.environ["PQTLS_TODAY"] = "2026-01-15"
        report.main(["--dir", d, "--name", "Example Org", "--out", f"{d}/report", "--author", "the example assessor",
                     *report_args])
    return f"{d}/report/ExampleOrg_PQ_readiness_2026-01-15"


def write_third_party(d):
    """Synthetic Censys/Shodan and external findings, as vantage.py and an export would produce them."""
    rows = tiers.read_csv(f"{d}/probe_results.csv")
    with open(f"{d}/vantage_3p.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["ip", "port", "sni", "cs_versions", "cs_kex_group", "cs_pqc_groups", "cs_seen", "cs_pq",
                                       "sh_versions", "sh_kex_groups", "sh_seen", "sh_pq", "looked_up"])
        for r in rows:
            pq = r["pq_posture"].startswith("PQ_HYBRID")
            reached = r["tier"] != "NO_HANDSHAKE"
            cs = (str(pq) if reached else "") if r["ip"] != "198.51.100.21" else "False"  # one disagreement on purpose
            sh = str(pq) if reached else ("False" if r["ip"] == "198.51.100.30" else "")  # Shodan reached a dark one
            w.writerow([r["ip"], r["port"], r["sni"], "tlsv1_3" if reached else "", "", "", "2026-01-10" if cs else "", cs,
                        "TLSv1.3" if sh else "", "", "2026-01-11" if sh else "", sh, "2026-01-15"])
    with open(f"{d}/external_tls_findings.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["evidence_key", "observed", "grade", "messages", "last_seen", "pq_flag"])
        w.writerow(["old.example.org:443", "198.51.100.25:443", "F", "SSLv3 enabled", "2026-01-05", "False"])
        w.writerow(["www.example.org:443", "198.51.100.20:443", "A", "", "2026-01-05", "True"])
        w.writerow(["status.example.org:443", "192.0.2.30:443", "A", "", "2026-01-05", "False"])  # a cloud name only it knows
    for name, st in (("censys", "used"), ("shodan", "used")):
        tiers.record_source(d, name, st, "synthetic")
