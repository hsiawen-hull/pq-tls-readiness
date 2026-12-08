#!/usr/bin/env python3
"""Offline tests for pq-tls-readiness. No packet leaves the machine (see tests/pipeline.py).

  python3 -m unittest discover -s tests -v
  python3 tests/test_pqtls.py --update-example     (regenerate examples/sample-run after an intended change)
"""
import csv
import filecmp
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pipeline  # noqa: E402  (patches sockets on import)
import synth  # noqa: E402
from pipeline import join, netcheck, probe, report, tiers  # noqa: E402

ROOT = os.path.dirname(HERE)
EXAMPLE = os.path.join(ROOT, "examples", "sample-run")


def rows(fn):
    with open(fn) as f:
        return list(csv.DictReader(f))


def read(fn):
    with open(fn) as f:
        return f.read()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqtls-")

    def tearDown(self):
        shutil.rmtree(self.tmp)


class Parsing(unittest.TestCase):
    def test_sslv3_origin_line_reads_as_tls12(self):
        r = tiers.parse(synth.OK12_LEGACY_ORIGIN.format(c="AES256-SHA"))
        self.assertTrue(r["ok"]); self.assertEqual(r["version"], "TLSv1.2"); self.assertEqual(r["cipher"], "AES256-SHA")

    def test_timeout_marker_survives_trim(self):
        self.assertTrue(tiers.parse(tiers.trim("TIMEOUT\nCONNECTED(00000003)\n"))["timeout"])

    def test_classical13_timeout_is_not_refusal(self):
        self.assertEqual(tiers.classical13({"tls13_classical": tiers.parse("TIMEOUT")}), "")
        self.assertEqual(tiers.classical13({"tls13_classical": tiers.parse(synth.A40)}), "no")

    def test_actions_ids_match_text(self):
        text, ids = tiers.actions({"tier": "PQ_HYBRID_LEGACY", "role": "edge-vpn", "classical_weak": "PLAIN_RSA_ACCEPTED(X)",
                                   "pq_posture": "PQ_HYBRID_PREFERRED"})
        self.assertEqual(ids, ["N2", "K3"]); self.assertTrue(all(i in text for i in ids))

    def test_every_cited_id_exists_in_guidance(self):
        g = {r["id"] for r in rows(os.path.join(ROOT, "guidance", "actions.csv"))}
        cited = set(tiers.GUIDANCE_ID.findall(read(os.path.join(ROOT, "pqtls", "tiers.py")) + read(os.path.join(ROOT, "pqtls", "report.py"))))
        self.assertLessEqual(cited, g)
        refs = {r["id"] for r in rows(os.path.join(ROOT, "guidance", "references.csv"))}
        self.assertLessEqual({x for r in rows(os.path.join(ROOT, "guidance", "actions.csv")) for x in r["references"].split(";")}, refs)

    def test_cymru_parser(self):
        import socket as s
        resp = (b"Bulk mode; whois.cymru.com\nAS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n"
                b"64500 | 198.51.100.7 | 198.51.100.0/24 | US | arin | 2001-01-01 | EXAMPLE-NET, US\n"
                b"NA | 192.0.2.1 | NA | | | | NA\n")

        class FakeSock:
            def __init__(self): self.d = [resp, b""]
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def sendall(self, b): pass
            def recv(self, n): return self.d.pop(0)
        saved = s.create_connection
        s.create_connection = lambda *a, **k: FakeSock()
        try:
            out = netcheck.cymru(["198.51.100.7", "192.0.2.1"])
        finally:
            s.create_connection = saved
        self.assertEqual(out["198.51.100.7"][0], 64500); self.assertEqual(out["192.0.2.1"][0], None)

    def test_path_check(self):
        self.assertEqual(netcheck.path_check("198.51.100.1", 443, 0, "aa", lookup=None)[0], "trusted")
        self.assertEqual(netcheck.path_check("198.51.100.1", 443, 18, "aa", lookup=lambda i, p: None)[0], "unverified")
        self.assertEqual(netcheck.path_check("198.51.100.1", 443, 18, "aa", lookup=lambda i, p: {"aa"})[0], "device")
        with self.assertRaises(netcheck.InterceptionError):
            netcheck.path_check("198.51.100.1", 443, 18, "aa", lookup=lambda i, p: {"bb"})


class Hardening(Base):
    def test_cidr_with_host_bits_is_rejected(self):
        p = f"{self.tmp}/s.txt"
        with open(p, "w") as f: f.write("198.51.100.42/24\n")
        with self.assertRaises(SystemExit): netcheck.Scope(p)
        with open(p, "w") as f: f.write("198.51.100.42\n198.51.100.64/26\n")
        sc = netcheck.Scope(p)
        self.assertTrue(sc.contains("198.51.100.42")); self.assertFalse(sc.contains("198.51.100.43"))

    def test_nonzero_exit_is_not_a_handshake(self):
        self.assertFalse(tiers.parse(synth.t13() + "\nRC=1")["ok"])
        self.assertTrue(tiers.parse(synth.t13() + "\nRC=0")["ok"])

    def test_markdown_and_spreadsheet_escaping(self):
        self.assertEqual(report.md("a\\|b"), "a\\\\\\|b")  # backslash escaped before the pipe
        self.assertEqual(report.cell("=HYPERLINK(1)"), "'=HYPERLINK(1)"); self.assertEqual(report.cell("ok"), "ok")

    def test_egress_fails_closed_when_ipv6_undetermined(self):
        sc_file = f"{self.tmp}/s.txt"
        with open(sc_file, "w") as f: f.write("198.51.100.0/24\n2001:db8:1::/48\n")
        saved = (netcheck.egress_ip, netcheck.cymru)
        def eg(fam, timeout=15):
            if fam == 6: raise OSError("no v6 route")
            return "203.0.113.7"
        netcheck.egress_ip, netcheck.cymru = eg, (lambda ips, timeout=60: {i: (64496, "", "X") for i in ips})
        try:
            v = netcheck.vantage(netcheck.Scope(sc_file), families=(4, 6))
        finally:
            netcheck.egress_ip, netcheck.cymru = saved
        self.assertFalse(v["ok"]); self.assertIn("IPv6", v["reason"])

    def test_cloud_check_contacts_only_authorized_checked_addresses(self):
        import cloud_http
        d = f"{self.tmp}/c"; os.makedirs(d)
        with open(f"{d}/passive_only.csv", "w") as f:
            f.write("asset,observed,cname,why_not_probed\n" + "".join(f"{h}:443,,,x\n" for h in
                    ("ok.example.net", "notlisted.example.net", "sneaky.example.net", "dual.example.net")))
        with open(f"{d}/scope.txt", "w") as f: f.write("198.51.100.0/24\n2001:db8:1::/48\n")
        with open(f"{d}/auth.txt", "w") as f: f.write("ok.example.net\nsneaky.example.net\ndual.example.net\n")
        dns = {"ok.example.net": ["192.0.2.10"], "notlisted.example.net": ["192.0.2.11"],
               "sneaky.example.net": ["192.0.2.12", "198.51.100.9"], "dual.example.net": ["192.0.2.13", "2001:db8:1::5"]}
        contacted = []
        saved = (cloud_http.head, netcheck.resolve_all, netcheck.vantage, cloud_http.time.sleep)
        cloud_http.head = lambda host, address, verify, timeout=10: (contacted.append((host, address)) or (200, ""))
        netcheck.resolve_all = lambda h: dns.get(h, [])
        netcheck.vantage = lambda scope, forbid_asns=(), families=(4,), timeout=15: {"ok": True, "text": "T"}
        cloud_http.time.sleep = lambda s: None
        try:
            cloud_http.main(["--dir", d, "--scope", f"{d}/scope.txt", "--authorized", f"{d}/auth.txt"])
        finally:
            cloud_http.head, netcheck.resolve_all, netcheck.vantage, cloud_http.time.sleep = saved
        self.assertEqual(contacted, [("ok.example.net", "192.0.2.10")])  # pinned to the checked address
        got = {r["host"]: r["cloud_class"] for r in rows(f"{d}/cloud_http.csv")}
        self.assertEqual(got, {"ok.example.net": "service", "notlisted.example.net": "not_authorized",
                               "sneaky.example.net": "in_scope", "dual.example.net": "in_scope"})
        with self.assertRaises(SystemExit):
            cloud_http.main(["--dir", d, "--scope", f"{d}/scope.txt", "--authorized", f"{d}/auth.txt", "--gap", "0"])

    def test_external_record_for_other_vhost_is_not_attributed(self):
        d = f"{self.tmp}/b"; pipeline.run(d)
        with open(f"{d}/external_tls_findings.csv", "w") as f:
            f.write("evidence_key,observed,grade,messages,last_seen,pq_flag\n"
                    "other.example.org:443,198.51.100.20:443,A,,2026-01-05,True\n"
                    "portal.example.org:443,198.51.100.21:443,A,,2026-01-05,True\n"
                    "portal.example.org:443,198.51.100.21:443,A,,2026-01-06,False\n")
        with pipeline.offline(d):
            join.main(["--dir", d, "--scope", f"{d}/scope.txt", "--external-name", "X"])
        p = {r["ip"]: r for r in rows(f"{d}/pqc_posture.csv")}
        self.assertEqual(p["198.51.100.20"]["external_pq"], "")  # record for another name on the same address
        self.assertEqual(p["198.51.100.21"]["external_pq"], "")  # conflicting records: unknown, not a pick

    def test_resume_refuses_a_different_egress(self):
        d = f"{self.tmp}/r"; synth.write_inputs(d)
        with pipeline.offline(d, crash_after=10), self.assertRaises(KeyboardInterrupt):
            probe.main(["--targets", f"{d}/targets.csv", "--scope", f"{d}/scope.txt", "--out", d])
        with pipeline.offline(d, egress_ip="203.0.113.99"), self.assertRaises(SystemExit) as cm:
            probe.main(["--targets", f"{d}/targets.csv", "--scope", f"{d}/scope.txt", "--out", d])
        self.assertIn("different egress", str(cm.exception))

    def test_truncated_raw_line_does_not_break_reparse(self):
        d = f"{self.tmp}/r"; synth.write_inputs(d)
        with pipeline.offline(d):
            probe.main(["--targets", f"{d}/targets.csv", "--scope", f"{d}/scope.txt", "--out", d])
        with open(f"{d}/probe_raw.jsonl", "a") as f: f.write('{"at": "2026-01-1')
        probe.reparse(d)


class Probe(Base):
    def probe(self, d, calls=None, crash_after=None, extra=()):
        synth.write_inputs(d)
        with pipeline.offline(d, calls=calls, crash_after=crash_after):
            probe.main(["--targets", f"{d}/targets.csv", "--scope", f"{d}/scope.txt", "--out", d, "--gap", "1", *extra])

    def test_every_tier_and_weakness(self):
        d = f"{self.tmp}/r"; self.probe(d)
        got = {(r["ip"], r["port"], r["sni"]): r for r in rows(f"{d}/probe_results.csv")}
        for k, (t, weak) in synth.expected().items():
            self.assertEqual(got[k]["tier"], t, k)
            for wk in weak: self.assertIn(wk, got[k]["classical_weak"], k)
        self.assertEqual(got[("198.51.100.30", "443", "")]["no_reply"], "timed out")
        self.assertEqual(got[("198.51.100.31", "8443", "files.example.org")]["no_reply"], "connection refused")
        self.assertTrue(got[("198.51.100.40", "10443", "")]["path_check"].startswith("unverified"))

    def test_out_of_scope_target_never_contacted(self):
        calls = []; d = f"{self.tmp}/r"; self.probe(d, calls=calls)
        self.assertNotIn(synth.OUTSIDE[0], {c[0] for c in calls})
        self.assertNotIn(synth.OUTSIDE[0], {r["ip"] for r in rows(f"{d}/probe_results.csv")})

    def test_egress_inside_scope_refused(self):
        d = f"{self.tmp}/r"; synth.write_inputs(d)
        with pipeline.offline(d, egress_ip="198.51.100.200"), self.assertRaises(SystemExit):
            probe.main(["--targets", f"{d}/targets.csv", "--scope", f"{d}/scope.txt", "--out", d])

    def test_forbidden_egress_asn_refused(self):
        d = f"{self.tmp}/r"
        with self.assertRaises(SystemExit): self.probe(d, extra=("--forbid-asn", "64496"))

    def test_gap_floor_and_missing_scope(self):
        d = f"{self.tmp}/r"; synth.write_inputs(d)
        for args in (["--targets", f"{d}/targets.csv", "--scope", f"{d}/scope.txt", "--out", d, "--gap", "0.2"],
                     ["--targets", f"{d}/targets.csv", "--out", d]):
            with self.assertRaises(SystemExit): probe.main(args)

    def test_only_rejects_unknown_check_before_network(self):
        d = f"{self.tmp}/r"; calls = []; synth.write_inputs(d)
        with pipeline.offline(d, calls=calls), self.assertRaises(SystemExit):
            probe.main(["--targets", f"{d}/targets.csv", "--scope", f"{d}/scope.txt", "--out", d, "--only", "tls13classical"])
        self.assertEqual(calls, [])

    def test_live_rows_equal_reparse(self):
        d = f"{self.tmp}/r"; self.probe(d)
        live = {(r["ip"], r["port"], r["sni"]): r for r in rows(f"{d}/probe_results.csv")}
        probe.reparse(d)
        again = {(r["ip"], r["port"], r["sni"]): r for r in rows(f"{d}/probe_results.csv")}
        for k in live:
            for c in probe.DERIVED: self.assertEqual(live[k][c], again[k][c], (k, c))

    def test_crash_then_resume_matches_clean_run(self):
        clean, crashed = f"{self.tmp}/clean", f"{self.tmp}/crashed"
        self.probe(clean)
        with self.assertRaises(KeyboardInterrupt): self.probe(crashed, crash_after=3 * len(tiers.CHECKS) + 2)
        self.assertEqual(len(rows(f"{crashed}/probe_results.csv")), 3)
        self.probe(crashed)
        strip = lambda rs: sorted(tuple((k, v) for k, v in r.items() if k not in ("probed_at", "tls13_classical_at")) for r in rs)  # noqa: E731
        self.assertEqual(strip(rows(f"{clean}/probe_results.csv")), strip(rows(f"{crashed}/probe_results.csv")))


class Report(Base):
    def test_basic_tier_names_no_outside_source(self):
        md = read(pipeline.run(f"{self.tmp}/b") + ".md")
        for w in ("Censys", "Shodan", "3rd party", "ExampleRatings"): self.assertNotIn(w, md)
        self.assertIn("No outside scan data was used", md)
        self.assertIn("none was available for this report", md)
        self.assertIn("1 service presented a certificate that could not be compared", md)
        self.assertIn("2 offer the hybrid with no older protocol answering, but at least one fallback check gave no clear", md)
        self.assertIn("1 service answered TLS but the post-quantum checks did not complete", md)
        p = rows(f"{self.tmp}/b/pqc_posture.csv")
        self.assertTrue(all(r["ex_agreement"] == r["cs_agreement"] == r["sh_agreement"] == "not-used" for r in p))

    def test_enriched_tier_same_tiers_plus_cross_check(self):
        b, e = f"{self.tmp}/b", f"{self.tmp}/e"
        pipeline.run(b); md = read(pipeline.run(e, enriched=True) + ".md")
        tb = {(r["ip"], r["port"], r["sni"]): r["tier"] for r in rows(f"{b}/pqc_posture.csv")}
        te = {(r["ip"], r["port"], r["sni"]): r["tier"] for r in rows(f"{e}/pqc_posture.csv")}
        self.assertEqual(tb, te)
        self.assertIn("**EXT** = ExampleRatings, **CS** = Censys, **SH** = Shodan", md)
        self.assertIn("## Comparison with other external vantages", md)
        self.assertIn("ExampleRatings also reports SSLv3", md)
        self.assertIn("status.example.org", md)  # cloud name known only to the external source
        self.assertIn("Shodan completed TLS here when last scanned", md)

    def test_csv_ids_equal_next_step_ids(self):
        stem = pipeline.run(f"{self.tmp}/b")
        for r in rows(stem + ".csv"):
            self.assertEqual(r["guidance_ids"], ";".join(dict.fromkeys(tiers.GUIDANCE_ID.findall(r["next_step"]))))

    def test_deny_terms_cover_the_csv(self):
        d = f"{self.tmp}/b"; pipeline.run(d)
        p = rows(f"{d}/pqc_posture.csv"); p[0]["role"] = "edge-shared-with-Other-Client"
        with open(f"{d}/pqc_posture.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(p[0])); w.writeheader(); w.writerows(p)
        with open(f"{d}/deny.txt", "w") as f: f.write("Other-Client\n")
        shutil.rmtree(f"{d}/report")
        with pipeline.offline(d), self.assertRaises(SystemExit) as cm:
            report.main(["--dir", d, "--name", "Example Org", "--out", f"{d}/report", "--deny-terms", f"{d}/deny.txt"])
        self.assertIn("REFUSED", str(cm.exception)); self.assertFalse(os.path.exists(f"{d}/report"))

    def test_report_date_is_the_probe_date(self):
        d = f"{self.tmp}/b"; pipeline.run(d)
        with open(f"{d}/cloud_http.csv", "w", newline="") as f:
            w = csv.writer(f); w.writerow(["host", "status", "location", "redirect_host", "cloud_class", "cert_name_ok", "attempts", "error", "checked_at", "vantage"])
            w.writerow(["apply.example.org", "200", "", "", "service", "True", "1", "", "2026-02-01T09:00:00-08:00", "x"])
            w.writerow(["pay.example.org", "301", "https://www.example.org/pay|x", "www.example.org", "redirect", "True", "1", "", "2026-02-01T09:00:00-08:00", "x"])
        shutil.rmtree(f"{d}/report")
        with pipeline.offline(d):
            report.main(["--dir", d, "--name", "Example Org", "--out", f"{d}/report"])
        files = os.listdir(f"{d}/report"); md = read(f"{d}/report/" + [f for f in files if f.endswith(".md")][0])
        self.assertTrue(all("2026-01-15" in f for f in files), files)
        self.assertIn("seven TLS handshakes on 2026-01-15", md); self.assertIn("On 2026-02-01 each name", md)
        self.assertIn("https://www.example.org/pay\\|x", md)  # target-controlled text escaped in the table

    def test_stale_posture_refused(self):
        d = f"{self.tmp}/b"; pipeline.run(d)
        with open(f"{d}/probe_results.csv", "a") as f: f.write("\n")
        with self.assertRaises(SystemExit) as cm:
            report.main(["--dir", d, "--name", "X", "--out", f"{d}/r2"])
        self.assertIn("re-run join.py", str(cm.exception))


class Example(Base):
    def test_example_is_current(self):
        d = f"{self.tmp}/sample-run"; pipeline.run(d)
        for dp, _, fs in os.walk(EXAMPLE):
            for f in fs:
                rel = os.path.relpath(os.path.join(dp, f), EXAMPLE)
                self.assertTrue(filecmp.cmp(os.path.join(dp, f), os.path.join(d, rel), shallow=False),
                                f"examples/sample-run/{rel} is stale: run tests/test_pqtls.py --update-example")


def update_example():
    if os.path.exists(EXAMPLE): shutil.rmtree(EXAMPLE)
    pipeline.run(EXAMPLE)
    for f in ("dns_fixture.json",):
        os.remove(os.path.join(EXAMPLE, f))
    print("regenerated", EXAMPLE)


if __name__ == "__main__":
    if "--update-example" in sys.argv:
        update_example()
    else:
        unittest.main()
