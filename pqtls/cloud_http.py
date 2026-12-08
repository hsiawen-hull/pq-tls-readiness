#!/usr/bin/env python3
"""Optional: sort cloud/vendor names from passive_only.csv into real services, redirect-only names and names that do
not respond, so the report does not overstate the vendor estate.

These names are hosted OUTSIDE your scope, by someone else. Owning a host name does not authorize testing its hosting
provider, so nothing is contacted unless the name is listed in --authorized (one host name per line) by whoever can
grant that permission. Names not listed stay passive (named in the report, never contacted).

For each authorized name: every A and AAAA answer is checked first. A name that now resolves inside --scope is skipped
(probe it with probe.py instead), as is one resolving into --deny. The request then goes to the checked address itself,
with the name used only for SNI, certificate verification and the Host header, so a DNS change between check and
connection cannot redirect it. One HTTPS HEAD to "/" (headers only, no redirect followed, no body read). An unreachable
answer is retried once, and a certificate that does not verify is retried once without verification to read the status,
so a name receives at most four requests, with at least --gap seconds (minimum 1) before every one.

  service       2xx, 4xx, a 3xx that stays on the same host, or a hop into a sign-in flow (an auth gate in front of an app)
  redirect      3xx to a different host (exists only to send visitors elsewhere)
  unreachable   timeout, connection error, temporary resolver failure, or any 5xx
  unresolved    the name does not resolve (NXDOMAIN)
  in_scope      skipped: resolves inside --scope        denied: skipped: resolves into --deny
  not_authorized  skipped: not listed in --authorized

Usage: cloud_http.py --dir <run dir> --scope scope.txt --authorized names-ok.txt [--deny deny.txt] [--gap 1]
Writes <dir>/cloud_http.csv.
"""
import argparse
import csv
import http.client
import ipaddress
import os
import re
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netcheck as N  # noqa: E402
import tiers as T  # noqa: E402

AUTH_FLOW = re.compile(r"oauth2?/|/authorize|saml|/sso\b|/login|/signin|/cas/|/idp/|SAMLRequest|wresult|wtrealm|\bwhr=", re.I)
COLS = ["host", "address", "status", "location", "redirect_host", "cloud_class", "cert_name_ok", "attempts", "error",
        "checked_at", "vantage"]
MIN_GAP = 1.0


class PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a fixed, already-checked address; the host name is used for SNI, verification and Host only."""

    def __init__(self, host, address, **kw):
        super().__init__(host, 443, **kw)
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def head(host, address, verify, timeout=10):
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    c = PinnedHTTPS(host, address, timeout=timeout, context=ctx)
    try:
        c.request("HEAD", "/", headers={"User-Agent": "Mozilla/5.0 (compatible; pq-tls-readiness)", "Accept": "*/*"})
        r = c.getresponse()
        return r.status, r.getheader("Location") or ""
    finally:
        c.close()


def classify(host, status, location, err):
    if err == "NXDOMAIN":
        return "unresolved"
    if err or status is None or status >= 500:
        return "unreachable"
    if 300 <= status < 400 and location:
        u = urlsplit(location)
        if (u.hostname or host).lower() == host.lower():
            return "service"
        if AUTH_FLOW.search(u.path or "") or AUTH_FLOW.search(u.query or ""):
            return "service"
        return "redirect"
    return "service"


def check(host, address, gap):
    """At most four HEAD requests to one checked address; a pause of at least `gap` before every request."""
    attempts, status, loc, err, cert_ok, cls = 0, None, "", "", True, None
    for attempt in (1, 2):
        status, loc, err, cert_ok = None, "", "", True
        try:
            time.sleep(gap); attempts += 1
            status, loc = head(host, address, True)
        except ssl.SSLCertVerificationError:
            cert_ok = False
            try:
                time.sleep(gap); attempts += 1
                status, loc = head(host, address, False)
            except (OSError, http.client.HTTPException) as e:
                err = type(e).__name__
        except (OSError, http.client.HTTPException) as e:
            err = "timeout" if isinstance(e, (socket.timeout, TimeoutError)) else type(e).__name__
        cls = classify(host, status, loc, err)
        if cls != "unreachable" or attempt == 2:
            break
        time.sleep(max(gap, 5))
    if cls == "unreachable":
        err = (err or f"HTTP {status}") + " (twice)"
    return status, loc, err, cert_ok, cls, attempts


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True); ap.add_argument("--scope", required=True); ap.add_argument("--deny")
    ap.add_argument("--authorized", required=True, help="host names you are authorized to send a HEAD request to")
    ap.add_argument("--gap", type=float, default=1.0, help=f"seconds before every request (minimum {MIN_GAP})")
    a = ap.parse_args(argv)
    if a.gap < MIN_GAP: ap.error(f"--gap below {MIN_GAP}s is not allowed")
    scope = N.Scope(a.scope)
    deny = N.load_cidrs(a.deny) if a.deny else []
    allowed = {x.strip().lower().rstrip(".") for x in T.read_text(a.authorized).splitlines()
               if x.strip() and not x.lstrip().startswith("#")}
    hosts = sorted({p["asset"].rsplit(":", 1)[0].lower() for p in T.read_csv(f"{a.dir}/passive_only.csv")})
    egress, out = {}, []
    for h in hosts:
        row = {"host": h, "address": "", "status": "", "location": "", "redirect_host": "", "cert_name_ok": "",
               "attempts": 0, "error": "", "checked_at": T.now(), "vantage": ""}
        if h not in allowed:
            out.append({**row, "cloud_class": "not_authorized"}); continue
        ips = N.resolve_all(h)
        if ips is None:
            out.append({**row, "cloud_class": "unreachable", "error": "resolver failure (temporary)"}); continue
        if not ips:
            out.append({**row, "cloud_class": "unresolved", "error": "NXDOMAIN"}); continue
        if any(scope.inside_allow(i) for i in ips):
            out.append({**row, "cloud_class": "in_scope", "error": f"resolves inside --scope ({', '.join(ips)})"})
            print(f"{h:40s} skipped: resolves inside --scope; probe it with probe.py instead", flush=True); continue
        if any(ipaddress.ip_address(i) in n for i in ips for n in deny):
            out.append({**row, "cloud_class": "denied", "error": "resolves into --deny"}); continue
        address = next((i for i in ips if ":" not in i), ips[0])  # prefer IPv4
        fam = 6 if ":" in address else 4
        if fam not in egress:  # egress checked once per address family actually used
            egress[fam] = N.vantage(scope, families=(fam,))
            if not egress[fam].get("ok"): sys.exit(f"egress check failed: {egress[fam].get('reason')}")
        v = egress[fam]
        status, loc, err, cert_ok, cls, attempts = check(h, address, a.gap)
        out.append({**row, "address": address, "status": status or "", "location": loc,
                    "redirect_host": (urlsplit(loc).hostname or "") if loc else "", "cloud_class": cls,
                    "cert_name_ok": cert_ok, "attempts": attempts, "error": err, "checked_at": T.now(), "vantage": v["text"]})
        print(f"{h:40s} {str(status or '-'):4s} {cls:11s} {loc[:70]}{'  [cert name mismatch]' if not cert_ok else ''}"
              f"{('  ' + err) if err else ''}", flush=True)
    with open(f"{a.dir}/cloud_http.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS); w.writeheader(); w.writerows(out)
    n = sum(1 for r in out if r["attempts"])
    print("wrote", f"{a.dir}/cloud_http.csv:", n, "names contacted,", len(out) - n, "not contacted")


if __name__ == "__main__":
    main()
