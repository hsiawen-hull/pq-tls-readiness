#!/usr/bin/env python3
"""Optional: sort the cloud/vendor names in passive_only.csv into real services, redirect-only names and names that do
not respond, so the report does not overstate the vendor estate.

One HTTPS HEAD to "/" per name, headers only: no redirect is followed and no body is read. An unreachable answer is
retried once after a pause, and a certificate that does not verify is retried once without verification (to read the
status), so a name receives at most four HEAD requests. A name that now resolves inside --scope is skipped: probe it
with probe.py instead.

  service       2xx, 4xx, a 3xx that stays on the same host, or a hop into a sign-in flow (an auth gate in front of an app)
  redirect      3xx to a different host (exists only to send visitors elsewhere)
  unreachable   timeout, connection error, or any 5xx (CDN origin errors included)
  unresolved    the name no longer resolves (NXDOMAIN); a temporary resolver failure counts as unreachable

Usage: cloud_http.py --dir <run dir> --scope scope.txt [--gap 1]
Writes <dir>/cloud_http.csv.
"""
import argparse
import csv
import http.client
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
COLS = ["host", "status", "location", "redirect_host", "cloud_class", "cert_name_ok", "attempts", "error", "checked_at", "vantage"]


def head(host, verify, timeout=10):
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    c = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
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


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True); ap.add_argument("--scope", required=True)
    ap.add_argument("--gap", type=float, default=1.0); a = ap.parse_args(argv)
    scope = N.Scope(a.scope)
    v = N.vantage(scope)
    if not v.get("ok"): sys.exit(f"egress check failed: {v.get('reason')}")
    hosts = sorted({p["asset"].rsplit(":", 1)[0] for p in T.read_csv(f"{a.dir}/passive_only.csv")})
    out = []
    for h in hosts:
        try:
            ips = sorted(set(socket.gethostbyname_ex(h)[2]))
        except socket.gaierror as e:
            ips = [] if e.errno == socket.EAI_NONAME else None
        except OSError:
            ips = None
        if ips and any(scope.inside_allow(i) for i in ips):
            print(f"{h:40s} skipped: resolves inside --scope ({', '.join(ips)}); probe it instead", flush=True)
            continue
        attempts, status, loc, err, cert_ok, cls = 0, None, "", "", True, None
        if ips == []:
            err, cls = "NXDOMAIN", "unresolved"
        else:
            for attempt in (1, 2):
                status, loc, err, cert_ok = None, "", "", True
                try:
                    attempts += 1; status, loc = head(h, True)
                except ssl.SSLCertVerificationError:
                    cert_ok = False
                    try:
                        attempts += 1; status, loc = head(h, False)
                    except (OSError, http.client.HTTPException) as e:
                        err = type(e).__name__
                except (OSError, http.client.HTTPException) as e:
                    err = "timeout" if isinstance(e, (socket.timeout, TimeoutError)) else type(e).__name__
                cls = classify(h, status, loc, err)
                if cls != "unreachable" or attempt == 2:
                    break
                time.sleep(max(a.gap, 5))
            if cls == "unreachable":
                err = (err or f"HTTP {status}") + " (twice)"
        out.append({"host": h, "status": status or "", "location": loc, "redirect_host": (urlsplit(loc).hostname or "") if loc else "",
                    "cloud_class": cls, "cert_name_ok": cert_ok, "attempts": attempts, "error": err,
                    "checked_at": T.now(), "vantage": v["text"]})
        print(f"{h:40s} {str(status or '-'):4s} {cls:11s} {loc[:70]}{'  [cert name mismatch]' if not cert_ok else ''}"
              f"{('  ' + err) if err else ''}", flush=True)
        time.sleep(a.gap)
    with open(f"{a.dir}/cloud_http.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS); w.writeheader(); w.writerows(out)
    print("wrote", f"{a.dir}/cloud_http.csv", len(out), "names")


if __name__ == "__main__":
    main()
