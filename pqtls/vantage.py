#!/usr/bin/env python3
"""Optional third-party vantage (Censys, Shodan) on the services we probed ourselves. Passive: API lookups by address,
never a packet to the target. Run after probe.py and before join.py. Skip it entirely if you have no keys.

  Censys (CENSYS_PAT + CENSYS_ORG_ID): services[].tls versions, key_exchange_group, pqc_groups, scan_time
  Shodan (SHODAN_API_KEY):             data[].ssl.versions, ssl.kex_groups (post-quantum groups only), timestamp
Both scan by address without SNI, so on an address serving several names they describe the default site.

*_pq is True (a post-quantum group accepted), False (TLS seen, no post-quantum group, or no TLS 1.3), or blank.
A source with no key is not called and is recorded "not configured" in sources.json. Errors are never cached.

Usage: vantage.py --dir <run dir>
Writes <dir>/vantage_3p.csv and caches successful raw JSON in <dir>/vantage_raw/.
"""
import argparse
import csv
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netcheck as N  # noqa: E402
import tiers as T  # noqa: E402

COLS = ["ip", "port", "sni", "cs_versions", "cs_kex_group", "cs_pqc_groups", "cs_seen", "cs_pq",
        "sh_versions", "sh_kex_groups", "sh_seen", "sh_pq", "looked_up"]


def cached(fn, fetch, keep):
    if os.path.exists(fn):
        return T.read_json(fn)
    d = fetch()
    if d is not None and keep(d):
        T.write_text(fn, json.dumps(d))
    return d


def from_censys(h, port):
    for s in (h or {}).get("services") or []:
        if s.get("port") == port and s.get("tls"):
            t = s["tls"]
            vers = [v.get("version") for v in t.get("versions") or []] or [t.get("version_selected")]
            pqg = t.get("pqc_groups") or []
            tls13 = "tlsv1_3" in vers
            return {"cs_versions": ";".join(filter(None, vers)), "cs_kex_group": t.get("key_exchange_group") or "",
                    "cs_pqc_groups": ";".join(pqg), "cs_seen": (s.get("scan_time") or "")[:10],
                    # no TLS 1.3 = conclusively no post-quantum; TLS 1.3 without a pqc_groups field = unknown, not "no"
                    "cs_pq": True if pqg else (False if (vers and not tls13) or "pqc_groups" in t else "")}
    return {"cs_versions": "", "cs_kex_group": "", "cs_pqc_groups": "", "cs_seen": "", "cs_pq": ""}


def from_shodan(h, port):
    for b in (h or {}).get("data") or []:
        if b.get("port") == port and b.get("ssl"):
            s = b["ssl"]
            vers = [v for v in s.get("versions") or [] if not v.startswith("-")]
            kex = s.get("kex_groups")
            tls13 = "TLSv1.3" in vers
            pq = bool(kex) if kex else (False if (kex == [] or (vers and not tls13)) else "")
            return {"sh_versions": ";".join(vers), "sh_kex_groups": ";".join(kex or []),
                    "sh_seen": (b.get("timestamp") or "")[:10], "sh_pq": pq}
    return {"sh_versions": "", "sh_kex_groups": "", "sh_seen": "", "sh_pq": ""}


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--dir", required=True); a = ap.parse_args(argv)
    raw = f"{a.dir}/vantage_raw"; os.makedirs(raw, exist_ok=True)
    probe = list(T.read_csv(f"{a.dir}/probe_results.csv"))
    cs_on, sh_on = N.censys_configured(), N.shodan_configured()
    hosts, err = {}, {"censys": 0, "shodan": 0}
    for ip in sorted({p["ip"] for p in probe}):
        safe = ip.replace(":", "_")  # IPv6 literals are not valid file names everywhere
        cs = cached(f"{raw}/censys_{safe}.json", lambda: N.censys_host(ip), lambda d: True) if cs_on else None
        sh = None
        if sh_on:
            sh = cached(f"{raw}/shodan_{safe}.json", lambda: N.shodan_host(ip), lambda d: "error" not in d or d["error"] == "HTTP 404")
            time.sleep(1.2)
        err["censys"] += cs_on and cs is None
        err["shodan"] += sh_on and bool(sh) and "error" in sh and sh["error"] != "HTTP 404"
        hosts[ip] = (cs, sh)
    n = len(hosts)
    for name, on in (("censys", cs_on), ("shodan", sh_on)):
        st = "not configured" if not on else ("error" if n and err[name] == n else "used")
        T.record_source(a.dir, name, st, "no API key" if not on else f"{n - err[name]} of {n} addresses answered")
    today = time.strftime("%Y-%m-%d")
    out = [{"ip": p["ip"], "port": p["port"], "sni": p["sni"], **from_censys(hosts[p["ip"]][0], int(p["port"])),
            **from_shodan(hosts[p["ip"]][1], int(p["port"])), "looked_up": today} for p in probe]
    with open(f"{a.dir}/vantage_3p.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS); w.writeheader(); w.writerows(out)
    print(f"[*] {len(out)} services, {n} addresses; Censys: {'on' if cs_on else 'not configured'}, "
          f"Shodan: {'on' if sh_on else 'not configured'}")


if __name__ == "__main__":
    main()
