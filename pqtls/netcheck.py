"""Scope, egress and optional third-party lookups.

Scope: a text file of CIDR ranges you are authorized to test (one per line, '#' comments). Every probed address must be
inside it, and outside the optional deny file. This is the authorization gate: nothing is probed without it.

Egress: before probing, the public address of this machine is looked up (ipify) and its origin AS read from Team Cymru's
public whois service. The run refuses if the egress is inside the scope (you would be testing from inside the network,
an internal view) or in an AS you list with --forbid-asn (for example your own corporate network or VPN).

Third-party lookups (optional, enriched tier): Censys (CENSYS_PAT + CENSYS_ORG_ID) and Shodan (SHODAN_API_KEY), read
from the environment only. Without keys nothing is called.
"""
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.request

EGRESS_URL = "https://api.ipify.org"
CYMRU = ("whois.cymru.com", 43)
UA = "pq-tls-readiness/1.0"


class ScopeError(SystemExit):
    pass


def load_cidrs(path):
    nets = []
    with open(path) as f:
        lines = f.read().splitlines()
    for n, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip()
        if not s: continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            raise ScopeError(f"{path}:{n}: not a CIDR range: {s!r}")
    return nets


class Scope:
    """Authorized ranges minus denied ranges."""

    def __init__(self, scope_file, deny_file=None):
        self.allow = load_cidrs(scope_file)
        if not self.allow:
            raise ScopeError(f"{scope_file}: no ranges; refusing to run without a scope")
        self.deny = load_cidrs(deny_file) if deny_file else []

    def contains(self, ip):
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.allow) and not any(a in n for n in self.deny)

    def inside_allow(self, ip):
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.allow)


def cymru(ips, timeout=60):
    """{ip: (asn or None, prefix, as_name)} from Team Cymru's bulk whois (TCP 43)."""
    ips = sorted(set(ips))
    if not ips: return {}
    q = "begin\nverbose\n" + "\n".join(ips) + "\nend\n"
    with socket.create_connection(CYMRU, timeout=timeout) as s:
        s.sendall(q.encode())
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk: break
            data += chunk
    out = {}
    for line in data.decode(errors="replace").splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 7 or parts[0] == "AS": continue
        asn = int(parts[0]) if parts[0].isdigit() else None
        out[parts[1]] = (asn, parts[2], parts[6])
    return {ip: out.get(ip, (None, "", "")) for ip in ips}


def vantage(scope, forbid_asns=(), timeout=15):
    """Observe the egress. Returns {'ok', 'ip', 'asn', 'as_name', 'text', 'reason'}."""
    v = {"ok": False}
    try:
        with urllib.request.urlopen(urllib.request.Request(EGRESS_URL, headers={"User-Agent": UA}), timeout=timeout) as r:
            ip = r.read().decode().strip()
        ipaddress.ip_address(ip)
    except Exception as e:
        v["reason"] = f"egress address undetermined ({e.__class__.__name__})"
        return v
    try:
        asn, prefix, name = cymru([ip])[ip]
    except OSError as e:
        v["reason"] = f"origin AS lookup failed ({e.__class__.__name__})"
        return v
    v.update(ip=ip, asn=asn, as_name=name, text=f"{ip} AS{asn} {name}" if asn else f"{ip} (origin AS undetermined)")
    if scope.inside_allow(ip):
        v["reason"] = "egress is inside the scope: this would be an internal view, refusing"
    elif asn is not None and asn in set(forbid_asns):
        v["reason"] = f"egress AS{asn} is listed in --forbid-asn"
    elif asn is None:
        v["reason"] = "egress origin AS undetermined"
    else:
        v["ok"] = True
    return v


# ---- optional third-party clients ------------------------------------------------------------------------------------
def censys_configured():
    return bool(os.environ.get("CENSYS_PAT") and os.environ.get("CENSYS_ORG_ID"))


def shodan_configured():
    return bool(os.environ.get("SHODAN_API_KEY"))


def censys_host(ip, timeout=30):
    """Censys Platform host record, or None when not configured or no answer (never cached as a record)."""
    if not censys_configured(): return None
    req = urllib.request.Request(
        f"https://api.platform.censys.io/v3/global/asset/host?organization_id={os.environ['CENSYS_ORG_ID']}",
        data=json.dumps({"host_ids": [ip]}).encode(), method="POST",
        headers={"Authorization": f"Bearer {os.environ['CENSYS_PAT']}", "User-Agent": UA,
                 "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            res = json.loads(r.read().decode(errors="replace")).get("result")
    except (OSError, ValueError):
        return None
    res = res[0] if isinstance(res, list) and res else res
    return (res or {}).get("resource") or res or None


def censys_cert_fingerprints(ip, port):
    """SHA-256 leaf fingerprints Censys recorded on ip:port; None when Censys was not asked or did not answer."""
    h = censys_host(ip)
    if h is None: return None
    return {(s.get("cert") or {}).get("fingerprint_sha256", "").lower() for s in h.get("services") or []
            if s.get("port") == port and (s.get("cert") or {}).get("fingerprint_sha256")}


def shodan_host(ip, timeout=30):
    """Shodan host record; {'error': ...} on failure (404 = Shodan has no record)."""
    if not shodan_configured(): return None
    try:
        url = f"https://api.shodan.io/shodan/host/{ip}?key={os.environ['SHODAN_API_KEY']}"  # key built in-process only
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=timeout) as r:
            return json.loads(r.read().decode(errors="replace"))
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}"}
    except (OSError, ValueError) as e:
        return {"error": e.__class__.__name__}


def path_check(ip, port, verify_code, leaf_sha256, lookup=censys_cert_fingerprints):
    """Is anything on our path re-signing TLS? ('trusted' | 'device' | 'unverified', detail); raises on interception.

    trusted     the leaf chained to a CA this machine trusts (verify return code 0). Caveat: if this machine trusts a
                TLS-inspection CA (common on managed corporate laptops), interception by it looks trusted too. Run
                from a machine without such a CA.
    device      untrusted leaf (self-signed / device-issued) that Censys recorded on the same ip:port
    unverified  untrusted leaf and no outside record to compare: interception not ruled out
    Raises InterceptionError when Censys recorded a different leaf there.
    """
    if verify_code == 0:
        return "trusted", ""
    fps = lookup(ip, port) if lookup else None
    if not fps:
        return "unverified", f"untrusted leaf on {ip}:{port} and no outside record to compare; interception not ruled out"
    if (leaf_sha256 or "").lower() in fps:
        return "device", "untrusted leaf matches the Censys record: served by the device itself"
    raise InterceptionError(f"{ip}:{port} presented an untrusted leaf that Censys has never seen there "
                            f"({len(fps)} other certificate(s) recorded): something on our path may be re-signing TLS. "
                            "Stop and check for a VPN or inspecting proxy on this machine.")


class InterceptionError(RuntimeError):
    pass
