"""Synthetic organization for tests and the example: documentation-range addresses (RFC 5737) and example.edu names,
with hand-written `openssl s_client` transcripts (trimmed form, as probe.py keeps them). No real host is involved.

SERVICES maps each service to the outcome of every check and the tier it must end in.
"""
import csv
import json
import os

SCOPE = ["198.51.100.0/24"]
OUTSIDE = ("192.0.2.99", 443, "stray.example.net")  # in targets.csv but outside the scope: must never be contacted

OK13 = "Negotiated TLS1.3 group: {g}\nPeer signature type: rsa_pss_rsae_sha256\nVerify return code: {v}\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol  : TLSv1.3"
OK12 = "Peer signature type: rsa_pss_rsae_sha256\nPeer Temp Key: {tk}\nVerify return code: {v}\nNew, TLSv1.2, Cipher is {c}\nProtocol  : TLSv1.2"
OK12_LEGACY_ORIGIN = "Verify return code: 0 (ok)\nNew, SSLv3, Cipher is {c}\nProtocol  : TLSv1.2"  # RSA key transport: no temp key
OK10 = "Verify return code: 0 (ok)\nNew, TLSv1, Cipher is ECDHE-RSA-AES256-SHA\nProtocol  : {p}"
ALERT = "error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number {n}\nNew, (NONE), Cipher is (NONE)"
TIMEOUT = "TIMEOUT"
REFUSED = "connect to {ip} port {port} failed: Connection refused\nconnect:errno=111"


def t13(g="X25519MLKEM768", v="0 (ok)"): return OK13.format(g=g, v=v)
def t12(c="ECDHE-RSA-AES256-GCM-SHA384", tk="ECDH, prime256v1, 256 bits", v="0 (ok)"): return OK12.format(c=c, tk=tk, v=v)
def alert(n=40): return ALERT.format(n=n)


A40, A70 = alert(40), alert(70)
# (ip, port, sni, role) -> {check: transcript}, expected tier, expected weaknesses (substring checks)
SERVICES = [
    (("198.51.100.10", 443, "vpn.example.edu", "edge-vpn"),
     dict(pq_pref=t13(), pq_only=t13(), pq_1024=A40, tls12=t12(), krsa=t12(c="AES256-GCM-SHA384", tk=""),
          tls11=A70, tls10=A70, tls13_classical=t13("X25519")),
     "PQ_HYBRID_LEGACY", ["PLAIN_RSA_ACCEPTED"]),
    (("198.51.100.20", 443, "www.example.edu", "server"),
     dict(pq_pref=t13(), pq_only=t13(), pq_1024=t13("SecP384r1MLKEM1024"), tls12=A70, krsa=A70, tls11=A70, tls10=A70,
          tls13_classical=A40),
     "PQ_FULL", []),
    (("198.51.100.21", 443, "portal.example.edu", "server"),
     dict(pq_pref=t13(), pq_only=t13(), pq_1024=A40, tls12=A70, krsa=A70, tls11=A70, tls10=A70, tls13_classical=t13("X25519")),
     "PQ_CLASSICAL_FALLBACK", []),
    (("198.51.100.22", 443, "sso.example.edu", "server-idp"),
     dict(pq_pref=t13(), pq_only=t13(), pq_1024=A40, tls12=A70, krsa=A70, tls11=A70, tls10=A70, tls13_classical=TIMEOUT),
     "PQ_CLASSICAL_UNTESTED", []),
    (("198.51.100.23", 443, "mail.example.edu", "server"),
     dict(pq_pref=t13("X25519"), pq_only=t13(), pq_1024=A40, tls12=t12(), krsa=A40, tls11=A70, tls10=A70, tls13_classical=t13("X25519")),
     "PQ_HYBRID_SUPPORTED_NOT_PREFERRED", []),
    (("198.51.100.24", 443, "lms.example.edu", "server"),
     dict(pq_pref=t13("X25519"), pq_only=A40, pq_1024=A40, tls12=t12(), krsa=A40, tls11=A70, tls10=A70, tls13_classical=t13("X25519")),
     "TLS13_CLASSICAL_ONLY", []),
    (("198.51.100.25", 443, "old.example.edu", "server-legacy"),
     dict(pq_pref=A70, pq_only=A70, pq_1024=A70, tls12=OK12_LEGACY_ORIGIN.format(c="AES256-SHA"),
          krsa=OK12_LEGACY_ORIGIN.format(c="AES256-SHA"), tls11=OK10.format(p="TLSv1.1"), tls10=OK10.format(p="TLSv1"),
          tls13_classical=A70),
     "NO_TLS13", ["TLS1.0", "TLS1.1", "NO_PFS(AES256-SHA)"]),
    (("198.51.100.30", 443, "", "server"),
     {c: TIMEOUT for c in ("pq_pref", "pq_only", "pq_1024", "tls12", "krsa", "tls11", "tls10", "tls13_classical")},
     "NO_HANDSHAKE", []),
    (("198.51.100.31", 8443, "files.example.edu", "server"),
     {c: REFUSED.format(ip="198.51.100.31", port=8443) for c in ("pq_pref", "pq_only", "pq_1024", "tls12", "krsa", "tls11", "tls10", "tls13_classical")},
     "NO_HANDSHAKE", []),
    (("198.51.100.40", 10443, "", "edge-firewall-sample"),
     dict(pq_pref=t13("X25519", v="18 (self-signed certificate)"), pq_only=A40, pq_1024=A40,
          tls12=t12(v="18 (self-signed certificate)"), krsa=A40, tls11=A70, tls10=A70, tls13_classical=t13("X25519", v="18 (self-signed certificate)")),
     "TLS13_CLASSICAL_ONLY", []),
]
CLOUD = {"apply.example.edu": ["192.0.2.10"], "pay.example.edu": ["192.0.2.20"], "www.example.edu": ["198.51.100.20"],
         "gone.example.edu": []}
CNAMES = {"apply.example.edu": "example-apply.vendor.example", "pay.example.edu": "pay-frontdoor.cdn.example"}


def write_inputs(d):
    os.makedirs(d, exist_ok=True)
    with open(f"{d}/targets.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["ip", "port", "sni", "role", "source"])
        for (ip, port, sni, role), *_ in SERVICES:
            w.writerow([ip, port, sni, role, "synthetic"])
        w.writerow([OUTSIDE[0], OUTSIDE[1], OUTSIDE[2], "server", "synthetic"])
    for name, text in (("scope.txt", "# authorized ranges (documentation range, RFC 5737)\n" + "\n".join(SCOPE) + "\n"),
                       ("names.txt", "\n".join(sorted(CLOUD)) + "\n"),
                       ("dns_fixture.json", json.dumps({"dns": CLOUD, "cnames": CNAMES}, indent=1, sort_keys=True))):
        with open(f"{d}/{name}", "w") as f:
            f.write(text)


def transcripts():
    return {(ip, port, sni or None, check): text for (ip, port, sni, _), checks, *_ in SERVICES for check, text in checks.items()}


def expected():
    return {(ip, str(port), sni): (tier, weak) for (ip, port, sni, _), _, tier, weak in SERVICES}
