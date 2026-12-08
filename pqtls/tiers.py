"""Every rule about a probed TLS service, in one place: parsing `openssl s_client` output, the probe posture, the report
tier, weakness labels, roles, the wording for each tier, and what to do next.

The probe writes the derived columns once (live and on --reparse); later stages read them and never re-derive them.
Nothing in this module sends a packet.
"""
import csv
import datetime
import hashlib
import json
import os
import re

# ---- the handshakes ------------------------------------------------------------------------------------------------
CHECKS = [  # name, extra s_client args
    ("pq_pref", ["-tls1_3", "-groups", "X25519MLKEM768:X25519:secp256r1:secp384r1", "-showcerts"]),
    ("pq_only", ["-tls1_3", "-groups", "X25519MLKEM768"]),
    ("pq_1024", ["-tls1_3", "-groups", "SecP384r1MLKEM1024"]),
    ("tls12", ["-tls1_2", "-showcerts"]),
    ("krsa", ["-tls1_2", "-cipher", "kRSA:@SECLEVEL=0"]),
    ("tls11", ["-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0"]),
    ("tls10", ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"]),
    # Does TLS 1.3 still accept a client that offers only classical groups? A hybrid server that does gives clients
    # without post-quantum support a classical session (the "classical fallback" tier).
    ("tls13_classical", ["-tls1_3", "-groups", "X25519:secp256r1:secp384r1:secp521r1", "-showcerts"]),
]
CHECK_NAMES = [n for n, _ in CHECKS]
CORE = set(CHECK_NAMES) - {"tls13_classical"}
LEGACY_CHECKS = ("tls12", "tls11", "tls10")
KEEP = re.compile(r"^TIMEOUT|^RC=|Negotiated TLS1.3 group|Temp Key|Peer sig|Protocol *:|Cipher is|alert|errno|"
                  r"Verif|no peer certificate|Connection refused|timed out|unexpected eof", re.I)


def trim(out):
    """The transcript lines kept in probe_raw.jsonl. Live runs and --reparse both derive from this trimmed text."""
    return "\n".join(line for line in out.splitlines() if KEEP.search(line))[:1500]


def parse(out):
    r = {}
    m = re.search(r"Negotiated TLS1.3 group: (\S+)", out)
    r["group"] = m.group(1) if m and m.group(1) != "<NULL>" else None
    if not r["group"]:  # classical groups appear only as the peer temp key: "X25519, 253 bits" / "ECDH, secp384r1, 384 bits"
        t = re.search(r"Peer Temp Key: (?:ECDH, )?([^,\n]+),", out)
        if t and "TLSv1.3" in out:
            r["group"] = t.group(1).strip()
    m = re.search(r"(?:Server|Peer) Temp Key: ([^\n]+)", out)
    r["temp_key"] = m.group(1).strip() if m else None
    # OpenSSL prints the cipher's *origin* on this line, so a TLS 1.2 session on a legacy suite reads
    # "New, SSLv3, Cipher is AES256-SHA"; the negotiated version is on the "Protocol  :" line.
    m = re.search(r"New, (TLSv[\d.]+|SSLv3|\(NONE\)), Cipher is (\S+)", out)
    r["version"], r["cipher"] = (m.group(1), m.group(2)) if m and m.group(1) != "(NONE)" else (None, None)
    if r["version"] == "SSLv3":
        pm = re.search(r"Protocol\s*:\s*(\S+)", out)
        r["version"] = pm.group(1) if pm else r["version"]
    m = re.search(r"^RC=(\d+)", out, re.M)
    r["rc"] = int(m.group(1)) if m else None  # s_client exit status (recorded since 1.0; absent in older transcripts)
    r["ok"] = bool(r["cipher"]) and r["cipher"] != "(NONE)" and r["rc"] in (None, 0)
    r["timeout"] = out.startswith("TIMEOUT")
    m = re.search(r"alert number (\d+)", out)
    r["alert"] = int(m.group(1)) if m else None
    # the server reset or closed the connection after receiving our offer (not a failure to connect, not a timeout)
    r["closed"] = (not r["timeout"] and "connect:errno" not in out
                   and bool(re.search(r"unexpected eof|errno=104|errno=32|connection reset by peer", out, re.I)))
    m = re.search(r"Verify return code: (\d+)", out)
    r["verify"] = int(m.group(1)) if m else None
    return r


# ---- probe posture -------------------------------------------------------------------------------------------------
TLS13_CHECKS = ("pq_pref", "pq_only", "pq_1024", "tls13_classical")


def outcome(r):
    """'ok' | 'refused' | 'unknown'.
    refused = the server answered our offer with a TLS alert, or reset/closed the connection after receiving it (how many
              TLS stacks and middleboxes turn down an unsupported version or group);
    unknown = timeout, failure to connect at all, or a local error: no evidence either way."""
    if r["ok"]: return "ok"
    return "refused" if (r["alert"] is not None or r.get("closed")) else "unknown"


def classify(res):
    """Posture label + classical weaknesses, from the per-check results. A negative claim (no hybrid, no TLS 1.3) needs
    a conclusive refusal; when the deciding check gave no clear answer the posture is CHECKS_INCOMPLETE."""
    pref, only, k1024 = res["pq_pref"], res["pq_only"], res["pq_1024"]
    if not any(res[c]["ok"] for c in res):
        return "NO_HANDSHAKE", []
    tls13 = [c for c in TLS13_CHECKS if c in res]
    tls13_ok = any(res[c]["ok"] and res[c]["version"] == "TLSv1.3" for c in tls13)
    if pref["ok"] and pref["group"] and "MLKEM" in pref["group"].upper():
        pq = "PQ_HYBRID_PREFERRED"
    elif only["ok"] or k1024["ok"]:
        pq = "PQ_HYBRID_SUPPORTED_NOT_PREFERRED"
    elif tls13_ok:
        pq = "TLS13_CLASSICAL_ONLY" if outcome(only) == "refused" else "CHECKS_INCOMPLETE"
    elif all(outcome(res[c]) == "refused" for c in tls13):
        pq = "NO_TLS13"  # every TLS 1.3 offer was refused; the hybrids are defined for TLS 1.3 only
    else:
        pq = "CHECKS_INCOMPLETE"
    weak = []
    if res["tls10"]["ok"]: weak.append("TLS1.0")
    if res["tls11"]["ok"]: weak.append("TLS1.1")
    t12 = res["tls12"]["cipher"] or ""
    if res["tls12"]["ok"] and not res["pq_pref"]["ok"] and not re.search(r"ECDHE|DHE", t12):
        weak.append(f"NO_PFS({t12})")  # the server chose a non-forward-secret suite and has no TLS 1.3
    elif res["krsa"]["ok"]:
        weak.append("PLAIN_RSA_ACCEPTED(" + (res["krsa"]["cipher"] or "") + ")")
    if res["tls12"]["ok"] and res["tls12"]["temp_key"] and re.search(r"DH, (\d+) bits", res["tls12"]["temp_key"]):
        b = int(re.search(r"DH, (\d+) bits", res["tls12"]["temp_key"]).group(1))
        if b < 2048: weak.append(f"WEAK_DH({b})")
    if k1024["ok"]: pq += "+MLKEM1024"
    return pq, weak


def classical13(res):
    """'yes' = a classical-only TLS 1.3 offer completed; 'no' = refused with a TLS alert; '' = not run or no clear answer.
    A timeout or reset is not a refusal: reading it as one would make a hybrid service 'post-quantum only'."""
    r = res.get("tls13_classical")
    if r is None: return ""
    if r["ok"] and r["version"] == "TLSv1.3": return "yes"
    return "no" if outcome(r) == "refused" else ""


def indeterminate(res):
    """Legacy checks with no clear answer (timeout, reset, EOF, local error): they cannot support a 'no fallback' tier."""
    return ";".join(c for c in LEGACY_CHECKS if c in res and outcome(res[c]) == "unknown")


def no_reply(res, transcripts):
    """How the core handshakes to an unreachable service ended."""
    recs = [c for c in res if c != "tls13_classical"]
    if not recs: return ""
    if all(res[c]["timeout"] for c in recs): return "timed out"
    if "refused" in " ".join(transcripts.get(c, "") for c in recs).lower(): return "connection refused"
    if any(res[c]["alert"] is not None for c in recs): return "rejected with a TLS alert"
    return "connection closed with no TLS reply"


# ---- tier (the report category) -------------------------------------------------------------------------------------
def base(posture):
    return (posture or "").split("+")[0]


def legacy_versions(row):
    """Older protocol versions the service still completed a handshake on: a subset of ['1.2', '1.1', '1.0']."""
    w = row.get("classical_weak", "") or ""
    return [v for v, ok in (("1.2", bool(row.get("tls12_cipher"))), ("1.1", "TLS1.1" in w), ("1.0", "TLS1.0" in w)) if ok]


def tier_from(posture, legacy, tls13_classical, indet=""):
    """Post-quantum only = hybrid negotiated AND no legacy fallback AND classical-only TLS 1.3 refused. A legacy check
    that timed out, or a classical-only check not run or timed out, leaves the service 'untested'."""
    b = base(posture)
    if b != "PQ_HYBRID_PREFERRED":
        return b
    if legacy: return "PQ_HYBRID_LEGACY"
    if indet: return "PQ_CLASSICAL_UNTESTED"
    return {"yes": "PQ_CLASSICAL_FALLBACK", "no": "PQ_FULL"}.get(tls13_classical or "", "PQ_CLASSICAL_UNTESTED")


def tier(row):
    return tier_from(row["pq_posture"], legacy_versions(row), row.get("tls13_classical", ""), row.get("indeterminate", ""))


# ---- roles (free text in targets.csv) --------------------------------------------------------------------------------
def is_edge(role):
    """Firewall / VPN / remote-access edge: any role containing 'edge', 'vpn' or 'firewall'. Edge services usually have
    managed clients, so their next steps differ from public web servers."""
    r = (role or "").lower()
    return "edge" in r or "vpn" in r or "firewall" in r


def is_sample(role):
    """Role contains 'sample': one of many addresses answering for the same device, checked as a sample."""
    return "sample" in (role or "").lower()


def has_old(r):
    return "TLS1.0" in r.get("classical_weak", "") or "TLS1.1" in r.get("classical_weak", "")


def has_rsa(r):
    return "PLAIN_RSA" in r.get("classical_weak", "") or "NO_PFS" in r.get("classical_weak", "")


def disagrees(row):
    """Any outside source disagrees with our handshake (agreement values ending in -only / -only-reachable)."""
    return "only" in (row.get("ex_agreement", "") + row.get("cs_agreement", "") + row.get("sh_agreement", ""))


# ---- one table per tier ----------------------------------------------------------------------------------------------
# label = report posture line; meaning/nsa = page-one legend ("NSA compliant" = the CNSA 2.0 end state: TLS 1.3 only,
# ML-KEM-1024, no classical fallback, ML-DSA certificates); next = default next step; ids cite guidance/actions.csv.
TIERS = {
    "PQ_FULL": dict(
        label="Post-quantum only (hybrid key exchange, no fallback)",
        meaning=("Negotiated the hybrid, and refused every older protocol and every classical-only TLS 1.3 offer we tested "
                 "(X25519, P-256, P-384, P-521)."),
        nsa="Partly: key exchange is protected; the full CNSA 2.0 end state also needs ML-KEM-1024 and ML-DSA certificates",
        next="None for key exchange. Keep firmware current so the hybrid stays on; plan the certificate migration (P2)."),
    "PQ_CLASSICAL_FALLBACK": dict(
        label="Post-quantum with classical fallback (hybrid for current clients; classical-only clients still accepted)",
        meaning="Current clients get post-quantum key exchange; clients without it still connect classically.",
        nsa="No: allowed interim step",
        next=("Current clients already get the hybrid. Once all of your clients support it, stop accepting TLS 1.3 offers "
              "with classical groups only, so every session is post-quantum; keep them until then for compatibility (K3).")),
    "PQ_CLASSICAL_UNTESTED": dict(
        label="Hybrid, no legacy protocols seen; fallback checks incomplete",
        meaning=("Post-quantum for current clients and no older protocol answered, but at least one fallback check gave no "
                 "clear answer (timeout or failure to connect), so a classical fallback is not ruled out."),
        nsa="No: allowed interim step at best",
        next="Re-run the probe for this service to complete the fallback checks (classical-only TLS 1.3 and older versions)."),
    "PQ_HYBRID_LEGACY": dict(
        label="Hybrid offered, legacy fallback still accepted (weak)",
        meaning="Post-quantum for current clients, but TLS 1.2 or older still lets other clients connect classically.",
        nsa="No",
        next=("Retire the legacy fallback (N1, N2) and require TLS 1.3 once your clients allow (K3, K4). Until then, clients "
              "that only speak TLS 1.2 or older get classical key exchange, and those sessions can be recorded now and "
              "decrypted later.")),
    "PQ_HYBRID_SUPPORTED_NOT_PREFERRED": dict(
        label="Hybrid supported, but classical chosen first (weak)",
        meaning="Post-quantum works only if a client offers nothing else; normal clients get classical.",
        nsa="No",
        next="Move the ML-KEM hybrid group to the top of the server's key-exchange group order (K1)."),
    "TLS13_CLASSICAL_ONLY": dict(
        label="TLS 1.3, classical key exchange only",
        meaning="Modern protocol (TLS 1.3), but no post-quantum key exchange.",
        nsa="No",
        next="Enable the X25519MLKEM768 hybrid if the platform supports it (K1); if not, ask the vendor for its roadmap (K2)."),
    "NO_TLS13": dict(
        label="Classical key exchange, TLS 1.2 or older",
        meaning="Older protocol only; post-quantum is not possible until TLS 1.3 is enabled.",
        nsa="No",
        next="Enable TLS 1.3 first (N3); post-quantum key exchange is only defined for TLS 1.3."),
    "CHECKS_INCOMPLETE": dict(
        label="TLS answered, but the post-quantum checks did not complete",
        meaning="The check that decides post-quantum support gave no clear answer (timeout or failure to connect).",
        nsa="Not assessed",
        next=("Not assessed. Re-run the probe for this service; if it repeats, look for a filtering device in front of it.")),
    "NO_HANDSHAKE": dict(
        label="No TLS handshake completed from our vantage",
        meaning="We could not connect from our test location, so it was not assessed.",
        nsa="Not assessed",
        next="Not assessed. Confirm the service is still in use, then re-check it from a second location."),
}
ORDER = list(TIERS)
GUIDANCE_ID = re.compile(r"\b[NKP]\d\b")


def actions(r):
    """(next-step text, guidance ids cited in it) for one posture row. The ids are read back from the text, so a CSV
    column can never disagree with the sentence next to it."""
    t = _next_text(r)
    return t, list(dict.fromkeys(GUIDANCE_ID.findall(t)))


def _next_text(r):
    c = r["tier"]
    if c == "NO_HANDSHAKE":
        seen = [n for n, k in (("an outside source" if r.get("external_name") is None else r["external_name"], "external_pq"),
                               ("Censys", "censys_pq"), ("Shodan", "shodan_pq")) if r.get(k) not in ("", None)]
        if seen:
            return (f"Not assessed: no handshake from our vantage, but {join_names(seen)} completed TLS here when "
                    "last scanned. Confirm whether this service should be reachable from the internet, then re-check it "
                    "from a second location.")
    if c == "PQ_HYBRID_LEGACY":
        old, rsa = has_old(r), has_rsa(r)  # name only what was observed
        fix = " and ".join(x for x, on in (("refuse TLS 1.0/1.1", old), ("remove RSA key transport", rsa)) if on)
        ids = ", ".join(i for i, on in (("N1", old), ("N2", rsa)) if on)
        now = f"{fix[0].upper() + fix[1:]} now ({ids}). " if fix else ""
        if is_edge(r.get("role", "")):
            return (f"{now}Once every managed client supports the hybrid, require TLS 1.3 and refuse classical-only key "
                    "exchange (K3). Until then, clients that only speak TLS 1.2 get classical key exchange, and those "
                    "sessions can be recorded now and decrypted later.")
        return (f"{now}Keep TLS 1.2 for visitors whose browsers still need it, and retire it when they no longer do (K4); "
                "until then those visitors get classical sessions, which can be recorded now and decrypted later.")
    if c == "PQ_CLASSICAL_FALLBACK" and is_edge(r.get("role", "")):
        return ("Current clients already get the hybrid. Once every managed client supports it, refuse classical-only key "
                "exchange so every session is post-quantum (K3).")
    return TIERS[c]["next"]


def require_tier(rows, what):
    if rows and "tier" not in rows[0]:
        raise SystemExit(f"{what}: no 'tier' column. Run `probe.py --reparse --out <dir>` then `join.py` (no network).")


# ---- which outside sources this run had ------------------------------------------------------------------------------
# sources.json in the run dir: {name: {"status": "used" | "not configured" | "error", "detail": str, "at": iso}}
#   external, censys, shodan     outside scan records (cross-check, cloud list, host names)
#   egress_check                 how the probe vetted its own egress
#   interception_reference       what untrusted leaf certificates were compared against (Censys), if anything
SOURCES = "sources.json"


def record_source(d, key, status, detail="", **extra):
    fn = os.path.join(d, SOURCES)
    s = read_json(fn) if os.path.exists(fn) else {}
    s[key] = {"status": status, "detail": detail, "at": now(), **extra}
    tmp = fn + ".tmp"
    with open(tmp, "w") as f:
        json.dump(s, f, indent=1, sort_keys=True)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, fn)


def sources(d):
    fn = os.path.join(d, SOURCES)
    s = read_json(fn) if os.path.exists(fn) else {}
    for k in ("external", "censys", "shodan", "interception_reference"):
        s.setdefault(k, {"status": "not configured", "detail": "not recorded"})
    return s


def used(src, name):
    return src.get(name, {}).get("status") == "used"


def third_party(src):
    """(code, display name, agreement column, source key) for each outside source this run actually had."""
    out = []
    if used(src, "external"): out.append(("EXT", src["external"].get("name") or "External findings", "ex_agreement", "external"))
    if used(src, "censys"): out.append(("CS", "Censys", "cs_agreement", "censys"))
    if used(src, "shodan"): out.append(("SH", "Shodan", "sh_agreement", "shodan"))
    return out


def join_names(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def read_csv(fn, **kw):
    with open(fn, newline="", **kw) as f:
        return list(csv.DictReader(f))


def read_text(fn, mode="r"):
    with open(fn, mode) as f:
        return f.read()


def write_text(fn, text):
    with open(fn, "w", newline="") as f:
        f.write(text)


def read_json(fn):
    with open(fn) as f:
        return json.load(f)


def sha256_file(fn):
    return hashlib.sha256(read_text(fn, "rb")).hexdigest() if os.path.exists(fn) else ""


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")
