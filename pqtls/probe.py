#!/usr/bin/env python3
"""Post-quantum and classical TLS key-exchange posture, one service at a time, from our own handshakes.

Enumeration only: each check is at most one TLS handshake (openssl s_client with empty input), after which the client
closes the connection. No application data, HTTP request, credential or payload is sent. Low and slow: one handshake
every --gap seconds (minimum 1), one service at a time. Only addresses inside --scope (and outside --deny) are
contacted. Use it only on systems you are authorized to test.

Per service:
  pq_pref          X25519MLKEM768 offered first (as current browsers do): which group does the server pick?
  pq_only          ONLY X25519MLKEM768 offered: does the server support the hybrid at all?
  pq_1024          ONLY SecP384r1MLKEM1024 offered: the CNSA 2.0-level ML-KEM-1024 hybrid?
  tls12            TLS 1.2 default: cipher and key exchange (forward secrecy?)
  krsa             TLS 1.2, RSA key transport only: accepted = a non-forward-secret suite is enabled
  tls11 / tls10    legacy protocol versions accepted?
  tls13_classical  TLS 1.3 offering only classical groups: still accepted? (the classical-fallback tier)

Every derived column (posture, weaknesses, tier, legacy versions, how an unreachable service failed) is computed by
tiers.py, live and in --reparse alike, by the same row builder. Rows are appended as each service finishes, so an
interruption keeps every finished service; re-running into the same --out resumes.

Usage:
  probe.py --targets targets.csv --scope scope.txt --out <dir> [--deny deny.txt] [--gap 3] [--forbid-asn 64500,...]
  probe.py --reparse --out <dir>                (no network: rebuild the derived columns from probe_raw.jsonl)
targets.csv columns: ip,port,sni,role,source   (sni and source may be blank; role is free text, see README)
Writes <dir>/probe_raw.jsonl (every handshake, trimmed transcript), <dir>/probe_results.csv (one row per service)
and records the egress and interception checks in <dir>/sources.json.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netcheck as N  # noqa: E402
import tiers as T  # noqa: E402

FIELDS = ["ip", "port", "sni", "role", "source", "origin_asn", "pq_posture", "pref_group", "tls13", "tls13_cipher",
          "tls12_cipher", "tls12_kex", "classical_weak", "tls13_classical", "cert_key", "cert_sig", "cert_not_after",
          "cert_subject", "cert_issuer", "leaf_sha256", "path_check", "vantage", "probed_at",
          "tier", "legacy", "indeterminate", "no_reply", "tls13_classical_at"]
DERIVED = ["pq_posture", "pref_group", "tls13", "tls13_cipher", "tls12_cipher", "tls12_kex", "classical_weak",
           "tls13_classical", "tier", "legacy", "indeterminate", "no_reply", "tls13_classical_at"]
MIN_GAP = 1.0


def handshake(ip, port, sni, args, timeout=12):
    host = f"[{ip}]" if ":" in ip else ip  # IPv6 literal
    # certificate-bearing checks also verify identity: the service name, or the address when no name is given
    ident = (["-verify_hostname", sni] if sni else ["-verify_ip", ip]) if "-showcerts" in args else []
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}"] + (["-servername", sni] if sni else ["-noservername"]) + args + ident
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
        out = (p.stdout + p.stderr).decode(errors="replace") + f"\nRC={p.returncode}"
    except subprocess.TimeoutExpired as e:  # keep what arrived: a partial transcript still shows how far it got
        out = "TIMEOUT\n" + ((e.stdout or b"") + (e.stderr or b"")).decode(errors="replace")
    return out


def openssl_ok():
    """ML-KEM hybrid groups need OpenSSL 3.5 or newer; older builds would report every service as having no hybrid."""
    try:
        v = subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return False, "openssl not found"
    m = re.search(r"OpenSSL (\d+)\.(\d+)", v)
    return (bool(m) and (int(m.group(1)), int(m.group(2))) >= (3, 5)), v.strip()


def leaf_info(out):
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", out, re.S)
    if not m: return {}
    pem = m.group(0).encode()
    der = subprocess.run(["openssl", "x509", "-outform", "DER"], input=pem, capture_output=True).stdout
    txt = subprocess.run(["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate", "-text"], input=pem,
                         capture_output=True).stdout.decode(errors="replace")
    g = lambda rx: (re.search(rx, txt, re.M) or [None, None])[1]  # noqa: E731
    return {"leaf_sha256": hashlib.sha256(der).hexdigest(), "subject": g(r"^subject=(.*)$"), "issuer": g(r"^issuer=(.*)$"),
            "not_after": g(r"^notAfter=(.*)$"), "key_alg": g(r"Public Key Algorithm: (\S+)"),
            "key_bits": g(r"Public-Key: \((\d+) bit"), "sig_alg": g(r"Signature Algorithm: (\S+)")}


def derive(res, transcripts, at):
    """Every derived column, from the per-check results: the single row builder for live runs and --reparse."""
    pq, weak = T.classify(res)
    row = {"pq_posture": pq, "pref_group": res["pq_pref"]["group"] or "", "tls13": str(res["pq_pref"]["ok"]),
           "tls13_cipher": res["pq_pref"]["cipher"] or "", "tls12_cipher": res["tls12"]["cipher"] or "",
           "tls12_kex": res["tls12"]["temp_key"] or "", "classical_weak": ";".join(weak),
           "tls13_classical": T.classical13(res), "indeterminate": T.indeterminate(res),
           "no_reply": T.no_reply(res, transcripts) if T.base(pq) == "NO_HANDSHAKE" else "",
           "tls13_classical_at": at.get("tls13_classical", "")}
    row["legacy"] = ";".join(T.legacy_versions(row))
    row["tier"] = T.tier(row)
    return row


def write_atomic(fn, fields, rows):
    tmp = fn + ".tmp"
    with open(tmp, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, fn)


def load_raw(out):
    """Last record per (service, check): parsed result, trimmed transcript, timestamp."""
    recs = {}
    for n, line in enumerate(T.read_text(f"{out}/probe_raw.jsonl").splitlines(), 1):
        try:
            d = json.loads(line)
        except ValueError:  # a line cut short by an interruption: skip it, do not abort the whole reparse
            print(f"[skip] probe_raw.jsonl line {n}: not valid JSON (interrupted write?)"); continue
        k = (d["ip"], str(d["port"]), d["sni"] or "")
        r = T.parse(d["transcript"])
        r["timeout"] = r["timeout"] or str(d.get("timeout")) == "True"
        s = recs.setdefault(k, ({}, {}, {}))
        s[0][d["check"]], s[1][d["check"]], s[2][d["check"]] = r, d["transcript"], d.get("at", "")
    return recs


def reparse(out, cols=None):
    """Re-derive the derived columns from the recorded transcripts (last record per check wins). Certificate, path-check,
    vantage and timing columns are kept as recorded. No packets are sent."""
    recs = load_raw(out)
    fn = f"{out}/probe_results.csv"
    rows = (T.read_csv(fn))
    if not rows: sys.exit(f"{fn}: no rows to reparse")
    extra = [k for k in rows[0] if k not in FIELDS]
    changed = 0
    for row in rows:
        got = recs.get((row["ip"], row["port"], row["sni"]))
        if not got or not T.CORE <= set(got[0]):
            print(f"[keep] {row['ip']}:{row['port']} {row['sni']}: incomplete raw record")
            row["legacy"] = ";".join(T.legacy_versions(row)); row["tier"] = T.tier(row); continue
        new = derive(*got)
        if cols: new = {k: v for k, v in new.items() if k in cols}
        diff = {k: (row.get(k, ""), v) for k, v in new.items() if row.get(k, "") != v}
        if diff:
            changed += 1; print(f"[reparse] {row['ip']}:{row['port']} {row['sni']}: {diff}"); row.update(new)
    for row in rows:
        for k in FIELDS: row.setdefault(k, "")
    write_atomic(fn, FIELDS + extra, rows)
    print(f"reparsed {fn}: {changed} of {len(rows)} rows changed")


def open_results(fn):
    """Append handle + keys already present (resume). Refuses a file written with a different column set."""
    done = set()
    if os.path.exists(fn) and os.path.getsize(fn):
        with open(fn, newline="") as fh:
            r = csv.DictReader(fh); names = r.fieldnames; existing = list(r)
        if names != FIELDS:
            sys.exit(f"{fn} has a different column set; run `probe.py --reparse --out {os.path.dirname(fn)}` first")
        done = {(x["ip"], x["port"], x["sni"]) for x in existing}
        f = open(fn, "a", newline="")
    else:
        f = open(fn, "w", newline="")
        csv.DictWriter(f, fieldnames=FIELDS).writeheader()
    return f, csv.DictWriter(f, fieldnames=FIELDS), done


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--targets"); ap.add_argument("--scope"); ap.add_argument("--deny")
    ap.add_argument("--out", required=True)
    ap.add_argument("--gap", type=float, default=3.0, help=f"seconds between handshakes (minimum {MIN_GAP})")
    ap.add_argument("--forbid-asn", default="", help="comma-separated egress ASNs to refuse (e.g. your own network)")
    ap.add_argument("--only", help="comma-separated check names: run just these, append to probe_raw.jsonl, then "
                    "--reparse (e.g. to add tls13_classical to an existing run)")
    ap.add_argument("--reparse", action="store_true", help="no network: rebuild derived columns from probe_raw.jsonl")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    if a.reparse:
        return reparse(a.out)
    if not (a.targets and a.scope): ap.error("--targets and --scope are required unless --reparse")
    if a.gap < MIN_GAP: ap.error(f"--gap below {MIN_GAP}s is not allowed")
    only = [c.strip() for c in a.only.split(",")] if a.only else None
    if only and set(only) - set(T.CHECK_NAMES):
        sys.exit(f"--only: unknown check(s) {sorted(set(only) - set(T.CHECK_NAMES))}; known: {T.CHECK_NAMES}")
    ok, ver = openssl_ok()
    if not ok: sys.exit(f"OpenSSL 3.5 or newer is required for the ML-KEM hybrid groups (found: {ver})")
    scope = N.Scope(a.scope, a.deny)
    targets = T.read_csv(a.targets)
    outside = [f"{t['ip']}:{t['port']}" for t in targets if not scope.contains(t["ip"])]
    if outside:
        print(f"[skip] {len(outside)} target(s) outside --scope or inside --deny: {', '.join(outside[:10])}", flush=True)

    fams = sorted({6 if ":" in t["ip"] else 4 for t in targets if scope.contains(t["ip"])}) or [4]
    v = N.vantage(scope, [int(x) for x in a.forbid_asn.split(",") if x.strip()], families=fams)
    if not v.get("ok"): sys.exit(f"egress check failed: {v.get('reason')} ({v.get('text', '')})")
    cs = N.censys_configured()
    # resume / --only must not mix evidence from a different vantage or interception reference into one run
    prev = T.sources(a.out).get("probe_config")
    cfg = {"egress": v["text"], "censys": cs}
    if prev and prev.get("detail") and json.loads(prev["detail"]) != cfg:
        sys.exit(f"{a.out} was started with a different egress or Censys configuration ({prev['detail']} vs "
                 f"{json.dumps(cfg)}); use a new --out directory rather than mixing evidence in one run")
    T.record_source(a.out, "probe_config", "used", json.dumps(cfg))
    T.record_source(a.out, "egress_check", "used", f"egress {v['text']}; not inside scope"
                    + (f"; not in forbidden ASNs {a.forbid_asn}" if a.forbid_asn else ""))
    T.record_source(a.out, "interception_reference", "used" if cs else "not configured",
                    "Censys certificate records for untrusted leaves" if cs else "no Censys key: untrusted leaves cannot be compared")
    print("[*] vantage:", v["text"], flush=True)

    origin = {}
    try:
        origin = N.cymru([t["ip"] for t in targets if scope.contains(t["ip"])])
    except OSError:
        pass  # origin AS is informational here; the scope file is the gate
    fn = f"{a.out}/probe_results.csv"
    res_f, res_w, done = (None, None, set()) if only else open_results(fn)
    raw = open(f"{a.out}/probe_raw.jsonl", "a")
    n = 0
    try:
        for t in targets:
            ip, port, sni = t["ip"], int(t["port"]), (t.get("sni") or "").strip() or None
            if not scope.contains(ip): continue
            if not only and (ip, str(port), sni or "") in done:
                print(f"[done] {ip}:{port} {sni or '-'}: already in {fn}", flush=True); continue
            res, kept, at, cert, path = {}, {}, {}, {}, ""
            for name, args in [c for c in T.CHECKS if not only or c[0] in only]:
                out = handshake(ip, port, sni, args)
                kept[name], at[name] = T.trim(out), T.now()
                res[name] = T.parse(kept[name])
                raw.write(json.dumps({"at": at[name], "ip": ip, "port": port, "sni": sni, "check": name,
                                      "vantage": v["text"], **res[name], "transcript": kept[name]}, default=str) + "\n")
                raw.flush()
                if not cert and "-showcerts" in args:
                    cert = leaf_info(out)
                    if cert.get("leaf_sha256"):  # check the path on the first certificate, before any further handshake
                        try:
                            path = "|".join(N.path_check(ip, port, res[name]["verify"], cert["leaf_sha256"]))
                        except N.InterceptionError as e:
                            sys.exit(f"[ABORT] {e} (finished services are in {fn})")
                time.sleep(a.gap)
            if only:
                print(f"{ip}:{port} {sni or '-':32s} " + " ".join(
                    f"{k}={T.outcome(r)}({r['version'] or '-'} {r['group'] or ''})" for k, r in res.items()), flush=True)
                continue
            row = {"ip": ip, "port": port, "sni": sni or "", "role": t.get("role", ""), "source": t.get("source", ""),
                   "origin_asn": (origin.get(ip) or (None,))[0] or "", **derive(res, kept, at),
                   "cert_key": f"{cert.get('key_alg') or ''}/{cert.get('key_bits') or ''}",
                   "cert_sig": cert.get("sig_alg") or "", "cert_not_after": cert.get("not_after") or "",
                   "cert_subject": (cert.get("subject") or "")[:120], "cert_issuer": (cert.get("issuer") or "")[:120],
                   "leaf_sha256": cert.get("leaf_sha256") or "", "path_check": path, "vantage": v["text"], "probed_at": T.now()}
            res_w.writerow(row); res_f.flush(); os.fsync(res_f.fileno()); n += 1
            print(f"{ip}:{port} {sni or '-':32s} {row['tier']:34s} weak={row['classical_weak'] or '-'}", flush=True)
    finally:
        raw.close()
        if res_f: res_f.close()
    if only:
        return reparse(a.out, cols={"tls13_classical", "tls13_classical_at", "tier"})
    print("wrote", fn, n, "services")


if __name__ == "__main__":
    main()
