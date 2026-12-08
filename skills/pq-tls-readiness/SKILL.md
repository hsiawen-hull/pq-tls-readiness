---
name: pq-tls-readiness
description: Measure an organization's internet-facing TLS services for post-quantum (ML-KEM hybrid) key exchange and older encryption, and write a plain-language readiness report with prioritized next steps. Use when asked to check post-quantum or PQC readiness, "harvest now, decrypt later" exposure, X25519MLKEM768 or ML-KEM support, CNSA 2.0 progress, or TLS 1.0/1.1 and forward-secrecy findings across a set of authorized services. Not for cloud or vendor-hosted services (listed, never probed), SSH, IPsec, or certificate signatures.
---

# Post-quantum TLS readiness

Scripts live in `pqtls/` at the repository root. Run them from there with `python3`. Everything below works without any
paid data source. Censys, Shodan and an external findings file are optional additions.

## 0. Authorization first (do not skip)

- Confirm in writing who authorized the test and which address ranges are in scope. Write the ranges to `scope.txt`.
  Without that file, the probe refuses to run.
- If anything is unclear (whose network a range is, whether a host belongs to a vendor), stop and ask. Do not probe to
  find out.
- Never widen the scope to "just check" a nearby address. Never lower `--gap` below its default unless the person who
  authorized the test asks for it.

## 1. Build the inputs

- `targets.csv` with columns `ip,port,sni,role,source`: the organization's own TLS services, inside `scope.txt`.
  - Give firewall/VPN services a role containing `edge`, `vpn` or `firewall`.
  - Add `sample` when several addresses answer for one device.
- `names.txt` (optional): host names from discovery. Names that resolve outside the scope are listed as cloud or
  vendor-hosted and are never probed.
- `external_tls_findings.csv` (optional): an export from another scanner, with columns
  `evidence_key,observed,pq_flag,last_seen,messages`.

## 2. Run

```sh
D=runs/<org>-<YYYYMMDD>
python3 pqtls/probe.py --targets $D/targets.csv --scope $D/scope.txt --out $D        # handshakes (needs OpenSSL 3.5+)
python3 pqtls/vantage.py --dir $D                                                     # optional: needs Censys/Shodan keys
python3 pqtls/join.py --dir $D --scope $D/scope.txt [--external-name "<source>"]
python3 pqtls/cloud_http.py --dir $D --scope $D/scope.txt                             # optional: HEAD per cloud name
python3 pqtls/report.py --dir $D --name "<Organization>" --out $D/report --author "<who>" [--deny-terms deny.txt]
```

- If the probe stops at the egress check, do not work around it. Either this machine is inside the scope (an internal
  view) or its network is one the operator listed as forbidden. Run from another vantage.
- If the probe stops with an interception error, stop the whole assessment. Something on this machine's path may be
  re-signing TLS. Report it to the person who authorized the test.
- If a run is interrupted, re-run the same command: finished services are kept and skipped.

## 3. Review before sharing

- **Read the report end to end.** Every count in the summary should match the tables.
- **Check the "No handshake" rows.** A service that did not answer from one location may still be reachable from another.
  Say so; do not call it retired.
- **Check the disagreements.** Re-check each one rather than picking a side.
- **Severity.** Missing post-quantum key exchange is informational (a readiness gap). TLS 1.0/1.1, RSA key transport and
  weak DH are ordinary findings: rate them through the normal process.
- **Before sending.** The report names the organization's hosts, so mark it (`--tlp`). Use `--deny-terms` with the names
  of other clients, so none appears in this one.

## 4. If something fails

| Symptom | Meaning / fix |
|---|---|
| `OpenSSL 3.5 or newer is required` | Install a newer OpenSSL, or put one first on `PATH` |
| `refusing to run without a scope` | Write `scope.txt`, one CIDR per line |
| `[skip] ... outside --scope` | The target is not in an authorized range: confirm before adding the range |
| `no 'tier' column` | Run `probe.py --reparse --out <dir>`, then `join.py` (no network) |
| `probe_results.csv changed after join.py` | Re-run `join.py` before `report.py` |
| `[REFUSED] denied term(s)` | A listed name appears in the report. Find it (often a role or host name) and fix the input |
