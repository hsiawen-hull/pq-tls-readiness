# pq-tls-readiness

Measure whether an organization's internet-facing TLS services use **post-quantum key exchange**, and write a plain-
language readiness report with next steps.

Traffic recorded today with classical key exchange could be decrypted later by a large quantum computer ("harvest now,
decrypt later"). The fix for new sessions is the hybrid **X25519MLKEM768** group (ML-KEM combined with X25519) in
TLS 1.3. This tool checks, service by service, whether that hybrid is offered, preferred and enforced, and what older
encryption is still accepted.

> **Use it only on systems you are authorized to test.** The probe sends real TLS handshakes and refuses to contact any
> address outside the scope file you give it. The optional cloud-name check contacts only host names you list
> separately as authorized.

## What it does

| Step | Script | Traffic |
|---|---|---|
| 1. Probe | `pqtls/probe.py` | Eight TLS handshakes per service, one every few seconds, only to addresses inside `--scope` |
| 2. Cross-check (optional) | `pqtls/vantage.py` | Censys / Shodan API lookups by address. None to the target |
| 3. Join | `pqtls/join.py` | DNS lookups only |
| 4. Cloud names (optional) | `pqtls/cloud_http.py` | At most four HTTPS `HEAD /` requests per name, only for names listed in `--authorized` |
| 5. Report | `pqtls/report.py` | None |

Each service ends in one tier:

| Tier | Meaning |
|---|---|
| Post-quantum only | Hybrid negotiated; TLS 1.2 and older refused; classical-only TLS 1.3 refused |
| Post-quantum with classical fallback | Hybrid for current clients; a client offering only classical groups still connects |
| Hybrid, fallback checks incomplete | Hybrid, no older protocol answered, but a fallback check gave no clear answer |
| Hybrid with legacy fallback (weak) | Hybrid offered, but TLS 1.2 or older still accepted |
| Hybrid supported, not preferred (weak) | The server chooses a classical group when the client offers both |
| TLS 1.3, classical only | TLS 1.3 without the hybrid |
| No TLS 1.3 | TLS 1.2 or older only: the hybrid is not possible yet |
| Checks incomplete | TLS answered, but the check that decides post-quantum support gave no clear answer |
| No handshake | Did not answer from this vantage (timed out / refused / rejected) |

A refusal means the server answered the offer with a TLS alert, or reset or closed the connection after receiving it (the
way many TLS stacks and middleboxes turn down an unsupported version or group). A timeout or a failure to connect is
reported as incomplete, never as refused, so the tool does not claim "no fallback" or "no hybrid" without an answer. Results describe
the offers the probe made (the classical-only check offers X25519, P-256, P-384 and P-521).

Older encryption is reported separately: TLS 1.0/1.1, RSA key transport (no forward secrecy) and weak Diffie-Hellman.

## Requirements

- Python 3.9+ (standard library only)
- OpenSSL **3.5 or newer** on `PATH` (the ML-KEM hybrid groups). The probe checks and refuses older builds.
- `dig` for vendor attribution of cloud names (optional)

## Quick start

```sh
mkdir -p runs/example-org
# start from the example inputs and replace them with your own services and authorized ranges (see "Inputs")
cp examples/sample-run/targets.csv examples/sample-run/scope.txt runs/example-org/
python3 pqtls/probe.py --targets runs/example-org/targets.csv --scope runs/example-org/scope.txt --out runs/example-org
python3 pqtls/join.py  --dir runs/example-org --scope runs/example-org/scope.txt
python3 pqtls/report.py --dir runs/example-org --name "Example Org" --out runs/example-org/report --author "Your Team"
```

A complete synthetic run (inputs, intermediate files and the finished report) is in
[`examples/sample-run/`](examples/sample-run/report/). Every address and name in it is from the documentation ranges.

## Inputs

**`targets.csv`**: one service per row: `ip,port,sni,role,source`.
- `sni` is the host name to present (blank = connect by address).
- `role` is free text. A role containing `edge`, `vpn` or `firewall` marks a firewall/VPN service, which gets different
  next steps, because its clients are usually managed. Adding `sample` means "one of many addresses for the same device".

**`scope.txt`**: the CIDR ranges you are authorized to test, one per line (a bare address means that one host). Every
probed address must be inside it. A range with host bits set, such as `198.51.100.42/24`, is an error rather than being
widened silently. `--deny deny.txt` takes ranges out again. The probe also refuses to run when this machine's own public
address is inside the scope (that would be an internal view) or in an AS listed with `--forbid-asn`.

**`names.txt`** (optional): host names from your discovery. Names that resolve (IPv4 or IPv6) outside the scope are
listed as hosted elsewhere (cloud, vendor or partner), with their DNS CNAME shown as the likely provider; ownership is
not verified. They are never probed. To sort them into real services and redirect-only names, run `cloud_http.py` with
`--authorized` listing the names whose owner and host have agreed to a HEAD request.

**`external_tls_findings.csv`** (optional): findings from another scanner or ratings service, with the columns
`evidence_key` (host:port), `observed` (ip:port), `pq_flag` (True/False), `last_seen` and `messages`. Name the source with
`join.py --external-name "..."`.

## Basic and enriched runs

Every outside source is optional. A **basic run** needs no accounts: the report says the results come from a single
vantage and were not cross-checked. It says device or self-signed certificates could not be compared, and it names no
outside source. An **enriched run** adds any of the following:

- Censys (`CENSYS_PAT`, `CENSYS_ORG_ID`) and Shodan (`SHODAN_API_KEY`), read from the environment only, via `vantage.py`
- an external findings file

Enrichment adds a "3rd party verification" column, a list of disagreements and more cloud names. It never changes a tier.
Which sources a run used is recorded in `sources.json`, and every source-dependent sentence in the report is built from it.

## Safety design

- **Enumeration only.** Each check is one ClientHello. The connection closes after the server's reply. No HTTP, no
  credentials, no payloads.
- **Scope gate.** Addresses outside `--scope`, or inside `--deny`, are never probed. `cloud_http.py` contacts only names
  in `--authorized`; it checks every A and AAAA answer against the scope and deny lists, skips a name that resolves inside
  them, and connects to the checked address itself, so a DNS change between check and connection cannot redirect it.
- **Rate.** One handshake every `--gap` seconds (default 3, minimum 1), one service at a time. Each check is at most one
  TLS handshake by `openssl s_client` with empty input, after which the client closes the connection.
- **Egress check.** This machine's public address is looked up with any HTTP proxy bypassed (OpenSSL does not use one),
  for IPv6 too when there are IPv6 targets, and the run fails closed if it cannot be determined. A machine with
  destination-specific routing (split-tunnel VPN) could still reach targets another way: run from a host whose routing
  you know.
- **Interception check.** On the first certificate of each service, before any further handshake: a leaf that chains to a
  trusted CA and matches the service name (or address) counts as clean. Any other leaf (device-issued, self-signed or
  mismatched) is compared with Censys's record when available, and the run stops if they differ; a match corroborates
  but does not prove a clean path. Without Censys it is marked unverified.
  Caveat: if this machine trusts a TLS-inspection CA (common on managed corporate laptops), interception by it looks
  trusted. Run from a machine without such a CA.
- **Interruptions.** Each service is written as soon as it finishes. Re-running into the same `--out` resumes, and refuses
  if the egress or Censys configuration changed, so one run never mixes evidence from two vantages.
  `probe.py --reparse` rebuilds the derived columns from the recorded transcripts without sending anything.
- **Report hygiene.** `report.py --deny-terms FILE` refuses to write when a listed term appears in the Markdown or the CSV.
  Use it to keep one client's name out of another client's report. Text that came from targets (names, redirect targets,
  CNAMEs) is escaped before it goes into the Markdown tables, and CSV cells that could be read as spreadsheet formulas are
  prefixed with `'`.

## Outputs

- `probe_raw.jsonl`: every handshake, with a trimmed transcript
- `probe_results.csv`: one row per service
- `pqc_posture.csv`: the joined per-service table
- `passive_only.csv`: cloud and vendor names
- `dns.csv`: name resolutions captured once
- `sources.json`
- `SUMMARY.md`
- the report: `<Name>_PQ_readiness_<date>.md` and `.csv`

The report names the organization's own hosts. Mark it with `--tlp` (default `TLP:AMBER`) and share it accordingly.

## Guidance

The next steps cite IDs from [`guidance/actions.csv`](guidance/actions.csv), with sources in
[`guidance/references.csv`](guidance/references.csv):

- **N1–N3:** fix older encryption now
- **K1–K4:** post-quantum key exchange
- **P1–P5:** planning

The long-term reference point is NSA's CNSA 2.0 end state: TLS 1.3 only, ML-KEM-1024, no classical fallback, ML-DSA
certificates. It binds US national security systems; for everyone else it is shown as the eventual target.

## Not covered

IPsec/IKE VPN key exchange, SSH, and certificate signatures (moving to ML-DSA is a PKI planning item). SSLv3 cannot be
tested with OpenSSL 3; it appears only when an external findings file reports it.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

The tests run fully offline: sockets are disabled, handshakes are served from hand-written transcripts, and DNS comes from
a fixture. They cover every tier, crash-and-resume, the scope and egress gates, basic and enriched reports, and the
deny-terms check. They also confirm that `examples/sample-run/` is current. After an intended change, regenerate it with
`python3 tests/test_pqtls.py --update-example`.

## Using it with an AI agent

[`AGENTS.md`](AGENTS.md) and [`skills/pq-tls-readiness/SKILL.md`](skills/pq-tls-readiness/SKILL.md) describe the
workflow for any agent that can run shell commands. Point the agent at them and give it the scope.

## License

MIT. See [LICENSE](LICENSE).
