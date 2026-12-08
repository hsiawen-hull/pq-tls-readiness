# Post-Quantum Encryption Readiness — Example University

**TLP:AMBER** — for Example University IT and security staff only. Prepared 2026-01-15 by the example assessor. Severity: **Info** (readiness, not a vulnerability).

## Summary

We checked how 8 of 10 internet-facing TLS services at Example University negotiate encryption keys, and whether they use the new hybrid post-quantum key exchange (ML-KEM combined with X25519). **1 of 8** uses post-quantum key exchange with no fallback: it negotiates the hybrid and refuses both older protocols and classical-only TLS 1.3. 1 is post-quantum with a classical fallback: current clients get the hybrid, but a client offering only classical groups still gets classical key exchange. 1 offers the hybrid with no older protocols, but whether a client offering only classical groups is still accepted was not tested. 2 more offer the hybrid but still accept TLS 1.2 or older (or choose a classical group first), so clients that do not use the hybrid get classical sessions; these are counted as weak. 1 also accepts the stronger ML-KEM-1024 hybrid that CNSA 2.0 requires for national security systems. 2 services still accept older encryption; see "Older encryption still accepted".

Why it matters: traffic recorded today with classical key exchange could be decrypted later by a large quantum computer ("harvest now, decrypt later"). Hybrid post-quantum key exchange closes that gap for new sessions. This report is for planning: nothing in it needs emergency change.

| Key-exchange posture | Services |
|---|---|
| Post-quantum only (hybrid key exchange, no fallback) | 1 |
| Post-quantum with classical fallback (hybrid for current clients; classical-only clients still accepted) | 1 |
| Hybrid, no legacy protocols; classical-only TLS 1.3 not tested | 1 |
| Hybrid offered, legacy fallback still accepted (weak) | 1 |
| Hybrid supported, but classical chosen first (weak) | 1 |
| TLS 1.3, classical key exchange only | 2 |
| Classical key exchange, TLS 1.2 or older | 1 |
| No TLS handshake completed from our vantage | 2 |

**What each line means**

| Line | In plain terms | NSA compliant? |
|---|---|---|
| Post-quantum only (hybrid key exchange, no fallback) | Every connection uses post-quantum key exchange; older protocols and classical-only clients are refused. | Partly: key exchange is protected; the full CNSA 2.0 end state also needs ML-KEM-1024 and ML-DSA certificates |
| Post-quantum with classical fallback (hybrid for current clients; classical-only clients still accepted) | Current clients get post-quantum key exchange; clients without it still connect classically. | No: allowed interim step |
| Hybrid, no legacy protocols; classical-only TLS 1.3 not tested | Post-quantum for current clients and no older protocols; classical-only clients not yet tested. | No: allowed interim step at best |
| Hybrid offered, legacy fallback still accepted (weak) | Post-quantum for current clients, but TLS 1.2 or older still lets other clients connect classically. | No |
| Hybrid supported, but classical chosen first (weak) | Post-quantum works only if a client offers nothing else; normal clients get classical. | No |
| TLS 1.3, classical key exchange only | Modern protocol (TLS 1.3), but no post-quantum key exchange. | No |
| Classical key exchange, TLS 1.2 or older | Older protocol only; post-quantum is not possible until TLS 1.3 is enabled. | No |
| No TLS handshake completed from our vantage | We could not connect from our test location, so it was not assessed. | Not assessed |

"NSA compliant" means the CNSA 2.0 end state: TLS 1.3 only, ML-KEM-1024 key exchange, no classical fallback, and ML-DSA certificates. CNSA 2.0 binds US national security systems; for other organizations it is shown as the long-term target (P5).

## Firewall and VPN edge

0 of 2 firewall/VPN services checked use post-quantum key exchange with no fallback. 1 offers the hybrid but still accepts older protocols, so it remains exposed to a classical fallback. Addresses that answer for the same device were checked as a sample rather than one by one.

| Service | Posture | Protocols answered | Group chosen | ML-KEM-1024 | What to do |
|---|---|---|---|---|---|
| vpn.example.edu:443 (198.51.100.10) | Hybrid offered, but legacy fallback still accepted: TLS 1.2 (weak) | TLS 1.3, 1.2 | X25519MLKEM768 | no | Remove RSA key transport now (N2). Once every managed client supports the hybrid, require TLS 1.3 and refuse classical-only key exchange (K3). Until then, clients that only speak TLS 1.2 get classical key exchange, and those sessions can be recorded now and decrypted later. |
| 198.51.100.40:10443 | TLS 1.3, classical key exchange only | TLS 1.3, 1.2 | X25519 | no | Enable the X25519MLKEM768 hybrid if the platform supports it (K1); if not, ask the vendor for its roadmap (K2). |

## Servers and applications

| Service | Posture | Protocols answered | Group chosen | ML-KEM-1024 | What to do |
|---|---|---|---|---|---|
| old.example.edu:443 (198.51.100.25) | Classical key exchange over TLS 1.2 | TLS 1.2, 1.1, 1.0 | RSA key transport (no forward secrecy) | no | Enable TLS 1.3 first (N3); post-quantum key exchange is only defined for TLS 1.3. |
| lms.example.edu:443 (198.51.100.24) | TLS 1.3, classical key exchange only | TLS 1.3, 1.2 | X25519 | no | Enable the X25519MLKEM768 hybrid if the platform supports it (K1); if not, ask the vendor for its roadmap (K2). |
| mail.example.edu:443 (198.51.100.23) | Hybrid supported, but classical chosen first (weak) | TLS 1.3, 1.2 | X25519 | no | Move the ML-KEM hybrid group to the top of the server's key-exchange group order (K1). |
| 198.51.100.30:443 | No TLS handshake completed from our vantage (timed out) | none | - | no | Not assessed. Confirm the service is still in use, then re-check it from a second location. |
| files.example.edu:8443 (198.51.100.31) | No TLS handshake completed from our vantage (connection refused) | none | - | no | Not assessed. Confirm the service is still in use, then re-check it from a second location. |
| sso.example.edu:443 (198.51.100.22) | Hybrid, no legacy protocols; classical-only TLS 1.3 not tested | TLS 1.3 | X25519MLKEM768 | no | Re-check whether TLS 1.3 offers with classical groups only are still accepted. |
| portal.example.edu:443 (198.51.100.21) | Post-quantum with classical fallback (hybrid for current clients; classical-only clients still accepted) | TLS 1.3 | X25519MLKEM768 | no | Current clients already get the hybrid. Once all of your clients support it, stop accepting TLS 1.3 offers with classical groups only, so every session is post-quantum; keep them until then for compatibility (K3). |
| www.example.edu:443 (198.51.100.20) | Post-quantum only (hybrid key exchange, no fallback) | TLS 1.3 | X25519MLKEM768 | yes | None for key exchange. Keep firmware current so the hybrid stays on; plan the certificate migration (P2). |

## Older encryption still accepted

These services still accept encryption that is weak today, before any quantum computer: older protocol versions, or key exchange with no forward secrecy (one stolen server key would decrypt every recorded session). Fixing these comes before post-quantum work. Rate each through your usual vulnerability process.

| Service | What we observed | Guidance |
|---|---|---|
| vpn.example.edu:443 (198.51.100.10) | Accepts RSA key transport (AES256-GCM-SHA384), which has no forward secrecy | N2 |
| old.example.edu:443 (198.51.100.25) | Accepts TLS 1.0 and TLS 1.1; chose a cipher with no forward secrecy (AES256-SHA) | N1, N2 |

## Cloud and vendor-hosted services

2 Example University names are served from cloud or vendor platforms. We did not test these: the provider controls their TLS, so this report states no post-quantum result for them. Confirm each provider's post-quantum roadmap with the vendor (K2). Cloud addresses change, so they are listed by name; the vendor is taken from the name's public DNS record.

| Hostname | Vendor attribution |
|---|---|
| apply.example.edu | example-apply.vendor.example (DNS CNAME) |
| pay.example.edu | pay-frontdoor.cdn.example (DNS CNAME) |

## Recommended next steps

Ordered for this organization, from the guidance in this tool's guidance/actions.csv (the IDs used in the tables):

- **N1 — Refuse TLS 1.0 and TLS 1.1.** Disable TLS 1.0 and 1.1 (and SSLv3 where a scanner still reports it) on every listed service. RFC 8996 deprecates both versions; they lack modern cipher suites and are a common finding in their own right.
- **N2 — Remove RSA key transport.** Remove cipher suites that use RSA key transport (names without ECDHE or DHE, such as AES256-SHA). They have no forward secrecy: anyone who later obtains the server's private key can decrypt every recorded session.
- **N3 — Enable TLS 1.3.** Enable TLS 1.3 wherever the platform supports it, and plan an upgrade where it does not. Post-quantum hybrid key exchange is defined only for TLS 1.3, so this is the prerequisite for everything below.
- **K1 — Enable and prefer the hybrid key-exchange group.** Turn on the X25519MLKEM768 hybrid group (ML-KEM combined with X25519) and place it first in the server's key-exchange group order, so clients that support it get post-quantum protection by default.
- **K2 — Ask vendors for their post-quantum roadmap.** For appliances and cloud or vendor-hosted services you do not configure yourself, ask the provider when hybrid post-quantum key exchange will be supported and enabled, and record the answer.
- **K3 — Drop classical-only key exchange once clients allow.** Once every client of a service supports the hybrid, refuse TLS 1.3 offers that contain only classical groups, so every session is post-quantum. This is usually feasible first on VPN and remote-access services with managed clients.
- **P1 — Keep a cryptographic inventory.** Repeat this assessment periodically and after major changes, and keep the results with your asset inventory, so progress and regressions are visible.
- **P2 — Plan the certificate migration.** Public certificates are still RSA or ECDSA. Plan for post-quantum signatures (ML-DSA) as certificate authorities and clients support them; this is separate from key exchange and moves more slowly.
- **P3 — Include post-quantum support in firewall and VPN replacement.** Where an edge device cannot offer TLS 1.3 or the hybrid, make post-quantum key exchange a requirement in its next replacement or major upgrade.
- **P4 — Build crypto agility.** Keep firmware current and prefer platforms where key-exchange groups and cipher suites are configuration, not code, so algorithms can change without replacing systems.
- **P5 — Long-term target: the CNSA 2.0 end state.** NSA's CNSA 2.0 suite (TLS 1.3 only, ML-KEM-1024, no classical fallback, ML-DSA certificates) binds US national security systems. For other organizations it is a useful description of where post-quantum migration ends.

## How this was measured

### Which services were tested

The services tested were supplied by the assessor and limited to the address ranges Example University authorized for testing.

- **Cloud and vendor names.** Host names from discovery were looked up in public DNS; names that point outside the authorized ranges are listed as cloud or vendor-hosted, and the vendor shown is the one the name's public DNS record points to (its CNAME), not a guess from the certificate or the web page.

A service that was not in the supplied list, and services on IPv6 addresses unless listed, were not covered.

### Testing

- Each service in scope received seven TLS handshakes on 2026-01-15, spaced seconds apart: hybrid offered first (as current browsers do), hybrid only, ML-KEM-1024 hybrid only, TLS 1.2, and three legacy checks. No web requests, logins or payloads were sent. Testing came from a single location, so a service that did not answer may still be reachable from elsewhere.
- Every service also received a TLS 1.3 handshake offering only classical groups (X25519, P-256, P-384, P-521) on 2026-01-15, to see whether clients without post-quantum support are still accepted.
- Three tiers. **Post-quantum only:** negotiates the hybrid and refuses TLS 1.2 and older as well as classical-only TLS 1.3. **Post-quantum with classical fallback:** current clients get the hybrid, but a client offering only classical groups is still accepted. **Weak:** offers the hybrid but still accepts TLS 1.2 or older. In the last two, clients that do not use the hybrid get classical sessions, which can be recorded now and decrypted later. TLS 1.3's downgrade protection stops an attacker from forcing a hybrid-capable client onto classical key exchange, so the exposure is the clients that cannot use the hybrid.
- We checked that nothing between us and your services was intercepting TLS: certificates that chain to a public CA verified normally. A device or self-signed certificate can only be checked against an outside record of what the device serves, and none was available for this report. 1 service presented a certificate that could not be compared, so interception on our path was not ruled out for it.

### Cross-checking

- No outside scan data was used for this report, so our handshakes were not cross-checked against another vantage. They come from a single location: a service that did not answer may still be reachable from elsewhere, and a re-check from a second location is how to confirm it.

### Scope and severity

- Not covered: IPsec/IKE VPN key exchange, SSH, and certificate signatures (public certificates are still RSA or ECDSA; moving to ML-DSA is a PKI planning item, P2).
- Severity is **Info**: missing post-quantum key exchange is a readiness gap, not a vulnerability, and it does not raise or lower the rating of any other finding.

## References

- RFC 8996: Deprecating TLS 1.0 and TLS 1.1 (IETF) — https://www.rfc-editor.org/rfc/rfc8996
- RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3 (IETF) — https://www.rfc-editor.org/rfc/rfc8446
- SP 800-52 Rev. 2: Guidelines for the Selection, Configuration, and Use of TLS Implementations (NIST) — https://csrc.nist.gov/pubs/sp/800/52/r2/final
- Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3 (draft-ietf-tls-ecdhe-mlkem) (IETF) — https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
- FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM) (NIST) — https://csrc.nist.gov/pubs/fips/203/final
- IR 8547: Transition to Post-Quantum Cryptography Standards (NIST) — https://csrc.nist.gov/pubs/ir/8547/ipd
- Quantum-Readiness: Migration to Post-Quantum Cryptography (joint factsheet) (CISA, NSA and NIST)
- FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA) (NIST) — https://csrc.nist.gov/pubs/fips/204/final
- Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) (NSA)
