# mainspring

A self-contained, zero-dependency Go CLI for inspecting TLS certificates, auditing post-quantum readiness, comparing independent DNS-over-HTTPS (DoH) resolvers, and anchoring trust in out-of-band SHA-256 fingerprint pins.

## Why

Under a threat model where 256-bit elliptic curves (P-256, X25519, Ed25519) may be weakened or broken—and RSA / larger curves are only interim stopgaps—classical X.509 chains, Certificate Transparency logs, and DNSSEC signatures (frequently ECDSA P-256 alg 13 or RSA) cannot be treated as sole sources of trust.

`mainspring` helps by:
- **Auditing TLS key exchange**: verifies whether post-quantum hybrid key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, or `SecP384r1MLKEM1024`) was negotiated and flags classical 256-bit ECC / non-PQ handshakes.
- **Auditing the entire certificate chain** (leaf, intermediates, and verified root CA): flags P-256, Ed25519, DSA, weak RSA, and deprecated signatures; marks RSA-3072+ / P-384 / P-521 as interim stopgaps (or critical with `--strict-pqc`); recognizes FIPS 204 ML-DSA OIDs; parses embedded & TLS handshake RFC 6962 SCTs.
- **Querying multiple independent DoH resolvers** (`cloudflare` `1.1.1.1`, `google` `8.8.8.8`, `quad9` `9.9.9.9`, plus custom `https://` DoH URLs) directly over IP literals using RFC 8484 DNS wire format, inspecting DNSSEC RRSIG/DNSKEY algorithms, checking quorum/disagreement, and probing resolved IPs across resolvers and optional HTTP CONNECT proxy vantage points (`--vantage`).
- **Anchoring trust in out-of-band SHA-256 pins**: `pin add` requires an explicitly supplied `--sha256` and/or `--spki-sha256` fingerprint (refusing blind TOFU from the network) and keeps rotation history.
- **Recording local observations over time**: appends every inspection to `history.jsonl` and highlights certificate, SPKI, key exchange, IP, and pin status changes.

## Build

Requires Go 1.26+ (stdlib only, no external dependencies):

```sh
go build -o mainspring .
```

## Subcommands

### `inspect <domain[:port]>`
Fetches DNS across multiple DoH resolvers, probes resolved IPs, inspects the TLS handshake and full certificate chain, checks any stored/flag pin, and records the observation locally.

```sh
./mainspring inspect example.com
./mainspring inspect example.com --json
./mainspring inspect example.com --vantage direct,http://127.0.0.1:8080
./mainspring inspect example.com --strict-pqc --expected-pin <sha256-hex>
```

### `verify <domain[:port]>`
Strict verification mode: requires an out-of-band pin (from the local store or `--expected-pin` / `--expected-spki`), certificate agreement across all probed IPs/vantages, resolver quorum, post-quantum hybrid key exchange, and no critical chain findings.

```sh
./mainspring verify example.com
./mainspring verify example.com --require-ip-agreement --strict-pqc
```

### `resolve <domain>`
Queries multiple independent DoH resolvers and compares A/AAAA answers, IP agreement quorum, DoH TLS key exchange, and DNSSEC algorithms.

```sh
./mainspring resolve example.com
./mainspring resolve example.com --resolvers cloudflare,google,quad9 --require-exact-match --json
```

### `pin <add|list|show|remove>`
Manages out-of-band SHA-256 certificate and SPKI pins stored in `~/.config/mainspring/pins.json` (or `$MAINSPRING_DATA_DIR` / `--data-dir`).

```sh
./mainspring pin add example.com --sha256 <64-hex-chars> --source "verified out-of-band with ops"
./mainspring pin list
./mainspring pin show example.com
./mainspring pin remove example.com
```

### `history [domain[:port]]`
Displays local observations from `history.jsonl` along with changes detected between consecutive observations.

```sh
./mainspring history example.com
./mainspring history --changes-only --limit 50 --json
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All checks passed |
| `1` | Usage, configuration, or runtime/network error |
| `2` | Cryptographic or policy finding (non-PQ key exchange, P-256/Ed25519 in chain, invalid/expired cert, or `--fail-on-warn`) |
| `3` | Trust violation (pin mismatch, unpinned in `verify`, cert disagreement across resolvers/vantages, or resolver quorum failure) |
