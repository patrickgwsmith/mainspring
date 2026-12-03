# mainspring

A self-contained, zero-dependency Go CLI for inspecting TLS certificates, auditing post-quantum readiness, comparing independent DNS-over-HTTPS (DoH) resolvers, and anchoring trust in out-of-band SHA-256 fingerprint pins.

```sh
go install github.com/patrickgwsmith/mainspring@latest
```

## Survey examples

These commands audit the companies' listed domains, which may use different TLS settings from their customer services.

### Technology & AI

```sh
mainspring survey 1password.com adobe.com amazon.com amd.com anthropic.com \
  apple.com atlassian.com chatgpt.com claude.ai discord.com docker.com \
  dropbox.com facebook.com github.com gitlab.com google.com ibm.com \
  icloud.com instagram.com intel.com linkedin.com meta.com microsoft.com \
  mistral.ai mozilla.org netflix.com npmjs.com nvidia.com office.com okta.com \
  openai.com oracle.com outlook.com perplexity.ai proton.me pypi.org \
  reddit.com salesforce.com samsung.com shopify.com signal.org slack.com \
  spotify.com tesla.com tiktok.com whatsapp.com wikipedia.org x.ai x.com \
  youtube.com zoom.us
```

### Hosting & CDNs

```sh
mainspring survey akamai.com aws.amazon.com cloudflare.com digitalocean.com \
  fastly.com fly.io github.io google.com heroku.com hetzner.com netlify.com \
  pages.dev railway.com render.com supabase.com vercel.com workers.dev
```

### APIs & Package Registries

Unlike the other sections, these are the endpoints that package managers, SDKs and build tools actually connect to.

```sh
mainspring survey acme-v02.api.letsencrypt.org api.anthropic.com \
  api.cloudflare.com api.github.com api.mistral.ai api.nuget.org \
  api.openai.com api.sendgrid.com api.stripe.com api.telegram.org \
  api.twilio.com api.vercel.com archive.ubuntu.com auth.docker.io \
  cdn.jsdelivr.net cdnjs.cloudflare.com codeload.github.com crates.io \
  deb.debian.org dl.google.com dynamodb.us-east-1.amazonaws.com \
  ec2.us-east-1.amazonaws.com esm.sh files.pythonhosted.org \
  fonts.googleapis.com formulae.brew.sh gcr.io \
  generativelanguage.googleapis.com ghcr.io graph.microsoft.com hex.pm \
  huggingface.co index.crates.io jsr.io lambda.us-east-1.amazonaws.com \
  login.microsoftonline.com management.azure.com mcr.microsoft.com nodejs.org \
  oauth2.googleapis.com objects.githubusercontent.com proxy.golang.org \
  public.ecr.aws pypi.org quay.io raw.githubusercontent.com \
  registry-1.docker.io registry.npmjs.org registry.yarnpkg.com \
  repo.maven.apache.org repo.packagist.org repo1.maven.org rubygems.org \
  s3.amazonaws.com static.crates.io storage.googleapis.com sts.amazonaws.com \
  sum.golang.org unpkg.com www.googleapis.com
```

### Finance & Payments

```sh
mainspring survey abnamro.com adyen.com americanexpress.com anz.com.au \
  asb.co.nz axisbank.com bankfab.com bankmandiri.co.id bankofamerica.com \
  banorte.com barclays.co.uk bbva.com bca.co.id bdo.com.ph bendigobank.com.au \
  blackrock.com bloomberg.com bni.co.id bnpparibas.com bpi.com.ph bri.co.id \
  capitalone.com chase.com cimb.com.my citi.com coinbase.com commbank.com.au \
  commerzbank.com credit-agricole.com danskebank.com db.com dbs.com dnb.no \
  emiratesnbd.com fidelity.com fnb.co.za goldmansachs.com hangseng.com \
  hdfcbank.com hsbc.com icicibank.com ing.com intesasanpaolo.com itau.com.br \
  jpmorgan.com juliusbaer.com kbc.com kbstar.com kiwibank.co.nz lloydsbank.com \
  macquarie.com mastercard.com maybank2u.com.my metrobank.com.ph monzo.com \
  morganstanley.com nab.com.au nasdaq.com natwest.com nordea.com \
  nubank.com.br nyse.com ocbc.com paypal.com professional.bloomberg.com \
  rabobank.com rbc.com revolut.com santander.com sbi.co.in scb.co.th \
  schwab.com shinhan.com societegenerale.com standardbank.co.za stripe.com \
  td.com ubs.com unicredit.it unionbankph.com uob.com.sg up.com.au usbank.com \
  vanguard.com visa.com wellsfargo.com westpac.com.au wise.com \
  www.ctbcbank.com www.kasikornbank.com www.mufg.jp www.smbc.co.jp zkb.ch
```

### News & Media

```sh
mainspring survey abc.net.au aljazeera.com apnews.com axios.com bbc.com \
  cbc.ca cbsnews.com cnn.com dw.com economist.com elpais.com euronews.com \
  france24.com ft.com latimes.com lemonde.fr nbcnews.com news.sky.com \
  nikkei.com npr.org nytimes.com pbs.org politico.com propublica.org \
  reuters.com scmp.com smh.com.au spiegel.de telegraph.co.uk theatlantic.com \
  theguardian.com thetimes.com time.com usatoday.com washingtonpost.com wsj.com
```

### Government & Public Services

```sh
mainspring survey admin.ch aph.gov.au ato.gov.au australia.gov.au \
  bankofengland.co.uk bsi.bund.de bund.de canada.ca cdc.gov cisa.gov \
  congress.gov cyber.gc.ca cyber.gouv.fr cyber.gov.au defense.gov dhs.gov \
  ecb.europa.eu enisa.europa.eu europa.eu fbi.gov fda.gov federalreserve.gov \
  gob.mx gov.br gov.ie gov.sg gov.uk government.nl governo.it healthcare.gov \
  house.gov imf.org india.gov.in irs.gov japan.go.jp justice.gov korea.kr \
  lamoncloa.gob.es login.gov medicare.gov my.gov.au nasa.gov nato.int \
  ncsc.gov.uk ncsc.govt.nz nhs.uk nih.gov nist.gov nsa.gov parliament.uk \
  regeringen.se sec.gov senate.gov service-public.fr service.nsw.gov.au \
  servicesaustralia.gov.au ssa.gov state.gov supremecourt.gov treasury.gov \
  un.org usa.gov uscis.gov usps.com va.gov weather.gov whitehouse.gov \
  who.int worldbank.org www.gov.il www.gov.za www.govt.nz
```

## Cheatsheet

```sh
mainspring inspect example.com                      # full report for one domain
mainspring inspect example.com --pin <sha256-hex>   # check against an out-of-band cert fingerprint
mainspring inspect example.com --connect-ip 203.0.113.10   # skip DNS, dial a known IP
mainspring survey vercel.com cloudflare.com         # worst-first table for many domains
cat domains.txt | mainspring survey                 # domains from stdin
mainspring resolve example.com                      # compare Cloudflare, Google, Quad9 and Cisco DoH answers
mainspring inspect example.com --data-dir ./data    # record an observation to history
mainspring history --data-dir ./data example.com    # show past observations and changes
```

Add `--json` for machine-readable output and `--strict-pqc` to treat RSA/P-384 stopgaps as critical.

## Why

Under a threat model where 256-bit elliptic curves (P-256, X25519, Ed25519) may be weakened or broken—and RSA / larger curves are only interim stopgaps—classical X.509 chains, Certificate Transparency logs, and DNSSEC signatures (frequently ECDSA P-256 alg 13 or RSA) cannot be treated as sole sources of trust.

`mainspring` helps by:
- **Auditing TLS key exchange**: verifies whether post-quantum hybrid key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, or `SecP384r1MLKEM1024`) was negotiated and flags classical 256-bit ECC / non-PQ handshakes.
- **Auditing the entire certificate chain** (leaf, intermediates, and verified root CA): flags P-256, Ed25519, DSA, weak RSA, and deprecated signatures; marks RSA-3072+ / P-384 / P-521 as interim stopgaps (or critical with `--strict-pqc`); recognizes FIPS 204 ML-DSA OIDs; parses embedded & TLS handshake RFC 6962 SCTs.
- **Querying four independent, unfiltered DoH resolvers** (`cloudflare` `1.1.1.1`, `google` `8.8.8.8`, `quad9` `9.9.9.10`, `cisco` `208.67.222.2`) directly over IP literals using RFC 8484 DNS wire format with majority quorum, DNSSEC RRSIG/DNSKEY algorithm inspection, and probing up to 4 resolved IPs (or bypassing DNS entirely with `--connect-ip`).
- **Anchoring trust in out-of-band SHA-256 pins**: pass `--pin` (leaf cert SHA-256) and/or `--spki` (leaf SPKI SHA-256) explicitly on `inspect`.
- **Optional local observation history**: pass `--data-dir <dir>` on `inspect` or `survey` to append observations to `<dir>/history.jsonl` and highlight certificate, SPKI, key exchange, IP, and pin status changes (no implicit config directory or environment variable is used).

## Build

Requires Go 1.26+ (stdlib only, no external dependencies). To build from a checkout:

```sh
go build -o mainspring .
```

## Subcommands

### `inspect <domain[:port]>`
Queries Cloudflare, Google, Quad9, and Cisco DoH resolvers (or dials `--connect-ip` directly), probes up to 4 resolved IPs, inspects the TLS handshake and full certificate chain, optionally verifies `--pin` / `--spki`, and records/diffs local history when `--data-dir` is provided.

Flags: `--json`, `--data-dir`, `--connect-ip`, `--strict-pqc`, `--pin`, `--spki`.

```sh
mainspring inspect example.com
mainspring inspect example.com --json
mainspring inspect example.com --connect-ip 203.0.113.10 --pin <sha256-hex>
mainspring inspect example.com --strict-pqc --spki <sha256-hex>
```

### `survey <domain[:port]> [domain[:port]...]`
Concurrently audits multiple domains (passed as arguments and/or piped via stdin) and outputs a concise, worst-first summary table showing status glyphs, negotiated key exchange, leaf public key, critical and warning counts, and the primary issue, followed by a one-line footer. On an interactive terminal, a live progress spinner runs on `stderr` and per-cell semantic coloring highlights weak/post-quantum algorithms, counts, and issues while keeping domain names neutral and scaffolding muted; styling and progress are automatically disabled when output is piped or `NO_COLOR` is set. Exits with the worst exit code across all surveyed domains (`3 > 2 > 1 > 0`).

Flags: `--json`, `--data-dir`, `--strict-pqc`.

```sh
mainspring survey vercel.com cloudflare.com render.com
printf "vercel.com\ncloudflare.com\n" | mainspring survey
mainspring survey vercel.com cloudflare.com --json
```

### `resolve <domain>`
Queries Cloudflare, Google, Quad9, and Cisco DoH resolvers and compares A/AAAA answers, IP agreement quorum, DoH TLS key exchange, and DNSSEC algorithms. A resolver whose DoH connection negotiates key exchange without ML-KEM gets a `DOH_KEX_NON_PQ` warning (`transport_findings` in `--json`). These warnings are about mainspring's own link to the resolver, not the domain, so they don't affect `inspect`/`survey` counts or exit codes.

Flags: `--json`.

```sh
mainspring resolve example.com
mainspring resolve example.com --json
```

### `history --data-dir <dir> [domain[:port]]`
Displays local observations from `<dir>/history.jsonl` along with changes detected between consecutive observations.

Flags: `--data-dir` (required), `--limit`, `--changes-only`, `--json`.

```sh
mainspring history --data-dir ./data example.com
mainspring history --data-dir ./data --changes-only --limit 50 --json
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All checks passed |
| `1` | Usage or runtime/network error |
| `2` | Cryptographic or policy finding (non-PQ key exchange, P-256/Ed25519 in chain, invalid/expired cert) |
| `3` | Trust violation (pin mismatch, TLS chain verification failure, or DNS resolver quorum failure) |
