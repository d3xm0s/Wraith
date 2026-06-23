# WRAITH

Web Recon & Attack-surface Inspection Toolharness.

A one-shot web recon CLI. Give it a domain and it runs the usual first-pass
loop - DNS, TLS, ports, fingerprint, header and CORS audit, robots/sitemap,
crawl, wordlist discovery, secret sweep - then prints a report (and dumps
JSON if you ask). Pure Ruby stdlib, so it runs wherever Ruby does.

<img src="docs/screenshot.png" alt="WRAITH" width="440">

## Phases

One run walks these. Any of them can be turned off.

| Phase | Covers |
|-------|--------|
| DNS | A / AAAA / CNAME / NS / MX / TXT, plus a subdomain brute against the apex |
| TLS | subject, issuer, validity, signature alg, SANs, expiry and self-signed checks |
| Ports | TCP connect scan over a top-ports list |
| Target | landing page, title, server, tech fingerprint |
| Header audit | missing hardening headers, stack-leaking headers, cookie flags |
| CORS | origin reflection and wildcard-with-credentials |
| robots & sitemap | paths the site advertises about itself |
| Crawl | routes from HTML and inline JS, kept on the target host |
| Content discovery | concurrent wordlist brute with soft-404 calibration |
| Secrets | sweeps responses for keys, tokens, private keys, JWTs, emails |

Separate `--jwt` mode decodes and audits a token.

## Requirements

Ruby >= 3.0. No gems to run.

## Install

```sh
git clone <your-repo> wraith
cd wraith
chmod +x bin/wraith
ln -s "$PWD/bin/wraith" ~/.local/bin/wraith   # optional, puts it on PATH
```

## Usage

```sh
bin/wraith example.com                 # full run
bin/wraith example.com -o report.json  # + JSON report
bin/wraith example.com --fast          # skip ports, subdomains, bruteforce
bin/wraith example.com -W big          # ~1900-path list
bin/wraith example.com -d 2 -t 50      # deeper crawl, more workers
bin/wraith example.com --match 200,302 # only keep these status codes
bin/wraith example.com --delay 0.5      # slow down behind a WAF / rate limiter
bin/wraith example.com --rate 20        # cap to ~20 requests per second
bin/wraith https://10.10.10.5 -k       # ignore broken/self-signed TLS
bin/wraith example.com -H "Authorization: Bearer ..." --proxy http://127.0.0.1:8080
bin/wraith --jwt eyJhbGciOi...         # decode + audit a token
```

## Flags

```
-u, --url URL            target (also accepted as a positional arg)
-w, --wordlist FILE      custom wordlist file
-W, --wordlist-name NAME bundled list: common (default), big, nextjs, dotnet, php
-d, --depth N            crawl depth (default 1)
-t, --threads N          concurrent workers (default 25)
-T, --timeout SEC        per-request timeout (default 10)
    --match a,b,c        only keep these status codes
    --delay SEC          delay between requests per worker
    --rate N             cap total requests per second
    --retry N            retry a 429 up to N times with backoff
-H, --header 'K: V'      extra request header, repeatable
-A, --user-agent UA      custom user agent
    --proxy URL          http proxy
-k, --insecure           skip TLS verification
-o, --output FILE        write a JSON report
    --jwt TOKEN          decode and audit a JWT, then exit

    --fast               skip ports, subdomains and bruteforce
    --no-dns             skip DNS recon
    --no-subdomains      skip subdomain brute
    --no-tls             skip TLS inspection
    --no-ports           skip the port scan
    --no-crawl           skip crawling
    --no-bruteforce      skip content discovery
    --no-auto-wordlist   do not merge a stack list automatically
    --no-secrets         skip the secret sweep
    --no-banner          no banner

    --list-wordlists     list bundled wordlists and exit
-v, --version
-h, --help
```

## Wordlists

Bundled lists are in `data/wordlists/`. See them with `--list-wordlists`.

| List | Size | Use |
|------|------|-----|
| common | ~470 | default |
| big | ~1900 | deep sweep (`-W big`) |
| nextjs | ~60 | Next.js / React |
| dotnet | ~60 | ASP.NET / IIS |
| php | ~70 | PHP / WordPress |

Selection: a custom `-w FILE` wins, then `-W NAME`, otherwise `common`. On
top of that, the matched fingerprint pulls in the relevant stack list
automatically (Next.js app -> `nextjs` paths get merged). Disable with
`--no-auto-wordlist`.

## JSON output

`-o report.json` gives you something to diff between runs or pipe onward:

```json
{
  "target": "https://example.com",
  "host": "example.com",
  "generated_at": "2026-06-23T10:00:00Z",
  "tool": "wraith 1.0.0",
  "dns": { "records": [{ "type": "A", "value": "93.184.216.34" }], "subdomains": [] },
  "tls": { "issuer": "...", "not_after": "2026-09-01T00:00:00Z", "sans": ["example.com"] },
  "ports": [{ "port": 443, "service": "https" }],
  "status": 200,
  "tech": ["Next.js", "Nginx"],
  "findings": { "headers": [{ "severity": "medium", "title": "Missing CSP" }], "cors": [] },
  "discovered": [{ "url": "https://example.com/api", "status": 200, "length": 1024, "response_ms": 83 }],
  "secrets": [{ "kind": "Email address", "sample": "ops@example.com", "source": "https://example.com" }]
}
```

## Layout

```
wraith/
  bin/wraith              entry point and phase orchestration
  lib/wraith.rb           loader
  lib/wraith/
    http_client.rb        net/http wrapper
    dns_recon.rb          dns + subdomain brute
    tls_inspector.rb      certificate inspection
    port_scan.rb          tcp connect scan
    crawler.rb            route extraction
    harvester.rb          robots.txt / sitemap.xml
    calibrator.rb         soft-404 calibration
    content_scan.rb       wordlist discovery
    header_audit.rb       header / cookie findings
    cors_check.rb         cors probe
    fingerprint.rb        stack detection
    secret_scanner.rb     response secret sweep
    jwt_analyzer.rb       jwt decode + audit
    reporter.rb           terminal / json output
    banner.rb
    colors.rb
    version.rb
  data/wordlists/
    common.txt  big.txt  nextjs.txt  dotnet.txt  php.txt
```

## Notes

Content discovery treats 429 as rate limiting, not a finding - those
responses are dropped, and if they keep coming the scan stops early instead
of hammering a WAF. Behind a rate limiter, reach for `--delay`, `--rate` or
fewer `--threads`.

DNS brute, port scanning and content discovery are loud and touch the
target directly. Only run this against systems you own or are authorized to
test. You are responsible for how you use it.

## License

Copyright (c) 2026 d3xm0s
