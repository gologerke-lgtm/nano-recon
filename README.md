# nano-recon

Zero-dependency Node.js concurrent TCP port scanner, TLS certificate inspector, DNS auditor, and HTTP security header grader built on native `node:net`, `node:tls`, `node:dns`, and `fetch()`.

## Features

- **Concurrent TCP Port Scanner (`scanPorts`)**: Scans ports using a bounded worker pool, measures connection latency, and captures passive service banners.
- **TLS Certificate Inspector (`inspectTls`)**: Connects with SNI, extracts leaf certificate subject/issuer/SANs, reports TLS protocol & cipher, and calculates days until expiration.
- **DNS & Email Security Auditor (`inspectDns`)**: Resolves `A`, `AAAA`, `MX`, `NS`, and `TXT` records and checks SPF (`v=spf1`) and DMARC (`v=dmarc1`) coverage.
- **HTTP Security Header Grader (`auditHttpHeaders`)**: Scores responses (`A+` to `F`) across 7 security headers and flags leaky `Server` / `X-Powered-By` headers.
- **Endpoint Discovery (`probeEndpoints`)**: Checks operational routes (`/health`, `/metrics`) and detects exposed sensitive files (`/.env`, `/.git/config`).

## Quick Start

~~~bash
node ./bin/cli.js http://127.0.0.1:4100
node ./bin/cli.js https://example.com
node ./bin/cli.js https://example.com --json
~~~

## Test

~~~bash
npm test
~~~
