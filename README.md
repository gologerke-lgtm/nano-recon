# nano-recon

Zero-dependency Node.js concurrent TCP port scanner, HTTP security header grader, and endpoint discovery CLI built on native `node:net` and `fetch()`.

## Features

- **Concurrent TCP Port Scanner (`scanPorts`)**: Scans ports using a bounded worker pool, measures connection latency, and captures passive service banners.
- **HTTP Security Header Grader (`auditHttpHeaders`)**: Scores responses (`A+` to `F`) across 7 security headers (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, COOP, CORP, `Permissions-Policy`) and flags leaky `Server` / `X-Powered-By` headers.
- **Endpoint Discovery (`probeEndpoints`)**: Checks common operational routes (`/health`, `/metrics`) and detects exposed sensitive files (`/.env`, `/.git/config`).

## Quick Start

~~~bash
node ./bin/cli.js http://127.0.0.1:4100
node ./bin/cli.js http://127.0.0.1:4100 --json
~~~

## Test

~~~bash
npm test
~~~
