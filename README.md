# nano-recon

[![CI](https://github.com/gologerke-lgtm/nano-recon/actions/workflows/ci.yml/badge.svg)](https://github.com/gologerke-lgtm/nano-recon/actions/workflows/ci.yml)

**Zero-dependency TCP port scanner, HTTP security header auditor, and endpoint prober for Node.js.**

Part of the zero-dependency **[nano-ops-cli](https://github.com/gologerke-lgtm/nano-ops-cli)** DevSecOps ecosystem.

## Installation

~~~bash
git clone https://github.com/gologerke-lgtm/nano-recon.git
cd nano-recon
npm link
~~~

## Usage

~~~js
import { scanPorts, auditHttpHeaders, probeEndpoints } from "nano-recon";

const ports = await scanPorts("127.0.0.1", [80, 443, 4100]);
const headers = await auditHttpHeaders("http://localhost:4100/health");
~~~


## Testing

~~~bash
npm test
~~~

## License

MIT
