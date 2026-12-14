#!/usr/bin/env node
import { scanPorts, COMMON_PORTS } from '../src/ports.js';
import { auditHttpHeaders, probeEndpoints } from '../src/http.js';
import { inspectTls } from '../src/tls.js';
import { inspectDns } from '../src/dns.js';

const args = process.argv.slice(2);
const rawTarget = args.find((a) => !a.startsWith('--')) || 'http://127.0.0.1:4100';
const jsonOutput = args.includes('--json');

const url = rawTarget.startsWith('http://') || rawTarget.startsWith('https://')
  ? new URL(rawTarget)
  : new URL(`http://${rawTarget}`);

const host = url.hostname;
const isHttps = url.protocol === 'https:';
const targetPort = url.port ? Number(url.port) : (isHttps ? 443 : null);
const portsToScan = targetPort && !COMMON_PORTS.includes(targetPort)
  ? [...COMMON_PORTS, targetPort]
  : COMMON_PORTS;

try {
  const [dnsReport, portResults] = await Promise.all([
    inspectDns(host),
    scanPorts(host, portsToScan)
  ]);

  const openPorts = portResults.filter((p) => p.open);
  let tlsReport = null;
  let httpReport = null;
  let endpoints = null;

  if (isHttps || openPorts.some((p) => p.port === 443)) {
    const tlsPort = isHttps && targetPort ? targetPort : 443;
    try {
      tlsReport = await inspectTls(host, tlsPort);
    } catch (err) {
      tlsReport = { error: err.message };
    }
  }

  if (targetPort || openPorts.some((p) => p.port === 80 || p.port === 443)) {
    const base = targetPort ? `${url.protocol}//${host}:${targetPort}` : `${url.protocol}//${host}`;
    httpReport = await auditHttpHeaders(base);
    endpoints = await probeEndpoints(base);
  }

  if (jsonOutput) {
    console.log(JSON.stringify({ host, dnsReport, openPorts, tlsReport, httpReport, endpoints }, null, 2));
    process.exit(0);
  }

  console.log(`\n🔎 nano-recon target audit: ${host}`);
  if (!dnsReport.isIpOrLocal) {
    console.log(`\n🌐 DNS Records:`);
    console.log(`   A     : ${dnsReport.a.join(', ') || 'none'}`);
    console.log(`   AAAA  : ${dnsReport.aaaa.join(', ') || 'none'}`);
    console.log(`   NS    : ${dnsReport.ns.join(', ') || 'none'}`);
    console.log(`   MX    : ${dnsReport.mx.map((m) => `${m.exchange} (${m.priority})`).join(', ') || 'none'}`);
    console.log(`   Email : SPF=${dnsReport.emailSecurity.hasSpf ? 'YES' : 'NO'} · DMARC=${dnsReport.emailSecurity.hasDmarc ? 'YES' : 'NO'}`);
  }

  console.log(`\n🔌 Open Ports (${openPorts.length}/${portsToScan.length} scanned):`);
  for (const p of openPorts) {
    console.log(`   • ${p.port}/tcp OPEN (${p.latencyMs}ms)${p.banner ? ` — ${p.banner}` : ''}`);
  }

  if (tlsReport) {
    console.log(`\n🔒 TLS Certificate:`);
    if (tlsReport.error) {
      console.log(`   Error   : ${tlsReport.error}`);
    } else {
      const statusTag = tlsReport.expired ? 'EXPIRED' : tlsReport.expiringSoon ? 'EXPIRING SOON' : 'VALID';
      console.log(`   Status  : ${statusTag} (${tlsReport.daysRemaining} days remaining)`);
      console.log(`   Subject : ${tlsReport.subject} · Issuer: ${tlsReport.issuer}`);
      console.log(`   Proto   : ${tlsReport.protocol} (${tlsReport.cipher})`);
      console.log(`   Expires : ${tlsReport.validTo}`);
    }
  }

  if (httpReport) {
    console.log(`\n🛡️  HTTP Security Headers (${httpReport.url} -> HTTP ${httpReport.status}):`);
    console.log(`   Grade   : ${httpReport.grade} (${httpReport.score}/100)`);
    if (httpReport.missing.length > 0) {
      console.log(`   Missing : ${httpReport.missing.join(', ')}`);
    }
    if (httpReport.leaks.length > 0) {
      console.log(`   Leaks   : ${httpReport.leaks.map((l) => `${l.header}: ${l.value}`).join(', ')}`);
    }
  }

  if (endpoints) {
    console.log(`\n📡 Endpoint Discovery:`);
    for (const ep of endpoints) {
      const tag = ep.sensitiveLeak ? ' [CRITICAL LEAK]' : ep.exposed ? ' [OPEN]' : '';
      console.log(`   • ${ep.path.padEnd(16)} -> ${ep.status}${tag}`);
    }
  }
  console.log('');
} catch (err) {
  console.error(`Recon failed: ${err.message}`);
  process.exit(1);
}
