#!/usr/bin/env node
import { scanPorts, COMMON_PORTS } from '../src/ports.js';
import { auditHttpHeaders, probeEndpoints } from '../src/http.js';

const args = process.argv.slice(2);
const rawTarget = args.find((a) => !a.startsWith('--')) || 'http://127.0.0.1:4100';
const jsonOutput = args.includes('--json');

const url = rawTarget.startsWith('http://') || rawTarget.startsWith('https://')
  ? new URL(rawTarget)
  : new URL(`http://${rawTarget}`);

const host = url.hostname;
const targetPort = url.port ? Number(url.port) : null;
const portsToScan = targetPort && !COMMON_PORTS.includes(targetPort)
  ? [...COMMON_PORTS, targetPort]
  : COMMON_PORTS;

try {
  const portResults = await scanPorts(host, portsToScan);
  const openPorts = portResults.filter((p) => p.open);

  let httpReport = null;
  let endpoints = null;

  if (targetPort || openPorts.some((p) => p.port === 80 || p.port === 443)) {
    const base = targetPort ? `${url.protocol}//${host}:${targetPort}` : `${url.protocol}//${host}`;
    httpReport = await auditHttpHeaders(base);
    endpoints = await probeEndpoints(base);
  }

  if (jsonOutput) {
    console.log(JSON.stringify({ host, openPorts, httpReport, endpoints }, null, 2));
    process.exit(0);
  }

  console.log(`\n🔎 nano-recon target audit: ${host}`);
  console.log(`   Open Ports (${openPorts.length}/${portsToScan.length} scanned):`);
  for (const p of openPorts) {
    console.log(`   • ${p.port}/tcp OPEN (${p.latencyMs}ms)${p.banner ? ` — ${p.banner}` : ''}`);
  }

  if (httpReport) {
    console.log(`\n🛡️  HTTP Security Headers (${httpReport.url} -> HTTP ${httpReport.status}):`);
    console.log(`   Grade: ${httpReport.grade} (${httpReport.score}/100)`);
    if (httpReport.missing.length > 0) {
      console.log(`   Missing: ${httpReport.missing.join(', ')}`);
    }
    if (httpReport.leaks.length > 0) {
      console.log(`   Leaky Headers: ${httpReport.leaks.map((l) => `${l.header}: ${l.value}`).join(', ')}`);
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
