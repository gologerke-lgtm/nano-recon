import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import tls from 'node:tls';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scanPorts, auditHttpHeaders, probeEndpoints, inspectTls, inspectDns } from '../src/index.js';

describe('nano-recon TCP, TLS, DNS & HTTP reconnaissance', () => {
  test('scanPorts detects open local port and closed unused port', async () => {
    const server = http.createServer((req, res) => res.writeHead(200).end('ok'));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();

    try {
      const results = await scanPorts('127.0.0.1', [port, 59999], { timeoutMs: 200 });
      const openItem = results.find((r) => r.port === port);
      const closedItem = results.find((r) => r.port === 59999);

      assert.equal(openItem.open, true);
      assert.equal(typeof openItem.latencyMs, 'number');
      assert.equal(closedItem.open, false);
    } finally {
      server.close();
    }
  });

  test('auditHttpHeaders grades hardened vs unhardened responses', async () => {
    const unhardened = http.createServer((req, res) => {
      res.writeHead(200, { 'X-Powered-By': 'Express' }).end('hi');
    });
    await new Promise((r) => unhardened.listen(0, '127.0.0.1', r));
    const { port } = unhardened.address();

    try {
      const report = await auditHttpHeaders(`http://127.0.0.1:${port}`);
      assert.equal(report.grade, 'F');
      assert.equal(report.leaks.length, 1);
      assert.equal(report.missing.length, 7);
    } finally {
      unhardened.close();
    }
  });

  test('probeEndpoints flags exposed sensitive files like /.env', async () => {
    const server = http.createServer((req, res) => {
      if (req.url === '/health') return res.writeHead(200).end('ok');
      if (req.url === '/.env') return res.writeHead(200).end('SECRET=123');
      res.writeHead(404).end();
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();

    try {
      const eps = await probeEndpoints(`http://127.0.0.1:${port}`, ['/health', '/.env', '/admin']);
      assert.equal(eps[0].exposed, true);
      assert.equal(eps[0].sensitiveLeak, false);
      assert.equal(eps[1].sensitiveLeak, true);
      assert.equal(eps[2].exposed, false);
    } finally {
      server.close();
    }
  });

  test('inspectTls extracts certificate subject, protocol, and remaining validity days', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nano-recon-tls-'));
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');

    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath, '-out', certPath,
      '-days', '90', '-subj', '/CN=localhost'
    ], { stdio: 'ignore' });

    const [key, cert] = await Promise.all([fs.readFile(keyPath), fs.readFile(certPath)]);
    const tlsServer = tls.createServer({ key, cert }, (socket) => socket.end());
    await new Promise((r) => tlsServer.listen(0, '127.0.0.1', r));
    const { port } = tlsServer.address();

    try {
      const info = await inspectTls('127.0.0.1', port);
      assert.equal(info.subject, 'localhost');
      assert.equal(info.expired, false);
      assert.ok(info.daysRemaining >= 88 && info.daysRemaining <= 90);
      assert.ok(info.protocol.startsWith('TLSv1.'));
    } finally {
      tlsServer.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test('inspectDns handles IP and localhost inputs cleanly', async () => {
    const report = await inspectDns('localhost');
    assert.equal(report.isIpOrLocal, true);
    assert.deepEqual(report.a, ['127.0.0.1']);
  });
});
