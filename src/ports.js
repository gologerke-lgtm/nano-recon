import net from 'node:net';

export const COMMON_PORTS = [
  21, 22, 25, 53, 80, 443, 3000, 3306, 4000, 4001, 4100, 5000, 5432, 6379, 8000, 8080, 8443
];

/**
 * Probes a single TCP port with timeout and optional banner grab.
 */
export function probePort(host, port, { timeoutMs = 400 } = {}) {
  return new Promise((resolve) => {
    const start = performance.now();
    const socket = new net.Socket();
    let settled = false;
    let banner = '';

    const finish = (open) => {
      if (settled) return;
      settled = true;
      const latencyMs = Number((performance.now() - start).toFixed(2));
      socket.destroy();
      resolve({ port, open, latencyMs, banner: banner.trim() || null });
    };

    socket.setTimeout(timeoutMs);

    socket.connect(port, host, () => {
      // Wait briefly for passive banners (e.g. SSH/FTP/SMTP), otherwise resolve open immediately
      setTimeout(() => finish(true), 60);
    });

    socket.on('data', (chunk) => {
      banner += chunk.toString('utf8').slice(0, 120);
      finish(true);
    });

    socket.on('timeout', () => finish(false));
    socket.on('error', () => finish(false));
  });
}

/**
 * Scans a list of ports concurrently using a bounded worker pool.
 */
export async function scanPorts(host, ports = COMMON_PORTS, { concurrency = 25, timeoutMs = 400 } = {}) {
  const queue = [...ports];
  const results = [];

  async function worker() {
    while (queue.length > 0) {
      const port = queue.shift();
      const res = await probePort(host, port, { timeoutMs });
      results.push(res);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, ports.length) }, () => worker());
  await Promise.all(workers);

  return results.sort((a, b) => a.port - b.port);
}
