import dns from 'node:dns/promises';
import net from 'node:net';

async function safeResolve(fn) {
  try {
    return await fn();
  } catch {
    return [];
  }
}

/**
 * Resolves A, AAAA, MX, NS, TXT, and DMARC records for a domain.
 */
export async function inspectDns(host) {
  if (net.isIP(host) || host === 'localhost') {
    return {
      host,
      isIpOrLocal: true,
      a: host === 'localhost' ? ['127.0.0.1'] : [host],
      aaaa: [],
      mx: [],
      ns: [],
      txt: [],
      emailSecurity: { hasSpf: false, hasDmarc: false }
    };
  }

  const [a, aaaa, mx, ns, rawTxt, rawDmarc] = await Promise.all([
    safeResolve(() => dns.resolve4(host)),
    safeResolve(() => dns.resolve6(host)),
    safeResolve(() => dns.resolveMx(host)),
    safeResolve(() => dns.resolveNs(host)),
    safeResolve(() => dns.resolveTxt(host)),
    safeResolve(() => dns.resolveTxt(`_dmarc.${host}`))
  ]);

  const txt = rawTxt.map((chunks) => chunks.join(''));
  const dmarcTxt = rawDmarc.map((chunks) => chunks.join(''));

  return {
    host,
    isIpOrLocal: false,
    a,
    aaaa,
    mx: mx.sort((x, y) => x.priority - y.priority),
    ns,
    txt,
    emailSecurity: {
      hasSpf: txt.some((t) => t.toLowerCase().startsWith('v=spf1')),
      hasDmarc: dmarcTxt.some((t) => t.toLowerCase().startsWith('v=dmarc1'))
    }
  };
}
