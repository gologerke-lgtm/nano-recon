import tls from 'node:tls';
import net from 'node:net';

/**
 * Connects via TLS (setting SNI only for hostnames, never IP literals) and inspects certificate validity.
 */
export function inspectTls(host, port = 443, { timeoutMs = 2000, rejectUnauthorized = false } = {}) {
  return new Promise((resolve, reject) => {
    const options = { host, port, rejectUnauthorized };
    if (net.isIP(host) === 0) {
      options.servername = host;
    }

    const socket = tls.connect(options, () => {
      try {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const authorized = socket.authorized;
        socket.end();

        if (!cert || !cert.valid_to) {
          return reject(new Error('No peer TLS certificate returned'));
        }

        const validFrom = new Date(cert.valid_from);
        const validTo = new Date(cert.valid_to);
        const daysRemaining = Math.floor((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24));

        resolve({
          host,
          port,
          authorized,
          protocol,
          cipher: cipher?.name || null,
          subject: cert.subject?.CN || null,
          issuer: cert.issuer?.O || cert.issuer?.CN || null,
          validFrom: validFrom.toISOString(),
          validTo: validTo.toISOString(),
          daysRemaining,
          expired: daysRemaining < 0,
          expiringSoon: daysRemaining >= 0 && daysRemaining <= 30,
          subjectAltNames: cert.subjectaltname
            ? cert.subjectaltname.split(',').map((s) => s.trim().replace(/^DNS:/, ''))
            : []
        });
      } catch (err) {
        socket.destroy();
        reject(err);
      }
    });

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      reject(new Error(`TLS handshake timed out after ${timeoutMs}ms`));
    });

    socket.on('error', (err) => {
      socket.destroy();
      reject(err);
    });
  });
}
