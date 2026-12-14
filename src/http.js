const REQUIRED_HEADERS = [
  { name: 'content-security-policy', label: 'Content-Security-Policy', weight: 25 },
  { name: 'x-content-type-options', label: 'X-Content-Type-Options', weight: 15 },
  { name: 'x-frame-options', label: 'X-Frame-Options', weight: 15 },
  { name: 'referrer-policy', label: 'Referrer-Policy', weight: 15 },
  { name: 'cross-origin-opener-policy', label: 'Cross-Origin-Opener-Policy', weight: 10 },
  { name: 'cross-origin-resource-policy', label: 'Cross-Origin-Resource-Policy', weight: 10 },
  { name: 'permissions-policy', label: 'Permissions-Policy', weight: 10 }
];

const DEFAULT_PROBE_PATHS = [
  '/health',
  '/metrics',
  '/api/snapshot',
  '/api/alerts',
  '/.env',
  '/.git/config',
  '/admin'
];

function scoreToGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/**
 * Audits HTTP response headers and calculates a defensive security grade.
 */
export async function auditHttpHeaders(targetUrl) {
  const res = await fetch(targetUrl, { redirect: 'manual' });
  const present = [];
  const missing = [];
  let score = 0;

  for (const h of REQUIRED_HEADERS) {
    const val = res.headers.get(h.name);
    if (val) {
      score += h.weight;
      present.push({ header: h.label, value: val });
    } else {
      missing.push(h.label);
    }
  }

  const leaks = [];
  for (const leaky of ['x-powered-by', 'server']) {
    const val = res.headers.get(leaky);
    if (val) {
      score = Math.max(0, score - 10);
      leaks.push({ header: leaky, value: val });
    }
  }

  return {
    url: targetUrl,
    status: res.status,
    score,
    grade: scoreToGrade(score),
    present,
    missing,
    leaks
  };
}

/**
 * Probes common API, telemetry, and sensitive file routes for exposure.
 */
export async function probeEndpoints(baseUrl, paths = DEFAULT_PROBE_PATHS) {
  const origin = baseUrl.replace(/\/$/, '');
  const results = await Promise.all(
    paths.map(async (route) => {
      try {
        const res = await fetch(`${origin}${route}`, { redirect: 'manual' });
        const sensitive = (route === '/.env' || route === '/.git/config') && res.status === 200;
        return {
          path: route,
          status: res.status,
          exposed: res.status >= 200 && res.status < 300,
          sensitiveLeak: sensitive
        };
      } catch (err) {
        return { path: route, status: 0, exposed: false, sensitiveLeak: false, error: err.message };
      }
    })
  );
  return results;
}
