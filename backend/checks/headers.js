const { fetchWithTimeout } = require('./util');

// Headers we check for, and what an attacker gains when each is missing.
const SECURITY_HEADERS = [
  {
    key: 'strict-transport-security',
    label: 'Strict-Transport-Security',
    severity: 'high',
    whyItMatters: 'Without HSTS, visitors can be silently downgraded to plain HTTP and have their traffic intercepted.'
  },
  {
    key: 'x-frame-options',
    label: 'X-Frame-Options',
    severity: 'medium',
    whyItMatters: 'Missing this allows the site to be embedded in a hidden iframe for clickjacking attacks.'
  },
  {
    key: 'x-content-type-options',
    label: 'X-Content-Type-Options',
    severity: 'low',
    whyItMatters: 'Without "nosniff", browsers may misinterpret file types, enabling some injection attacks.'
  },
  {
    key: 'content-security-policy',
    label: 'Content-Security-Policy',
    severity: 'high',
    whyItMatters: 'Without a CSP, a single XSS bug can run arbitrary attacker scripts in visitors\' browsers.'
  },
  {
    key: 'referrer-policy',
    label: 'Referrer-Policy',
    severity: 'low',
    whyItMatters: 'Without this, full page URLs (sometimes containing tokens) can leak to third-party sites via the Referer header.'
  }
];

/**
 * Fetches the target and reports which recommended security headers are present/missing.
 * This is a passive check: it only reads headers a normal browser request would receive.
 */
async function checkHeaders(targetUrl) {
  const findings = [];
  let statusCode = null;
  let serverHeader = null;

  try {
    const res = await fetchWithTimeout(targetUrl.toString(), { method: 'GET' });
    statusCode = res.status;
    serverHeader = res.headers.get('server') || null;

    for (const h of SECURITY_HEADERS) {
      const present = res.headers.has(h.key);
      findings.push({
        header: h.label,
        present,
        severity: present ? 'ok' : h.severity,
        detail: present
          ? `Present (${res.headers.get(h.key)})`
          : `Missing — ${h.whyItMatters}`
      });
    }

    if (serverHeader) {
      findings.push({
        header: 'Server banner',
        present: true,
        severity: 'info',
        detail: `Server identifies itself as "${serverHeader}". Consider suppressing this — it helps attackers fingerprint your stack.`
      });
    }
  } catch (err) {
    findings.push({
      header: 'HTTP request',
      present: false,
      severity: 'error',
      detail: `Could not reach the site to check headers: ${err.message}`
    });
  }

  return { statusCode, findings };
}

module.exports = { checkHeaders, SECURITY_HEADERS };
