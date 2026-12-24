const { fetchWithTimeout } = require('./util');

/**
 * Common files that should NEVER be publicly servable, but often are on
 * quickly-deployed sites. We fetch each one and return its actual content
 * so the admin can see exactly what was exposed.
 */
const SENSITIVE_PATHS = [
  { path: '/.env', label: 'Environment file (.env)', severity: 'high' },
  { path: '/.git/config', label: 'Exposed Git repository', severity: 'high' },
  { path: '/.git/HEAD', label: 'Exposed Git repository (HEAD)', severity: 'high' },
  { path: '/.gitignore', label: 'Git ignore file', severity: 'medium' },
  { path: '/config.php.bak', label: 'Backup config file', severity: 'high' },
  { path: '/wp-config.php.bak', label: 'WordPress backup config', severity: 'high' },
  { path: '/wp-login.php', label: 'WordPress login page', severity: 'medium' },
  { path: '/api', label: 'API endpoint', severity: 'medium' },
  { path: '/admin', label: 'Admin panel', severity: 'medium' },
  { path: '/test.html', label: 'Test page', severity: 'low' },
  { path: '/backup.sql', label: 'SQL backup file', severity: 'high' },
  { path: '/.DS_Store', label: 'macOS directory listing file', severity: 'low' },
  { path: '/phpinfo.php', label: 'Exposed phpinfo() page', severity: 'medium' },
  { path: '/.well-known/security.txt', label: 'security.txt (informational, not a risk)', severity: 'info' }
];

/**
 * Many misconfigured servers return HTTP 200 with a generic page for ANY
 * path (a catch-all route). To reduce false positives, we also fetch a
 * path that almost certainly doesn't exist and compare.
 */
async function checkExposedPaths(targetUrl) {
  const findings = [];
  const base = `${targetUrl.protocol}//${targetUrl.host}`;

  let baselineLength = null;
  try {
    const baselineRes = await fetchWithTimeout(`${base}/shield-scan-baseline-${Date.now()}`);
    baselineLength = (await safeText(baselineRes)).length;
  } catch {
    // If the baseline check fails, we just skip the false-positive filter below.
  }

  for (const item of SENSITIVE_PATHS) {
    try {
      const res = await fetchWithTimeout(`${base}${item.path}`);
      const body = await safeText(res);
      const looksLikeCatchAll =
        baselineLength !== null && Math.abs(body.length - baselineLength) < 20;

      if (res.status === 200 && !looksLikeCatchAll && body.length > 0) {
        findings.push({
          path: item.path,
          label: item.label,
          severity: item.severity,
          detail:
            item.severity === 'info'
              ? `Found at ${item.path}.`
              : `Publicly accessible at ${item.path} — this should return 404/403, not 200.`,
          content: body.substring(0, 5000) // cap at 5KB so we don't blow up the DB
        });
      }
    } catch {
      // Network error on this path = effectively not exposed; skip silently.
    }
  }

  return { findings };
}

async function safeText(res) {
  try {
    return await res.text();
  } catch {
    return '';
  }
}

module.exports = { checkExposedPaths, SENSITIVE_PATHS };
