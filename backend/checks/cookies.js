const { fetchWithTimeout } = require('./util');

/**
 * Checks any cookies the site sets on first response for the flags that
 * keep them from being stolen or replayed: Secure, HttpOnly, SameSite.
 * Passive — reads headers from a normal GET request.
 */
async function checkCookies(targetUrl) {
  const findings = [];

  try {
    const res = await fetchWithTimeout(targetUrl.toString(), { method: 'GET' });
    const raw = typeof res.headers.raw === 'function' ? res.headers.raw()['set-cookie'] : null;
    const setCookieHeaders = raw || [];

    if (setCookieHeaders.length === 0) {
      findings.push({
        check: 'Cookies',
        severity: 'info',
        detail: 'No cookies set on the homepage response — nothing to check here.'
      });
      return { findings };
    }

    for (const cookieStr of setCookieHeaders) {
      const name = cookieStr.split('=')[0];
      const lower = cookieStr.toLowerCase();
      const flags = {
        secure: lower.includes('secure'),
        httpOnly: lower.includes('httponly'),
        sameSite: lower.includes('samesite')
      };
      const missing = Object.entries(flags)
        .filter(([, present]) => !present)
        .map(([flag]) => flag);

      findings.push({
        check: `Cookie: ${name}`,
        severity: missing.length ? 'medium' : 'ok',
        detail: missing.length
          ? `Missing ${missing.join(', ')} — this cookie could be exposed over unencrypted connections, read by injected scripts, or sent on cross-site requests.`
          : 'Secure, HttpOnly, and SameSite are all set.'
      });
    }
  } catch (err) {
    findings.push({
      check: 'Cookies',
      severity: 'info',
      detail: `Could not check cookies: ${err.message}`
    });
  }

  return { findings };
}

module.exports = { checkCookies };
