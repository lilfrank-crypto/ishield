/**
 * Maps each finding to the fix that resolves it. The admin dashboard shows
 * this next to every problem so you (and the client) know exactly what to do.
 */

const HEADER_FIXES = {
  'Strict-Transport-Security':
    'Add the header `Strict-Transport-Security: max-age=31536000; includeSubDomains` so browsers only ever talk to the site over HTTPS.',
  'Content-Security-Policy':
    'Add a `Content-Security-Policy` header (start with `default-src \'self\'`) to stop injected or stolen scripts running on the page.',
  'X-Content-Type-Options':
    'Send `X-Content-Type-Options: nosniff` so the browser uses the real file type instead of guessing (stops MIME-sniffing attacks).',
  'X-Frame-Options':
    'Send `X-Frame-Options: SAMEORIGIN` (or `DENY`) so the site can\'t be loaded inside another site\'s iframe (stops clickjacking).',
  'Referrer-Policy':
    'Send `Referrer-Policy: strict-origin-when-cross-origin` so the full URL is not leaked to other sites when a visitor clicks out.'
};

const CHECK_FIXES = {
  'TLS version': 'Disable TLS 1.0 and 1.1 on the server and require TLS 1.2 or higher — older versions are vulnerable to known attacks.',
  'Cipher suite': 'Restrict the server to strong AES-GCM cipher suites and drop the weak one it picked (RC4 / 3DES / MD5 based).',
  'Certificate trust': 'Replace the certificate with one signed by a trusted CA — the easiest free option is Let\'s Encrypt.',
  'Certificate domains': 'Re-issue the certificate so it lists every domain the site actually uses.',
  'Certificate expiry': 'Renew the certificate before the date above — automate it with ACME / Let\'s Encrypt so it never lapses again.',
  'HTTP → HTTPS redirect': 'Add a 301 redirect from `http://` to `https://` so visitors who type the address without `https://` are still encrypted.',
  'Cookies': 'Set the `Secure` and `HttpOnly` flags on every cookie, and add `SameSite=Lax`, so they can\'t be stolen by script or sent to other sites.'
};

const FILE_FIXES = {
  '/.env': 'Move `.env` out of the web root (or deny access to it) so the server config and secrets are not downloadable by anyone.',
  '/.git/config': 'Remove the `.git` folder from the web root — it exposes the whole repository history.',
  '/.git/HEAD': 'Remove the `.git` folder from the web root — it exposes the repository.',
  '/.gitignore': 'Remove `.gitignore` from the web root, or better, remove the whole `.git` folder.',
  '/wp-login.php': 'This is a WordPress login page — make sure the WordPress install and its plugins are fully patched, and consider hiding or rate-limiting the login.',
  '/api': 'Review what this `/api` endpoint returns — it may be exposing data it should not.',
  '/admin': 'Lock the `/admin` panel behind authentication and an IP allow-list if possible.',
  '/test.html': 'Delete test pages like `test.html` from the live site — they often contain debug output or open endpoints.',
  '/backup.sql': 'Delete or move `backup.sql` out of the web root — a SQL backup often contains the whole database, including passwords.'
};

/**
 * Given a single finding (as produced by the checks), return the fix for it.
 */
function solutionFor(finding) {
  // Header findings are keyed by `header`; everything else by `check`.
  if (finding.header) {
    return HEADER_FIXES[finding.header] || 'Review this header and make sure it is set correctly.';
  }
  if (CHECK_FIXES[finding.check]) {
    return CHECK_FIXES[finding.check];
  }
  // Exposed-file findings have the path as the check name.
  if (FILE_FIXES[finding.check]) {
    return FILE_FIXES[finding.check];
  }
  return 'Review this finding and apply the standard fix for it.';
}

module.exports = { solutionFor };
