/**
 * Shared passive scan core for iShield.
 * Used by both the Express API (public + local mode) and the local-first CLI
 * so there is a single implementation of all checks.
 */

const { checkHeaders } = require('./checks/headers');
const { checkTls } = require('./checks/ssl');
const { checkExposedPaths } = require('./checks/exposedPaths');
const { checkCookies } = require('./checks/cookies');
const { checkExposedData } = require('./checks/exposedData');
const { checkExposedSecrets } = require('./checks/secrets');
const { solutionFor } = require('./solutions');

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, ok: 5, error: 6 };

const CATEGORIES = [
  { key: 'HTTP Headers', result: checkHeaders },
  { key: 'TLS / HTTPS', result: checkTls },
  { key: 'Exposed Files', result: checkExposedPaths },
  { key: 'Cookies', result: checkCookies },
  { key: 'Exposed Data', result: checkExposedData }
];

/**
 * Run every passive check against a target URL.
 * @param {URL} targetUrl
 * @param {{ secrets?: boolean }} options
 */
async function runScan(targetUrl, options = {}) {
  const secretsEnabled = options.secrets !== false;
  const jobs = CATEGORIES.map((c) => c.result(targetUrl));
  if (secretsEnabled) jobs.push(checkExposedSecrets(targetUrl));

  const results = await Promise.all(jobs);
  const allFindings = [];

  CATEGORIES.forEach((c, i) => {
    for (const f of results[i].findings || []) {
      allFindings.push({ category: c.key, ...f });
    }
  });

  let scriptsScanned = 0;
  if (secretsEnabled) {
    const secretResult = results[CATEGORIES.length];
    scriptsScanned = secretResult.scriptsScanned || 0;
    for (const f of secretResult.findings || []) {
      allFindings.push({ category: 'Exposed Secrets', ...f });
    }
  }

  allFindings.sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
  );
  for (const f of allFindings) {
    f.solution = solutionFor(f);
  }

  const summary = {
    critical: allFindings.filter((f) => f.severity === 'critical').length,
    high: allFindings.filter((f) => f.severity === 'high').length,
    medium: allFindings.filter((f) => f.severity === 'medium').length,
    low: allFindings.filter((f) => f.severity === 'low').length
  };

  return {
    target: targetUrl.toString(),
    scannedAt: new Date().toISOString(),
    statusCode: results[0].statusCode ?? null,
    secretScanEnabled: secretsEnabled,
    scriptsScanned,
    summary,
    findings: allFindings
  };
}

module.exports = { runScan, SEVERITY_ORDER };
