const { fetchWithTimeout } = require('./util');

/**
 * Ported from vibescan/scanner/secret_scanner.py.
 * Reads the page's HTML and same-origin JavaScript bundles and looks for
 * likely exposed credentials. Every found value is redacted before it ever
 * reaches a report. Passive GETs only; bounded script count and size.
 */

const SECRET_PATTERNS = [
  { label: 'AWS access key', severity: 'critical', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { label: 'Stripe Live Secret Key', severity: 'critical', re: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  { label: 'Stripe Test Secret Key', severity: 'high', re: /\bsk_test_[A-Za-z0-9]{16,}\b/g },
  { label: 'Stripe Live Publishable Key', severity: 'info', re: /\bpk_live_[A-Za-z0-9]{16,}\b/g },
  { label: 'OpenAI-style API key', severity: 'critical', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { label: 'GitHub personal access token', severity: 'critical', re: /\bghp_[A-Za-z0-9]{20,}\b/g },
  { label: 'Slack bot token', severity: 'critical', re: /\bxoxb-[A-Za-z0-9-]{20,}\b/g },
  { label: 'SendGrid API key', severity: 'critical', re: /\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g },
  {
    label: 'Supabase service-role key',
    severity: 'critical',
    re: /\bSUPABASE_(?:SERVICE_ROLE_KEY|SERVICE_ROLE|SECRET_KEY)\b\s*[:=]\s*['"]?([A-Za-z0-9._-]{20,})/g,
    group: 1
  },
  {
    label: 'Database connection string',
    severity: 'critical',
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s"'<>]{8,}/g
  },
  { label: 'Slack webhook URL', severity: 'critical', re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g },
  { label: 'Supabase-style JWT', severity: 'high', re: /\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { label: 'Potential high-entropy token', severity: 'low', re: /(?<![A-Za-z0-9])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9])/g }
];

const MAX_SCRIPTS = 12;
const MAX_BYTES = 512 * 1024;

function redact(value) {
  if (value.length <= 8) return '[REDACTED]';
  return `${value.slice(0, 4)}...${value.slice(-4)}`;
}

function redactLine(line) {
  let out = line;
  for (const { re, group } of SECRET_PATTERNS) {
    const pattern = new RegExp(re.source, 'g');
    out = out.replace(pattern, (...args) => {
      const value = group ? args[group] : args[0];
      return value ? redact(value) : '[REDACTED]';
    });
  }
  return out.slice(0, 240);
}

/**
 * Scan a single text source for secrets, returning iShield findings.
 */
function findSecrets(text, source) {
  const findings = [];
  const seen = new Set();
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const { label, severity, re, group } of SECRET_PATTERNS) {
      const pattern = new RegExp(re.source, 'g');
      let match;
      while ((match = pattern.exec(line)) !== null) {
        const value = group ? match[group] : match[0];
        if (!value) continue;
        const marker = `${label}|${i + 1}|${value}`;
        if (seen.has(marker)) continue;
        seen.add(marker);
        findings.push({
          category: 'Exposed Secrets',
          severity,
          title: severity === 'critical' ? `Critical Leak: ${label}` : label,
          source,
          line: i + 1,
          context: redactLine(line),
          check: 'exposed_secret',
          solution:
            'Verify whether this credential is active. Revoke exposed credentials, move secrets to a server-side secret store, and review access logs.'
        });
      }
    }
  }
  return findings;
}

function sameOriginScripts(html, baseUrl) {
  const urls = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
  let match;
  while ((match = re.exec(html)) !== null) {
    try {
      const absolute = new URL(match[1], baseUrl);
      if (absolute.origin === baseUrl.origin && !urls.includes(absolute.toString())) {
        urls.push(absolute.toString());
      }
    } catch (_) {
      // ignore malformed src
    }
  }
  return urls.slice(0, MAX_SCRIPTS);
}

async function checkExposedSecrets(targetUrl) {
  const findings = [];
  let html = '';
  try {
    const res = await fetchWithTimeout(targetUrl.toString());
    html = await res.text();
  } catch (_) {
    return { findings, scriptsScanned: 0 };
  }

  if (html.length > MAX_BYTES) html = html.slice(0, MAX_BYTES);
  findings.push(...findSecrets(html, targetUrl.toString()));

  const scripts = sameOriginScripts(html, targetUrl);
  let scriptsScanned = 0;
  for (const scriptUrl of scripts) {
    try {
      const res = await fetchWithTimeout(scriptUrl);
      if (res.ok !== false) {
        let text = await res.text();
        if (text.length > MAX_BYTES) text = text.slice(0, MAX_BYTES);
        findings.push(...findSecrets(text, scriptUrl));
        scriptsScanned++;
      }
    } catch (_) {
      // one unreachable bundle should not fail the whole check
    }
  }
  return { findings, scriptsScanned };
}

module.exports = { checkExposedSecrets, findSecrets, redactLine, SECRET_PATTERNS };
