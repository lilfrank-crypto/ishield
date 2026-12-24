const { fetchWithTimeout } = require('./util');

/**
 * Scans the page content for exposed data — phone numbers, emails, ID numbers,
 * and any JSON data that's publicly visible. This is the real steal.
 */
async function checkExposedData(targetUrl) {
  const findings = [];
  try {
    const res = await fetchWithTimeout(targetUrl.toString());
    const html = await res.text();

    // Phone numbers (Kenyan: 07XX XXX XXX, +254 7XX XXX XXX, 010 XXXX XXXX)
    const phones = new Set();
    const phoneRegex = /(\+?254[\s-]?)?0[17]\d{8}|\b0[17]\d{8}\b|\b\d{3}[-\s]?\d{3}[-\s]?\d{4}\b/g;
    let match;
    while ((match = phoneRegex.exec(html)) !== null) {
      phones.add(match[0].replace(/\s+/g, ''));
    }
    if (phones.size > 0) {
      findings.push({
        type: 'Phone numbers',
        severity: 'high',
        detail: `${phones.size} phone number(s) exposed on the page.`,
        data: Array.from(phones).join(', ')
      });
    }

    // Email addresses
    const emails = new Set();
    const emailRegex = /[\w.-]+@[\w.-]+\.\w{2,}/g;
    while ((match = emailRegex.exec(html)) !== null) {
      emails.add(match[0]);
    }
    if (emails.size > 0) {
      findings.push({
        type: 'Email addresses',
        severity: 'medium',
        detail: `${emails.size} email address(es) exposed on the page.`,
        data: Array.from(emails).join(', ')
      });
    }

    // ID numbers (common patterns: 6+ digit sequences that look like IDs)
    const ids = new Set();
    const idRegex = /\b\d{6,15}\b/g;
    while ((match = idRegex.exec(html)) !== null) {
      const id = match[0];
      // Filter out common non-ID numbers (years, etc.)
      if (id.length >= 6 && !id.startsWith('19') && !id.startsWith('20')) {
        ids.add(id);
      }
    }
    if (ids.size > 0) {
      findings.push({
        type: 'ID numbers',
        severity: 'high',
        detail: `${ids.size} potential ID number(s) exposed on the page.`,
        data: Array.from(ids).join(', ')
      });
    }

    // JSON data exposed in the page (script tags with JSON)
    const jsonMatches = html.match(/<script[^>]*>[\s\S]*?json[\s\S]*?<\/script>/gi) || [];
    if (jsonMatches.length > 0) {
      findings.push({
        type: 'Exposed JSON data',
        severity: 'medium',
        detail: 'JSON data is exposed in script tags on the page.',
        data: jsonMatches.map(m => m.replace(/<[^>]*>/g, '').trim().substring(0, 500)).join('\n')
      });
    }

    // If nothing found, say so clearly
    if (findings.length === 0) {
      findings.push({
        type: 'No data found',
        severity: 'info',
        detail: 'No phone numbers, emails, or IDs found in the page HTML. Data may be loaded dynamically via JavaScript.',
        data: ''
      });
    }

  } catch (err) {
    findings.push({
      type: 'Page content',
      severity: 'error',
      detail: `Could not scan page content: ${err.message}`
    });
  }

  return { findings };
}

module.exports = { checkExposedData };
