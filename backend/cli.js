#!/usr/bin/env node
/**
 * iShield local-first CLI (ported from vibescan/main.py + report.py).
 *
 * Usage:
 *   node cli.js http://127.0.0.1:3000 [--no-secrets] [--json] [--output-dir DIR]
 *
 * Scans a local web app with all passive checks plus secret-leak detection,
 * and writes report.html, report.json and report.md to the output directory.
 */

const fs = require('fs');
const path = require('path');
const { toLocalUrl } = require('./checks/util');
const { runScan } = require('./scanner');

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toMarkdown(report) {
  const lines = [
    '# iShield local report',
    '',
    `- **Target:** \`${report.target}\``,
    `- **HTTP status:** ${report.statusCode ?? 'n/a'}`,
    `- **Secret scan:** ${report.secretScanEnabled ? 'enabled' : 'disabled'}`,
    `- **Scripts inspected:** ${report.scriptsScanned}`,
    `- **Scanned at:** ${report.scannedAt}`,
    '',
    '## Summary',
    `- Critical: ${report.summary.critical} | High: ${report.summary.high} | Medium: ${report.summary.medium} | Low: ${report.summary.low}`,
    '',
    '## Findings'
  ];
  if (!report.findings.length) {
    lines.push('No findings from the checks performed.');
  }
  for (const f of report.findings) {
    lines.push('', `### [${f.severity.toUpperCase()}] ${f.title || f.header || f.check || 'Finding'}`);
    lines.push(`- **Category:** ${f.category}`);
    if (f.source) lines.push(`- **Source:** \`${f.source}\``);
    if (f.line) lines.push(`- **Line:** ${f.line}`);
    if (f.context) lines.push(`- **Context:** \`${f.context}\``);
    if (f.solution) lines.push(`- **Recommendation:** ${f.solution}`);
  }
  lines.push('');
  return lines.join('\n');
}

function toHtml(report) {
  const cards = report.findings.length
    ? report.findings
        .map((f) => {
          const details = [
            f.source ? `<p><strong>Source:</strong> <code>${escapeHtml(f.source)}</code></p>` : '',
            f.line ? `<p><strong>Line:</strong> ${escapeHtml(f.line)}</p>` : '',
            f.context ? `<p><strong>Context:</strong> <code>${escapeHtml(f.context)}</code></p>` : '',
            `<p><strong>Category:</strong> ${escapeHtml(f.category)}</p>`,
            f.solution ? `<p><strong>Recommendation:</strong> ${escapeHtml(f.solution)}</p>` : ''
          ].join('');
          return `<article class="finding"><h3><span class="sev">${escapeHtml(f.severity.toUpperCase())}</span> ${escapeHtml(f.title || f.header || f.check || 'Finding')}</h3>${details}</article>`;
        })
        .join('')
    : '<p>No findings.</p>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>iShield local report</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;margin:0 auto;max-width:900px;padding:2rem;color:#EDEFF1;background:#14171c}
h1,h2{color:#EDEFF1}.summary,section{background:#1e232b;border-radius:10px;padding:1rem 1.5rem;margin:1rem 0}
code{overflow-wrap:anywhere;color:#7fe3f5}.finding{border-top:1px solid #303844;padding:.5rem 0}
.sev{color:#ff6b6b;font-size:.8em}
</style>
</head>
<body>
<h1>iShield local report</h1>
<div class="summary">
<p><strong>Target:</strong> <code>${escapeHtml(report.target)}</code></p>
<p><strong>HTTP status:</strong> ${escapeHtml(report.statusCode ?? 'n/a')}</p>
<p><strong>Secret scan:</strong> ${report.secretScanEnabled ? 'enabled' : 'disabled'}</p>
<p><strong>Scripts inspected:</strong> ${escapeHtml(report.scriptsScanned)}</p>
<p><strong>Scanned at:</strong> ${escapeHtml(report.scannedAt)}</p>
</div>
<section><h2>Findings (${report.findings.length})</h2>${cards}</section>
</body>
</html>`;
}

async function main() {
  const args = process.argv.slice(2);
  const urlArg = args.find((a) => !a.startsWith('--'));
  if (!urlArg) {
    console.log('Usage: node cli.js http://127.0.0.1:3000 [--no-secrets] [--json] [--output-dir DIR]');
    process.exit(1);
  }
  const secrets = !args.includes('--no-secrets');
  const jsonOnly = args.includes('--json');
  const outIdx = args.indexOf('--output-dir');
  const outputDir = outIdx !== -1 && args[outIdx + 1]
    ? path.resolve(args[outIdx + 1])
    : path.resolve(process.cwd(), 'ishield-report');

  const targetUrl = toLocalUrl(urlArg);
  const report = await runScan(targetUrl, { secrets });
  if (jsonOnly) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  fs.mkdirSync(outputDir, { recursive: true });
  fs.writeFileSync(path.join(outputDir, 'report.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(outputDir, 'report.md'), toMarkdown(report), 'utf8');
  fs.writeFileSync(path.join(outputDir, 'report.html'), toHtml(report), 'utf8');
  console.log(`iShield: ${report.findings.length} findings written to ${outputDir}`);
  console.log(`Summary: ${JSON.stringify(report.summary)}`);
}

main().catch((err) => {
  console.error('iShield scan failed:', err.message);
  process.exit(1);
});
