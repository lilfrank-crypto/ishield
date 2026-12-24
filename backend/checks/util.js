const fetch = require('node-fetch');
const net = require('net');

const TIMEOUT_MS = parseInt(process.env.CHECK_TIMEOUT_MS, 10) || 8000;

/**
 * fetch() with a hard timeout so one slow/unresponsive target
 * never hangs the whole scan.
 */
async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal, redirect: 'manual' });
    return res;
  } finally {
    clearTimeout(timer);
  }
}

const HOSTNAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/i;

/**
 * Normalizes user input ("example.com", "http://example.com") into a URL
 * object, rejecting anything that isn't a plausible public http(s) host.
 * Throws a plain Error with a message safe to show the user.
 */
function toUrl(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new Error('A website address is required.');
  }
  if (raw.length > 253) {
    throw new Error('That address is too long to be a real domain.');
  }

  let input = raw.trim();
  if (!/^https?:\/\//i.test(input)) {
    input = 'https://' + input;
  }

  let url;
  try {
    url = new URL(input);
  } catch {
    throw new Error('That does not look like a valid URL or domain.');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http:// and https:// addresses can be scanned.');
  }

  // Reject raw IP literals in the hostname — scans must target a domain
  // name, which also means dns.lookup() in the SSRF guard always runs.
  if (net.isIP(url.hostname) || !HOSTNAME_RE.test(url.hostname)) {
    throw new Error('Please enter a domain name, not an IP address.');
  }

  return url;
}

/**
 * Normalizes a loopback URL for local-first mode ("localhost", "127.0.0.1",
 * "[::1]", with optional port). Rejects anything that is not a loopback
 * address, so the local CLI / endpoint can never be pointed at the internet.
 */
function toLocalUrl(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new Error('A local URL is required.');
  }
  let input = raw.trim();
  if (!/^https?:\/\//i.test(input)) input = 'http://' + input;
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new Error('That does not look like a valid URL.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http:// and https:// addresses can be scanned.');
  }
  const host = url.hostname;
  const isLoopback =
    host === 'localhost' || host === '::1' || host === '[::1]' || /^127\./.test(host);
  if (!isLoopback) {
    throw new Error('Local scan mode only accepts loopback URLs (localhost / 127.0.0.1 / ::1).');
  }
  return url;
}

module.exports = { fetchWithTimeout, toUrl, toLocalUrl, TIMEOUT_MS };
