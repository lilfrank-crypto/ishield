const tls = require('tls');
const http = require('http');

const TIMEOUT_MS = parseInt(process.env.CHECK_TIMEOUT_MS, 10) || 8000;

/**
 * Performs a real TLS handshake with the target and reports what a browser
 * would actually see: the negotiated protocol version, the cipher suite,
 * whether the certificate chain is trusted, and which domains the cert covers.
 * Then it does the existing expiry + HTTP→HTTPS redirect checks.
 * All passive — one handshake plus a plain HTTP GET.
 */
function checkTls(targetUrl) {
  return new Promise((resolve) => {
    const findings = [];
    const host = targetUrl.hostname;

    handshake(host)
      .then((info) => {
        if (info) {
          findings.push(...handshakeFindings(info));
          if (info.cert && info.cert.valid_to) {
            findings.push(...expiryFindings(info.cert));
          }
        } else {
          findings.push({
            check: 'HTTPS',
            severity: 'high',
            detail:
              'Site does not respond on HTTPS (port 443) at all — all traffic may be unencrypted.'
          });
        }
      })
      .finally(() => checkHttpRedirect(host, findings, resolve));
  });
}

/**
 * Connects to host:443 and reads the handshake result. Resolves to an object
 * with { protocol, cipher, authorized, issuer, cert } or null on error.
 */
function handshake(host) {
  return new Promise((resolve) => {
    // SNI (servername) is required for CDN/VirtualHost setups (Vercel, Cloudflare, etc.).
    // Without it the server returns a default cert and authorized is falsely false.
    const socket = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: TIMEOUT_MS });
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      socket.end();
      resolve(val);
    };
    socket.once('secureConnect', () => {
      finish({
        protocol: socket.getProtocol(),
        cipher: socket.getCipher() || { name: 'unknown' },
        authorized: socket.authorized,
        issuer: socket.issuer && socket.issuer.OU ? socket.issuer.OU : (socket.getPeerCertificate() || {}).issuer || {},
        cert: socket.getPeerCertificate()
      });
    });
    socket.once('timeout', () => finish(null));
    socket.once('error', () => finish(null));
  });
}

/**
 * Turns the handshake result into findings about protocol version, cipher
 * strength, and chain of trust.
 */
function handshakeFindings(info) {
  const out = [];

  // 1. Protocol version
  const proto = (info.protocol || '').replace('TLSv', 'TLS ');
  let protoSev = 'ok';
  let protoDetail = `Negotiated ${proto} — a modern, secure version.`;
  if (info.protocol === 'TLSv1.2') {
    protoSev = 'ok';
    protoDetail = 'Negotiated TLS 1.2 — current and secure.';
  } else if (info.protocol === 'TLSv1.1') {
    protoSev = 'medium';
    protoDetail = 'Negotiated TLS 1.1 — outdated. Browsers are dropping support; upgrade to TLS 1.2/1.3.';
  } else if (info.protocol === 'TLSv1') {
    protoSev = 'high';
    protoDetail = 'Negotiated TLS 1.0 — vulnerable to the POODLE attack. Disable it on the server.';
  } else if (!info.protocol) {
    protoSev = 'high';
    protoDetail = 'Could not determine the TLS version from the handshake.';
  }
  out.push({ check: 'TLS version', severity: protoSev, detail: protoDetail });

  // 2. Cipher suite
  const name = info.cipher.name || '';
  const weak = /RC4|DES|MD5|NULL|EXPORT|anon|PSK/i.test(name);
  out.push({
    check: 'Cipher suite',
    severity: weak ? 'medium' : 'ok',
    detail: weak
      ? `Using a weak cipher (${name}) — it may be vulnerable to known attacks. Prefer AES-GCM based suites.`
      : `Using a strong cipher (${name}).`
  });

  // 3. Chain of trust
  out.push({
    check: 'Certificate trust',
    severity: info.authorized ? 'ok' : 'high',
    detail: info.authorized
      ? 'Certificate is signed by a trusted certificate authority.'
      : 'Certificate is NOT signed by a trusted authority (self-signed or untrusted CA) — visitors will get a security warning.'
  });

  // 4. Which domains the cert covers
  const sans = (info.cert && info.cert.subjectaltname) || '';
  if (sans) {
    out.push({
      check: 'Certificate domains',
      severity: 'info',
      detail: `Certificate is valid for: ${sans}.`
    });
  }

  return out;
}

/**
 * Existing behaviour: how long until the certificate expires.
 */
function expiryFindings(cert) {
  const expiry = new Date(cert.valid_to);
  const daysLeft = Math.round((expiry - Date.now()) / 86400000);
  return [
    {
      check: 'Certificate expiry',
      severity: daysLeft < 14 ? 'high' : daysLeft < 30 ? 'medium' : 'ok',
      detail:
        daysLeft < 0
          ? `Certificate EXPIRED on ${cert.valid_to}.`
          : `Certificate valid, expires in ${daysLeft} day(s) (${cert.valid_to}).`
    }
  ];
}

/**
 * Unchanged: does plain HTTP redirect to HTTPS?
 */
function checkHttpRedirect(host, findings, resolve) {
  const req = http.request({ host, port: 80, method: 'GET', path: '/', timeout: TIMEOUT_MS }, (res) => {
    const redirectsToHttps =
      res.statusCode >= 300 &&
      res.statusCode < 400 &&
      (res.headers.location || '').startsWith('https://');
    findings.push({
      check: 'HTTP → HTTPS redirect',
      severity: redirectsToHttps ? 'ok' : 'medium',
      detail: redirectsToHttps
        ? 'Plain HTTP correctly redirects to HTTPS.'
        : 'Plain HTTP does not redirect to HTTPS — visitors who type the address without https:// stay unencrypted.'
    });
    resolve({ findings });
  });
  req.on('timeout', () => req.destroy());
  req.on('error', () => {
    findings.push({
      check: 'HTTP → HTTPS redirect',
      severity: 'info',
      detail: 'Port 80 did not respond — if HTTPS works, this is usually fine.'
    });
    resolve({ findings });
  });
  req.end();
}

module.exports = { checkTls };
