const net = require('net');

function isLoopbackAddress(address) {
  if (address === '::1') return true;

  const normalizedAddress = typeof address === 'string'
    ? address.replace(/^::ffff:/i, '')
    : '';
  return net.isIPv4(normalizedAddress) && normalizedAddress.startsWith('127.');
}

/**
 * Determine the true client IP. Behind a reverse proxy (Vercel, Render, nginx)
 * req.socket.remoteAddress is the proxy's loopback address, so we must inspect
 * forwarded headers to avoid treating every visitor as "local".
 */
function clientAddress(req) {
  const forwarded = req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip']);
  if (forwarded) {
    const first = String(forwarded).split(',')[0].trim();
    if (first) return first;
  }
  return req.socket && req.socket.remoteAddress;
}

function localOnly(req, res, next) {
  // On a hosted platform, an optional ADMIN_TOKEN enables controlled access;
  // without it, only genuinely local (loopback, non-proxied) requests pass.
  const adminToken = process.env.ADMIN_TOKEN;
  if (adminToken && req.headers && req.headers['x-admin-token'] === adminToken) {
    return next();
  }

  // If a proxy forwarded a non-loopback client IP, this is a remote request.
  if (!isLoopbackAddress(clientAddress(req))) {
    return res.status(403).json({ error: 'Admin access is restricted to this machine.' });
  }
  next();
}

module.exports = { isLoopbackAddress, clientAddress, localOnly };
