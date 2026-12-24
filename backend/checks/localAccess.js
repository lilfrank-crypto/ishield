const net = require('net');

function isLoopbackAddress(address) {
  if (address === '::1') return true;

  const normalizedAddress = typeof address === 'string'
    ? address.replace(/^::ffff:/i, '')
    : '';
  return net.isIPv4(normalizedAddress) && normalizedAddress.startsWith('127.');
}

function localOnly(req, res, next) {
  if (!isLoopbackAddress(req.socket.remoteAddress)) {
    return res.status(403).json({ error: 'Admin access is restricted to this machine.' });
  }
  next();
}

module.exports = { isLoopbackAddress, localOnly };
