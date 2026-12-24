const dns = require('dns').promises;
const net = require('net');

/**
 * Prevents the scanner from being pointed at internal infrastructure.
 *
 * Without this, anyone could submit "http://169.254.169.254/" (a cloud
 * provider's metadata endpoint) or "http://localhost:6379/" (an internal
 * Redis instance) and use Shield's own server as a proxy to attack infra
 * that isn't the target site at all. This is a well-known class of bug
 * (SSRF) and is exactly the kind of thing a security company's own tool
 * cannot be caught shipping with.
 *
 * Resolves the hostname and rejects it if it resolves to a private,
 * loopback, link-local, or other reserved address range.
 */
async function assertPublicHost(targetUrl) {
  const hostname = targetUrl.hostname.toLowerCase();

  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    throw new ScanRefusedError('Refusing to scan localhost.');
  }

  let addresses;
  try {
    addresses = await dns.lookup(hostname, { all: true });
  } catch (err) {
    throw new ScanRefusedError(`Could not resolve "${hostname}": ${err.code || err.message}`);
  }

  for (const { address } of addresses) {
    if (isPrivateOrReserved(address)) {
      throw new ScanRefusedError(
        `"${hostname}" resolves to a private/internal address (${address}). Shield only scans public websites.`
      );
    }
  }

  return addresses.map((a) => a.address);
}

function isPrivateOrReserved(ip) {
  const version = net.isIP(ip);

  if (version === 4) {
    const octets = ip.split('.').map(Number);
    const [a, b] = octets;
    if (a === 127) return true; // loopback
    if (a === 10) return true; // private
    if (a === 172 && b >= 16 && b <= 31) return true; // private
    if (a === 192 && b === 168) return true; // private
    if (a === 169 && b === 254) return true; // link-local incl. cloud metadata
    if (a === 0) return true;
    if (a >= 224) return true; // multicast/reserved
    return false;
  }

  if (version === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1') return true; // loopback
    if (lower.startsWith('fe80:')) return true; // link-local
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // unique local
    if (lower.startsWith('::ffff:')) {
      // IPv4-mapped IPv6 — re-check the embedded IPv4 address
      const mapped = lower.split(':').pop();
      if (net.isIP(mapped) === 4) return isPrivateOrReserved(mapped);
    }
    return false;
  }

  // Not a parseable IP at all — treat as unsafe rather than assume safe.
  return true;
}

class ScanRefusedError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScanRefusedError';
  }
}

module.exports = { assertPublicHost, isPrivateOrReserved, ScanRefusedError };
