import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns/promises';

const PORT = Number(process.env.PORT ?? 8787);
const PROBE_TOKEN = process.env.EXTERNAL_TLS_PROBE_TOKEN ?? '';
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX = 30;
const rateBuckets = new Map();

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  const lower = ip.toLowerCase();
  if (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80') ||
    lower.startsWith('::ffff:127.') ||
    lower.startsWith('::ffff:10.') ||
    lower.startsWith('::ffff:192.168.') ||
    lower.startsWith('::ffff:169.254.')
  ) {
    return true;
  }
  return false;
}

function checkRateLimit(clientKey) {
  const now = Date.now();
  const bucket = rateBuckets.get(clientKey);
  if (!bucket || now >= bucket.resetAt) {
    rateBuckets.set(clientKey, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return true;
  }
  if (bucket.count >= RATE_LIMIT_MAX) return false;
  bucket.count++;
  return true;
}

async function resolvePublicAddress(hostname) {
  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) throw new Error('Private IP blocked.');
    return hostname;
  }
  const records = await dns.lookup(hostname, { all: true });
  if (records.length === 0) throw new Error('DNS resolution returned no records.');
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new Error(`Resolved private/disallowed IP (${rec.address}) blocked.`);
    }
  }
  return records[0].address;
}

const server = http.createServer(async (req, res) => {
  if (req.method !== 'POST' || req.url !== '/probe') {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
    return;
  }

  if (!PROBE_TOKEN || req.headers['x-probe-token'] !== PROBE_TOKEN) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Unauthorized probe token' }));
    return;
  }

  const clientIp = req.socket.remoteAddress ?? 'unknown';
  if (!checkRateLimit(clientIp)) {
    res.writeHead(429, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Rate limit exceeded' }));
    return;
  }

  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 8192) break;
  }

  try {
    const parsed = JSON.parse(body);
    const host = String(parsed.host ?? '').trim().toLowerCase();
    const port = Number(parsed.port ?? 443);
    if (!host || !/^[a-z0-9.-]+$/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Invalid host or port');
    }
    const targetIp = await resolvePublicAddress(host);

    // Raw TCP reachability + TLS probe placeholder hook ready for full ClientHello on external host
    await new Promise((resolve, reject) => {
      const sock = net.connect({ host: targetIp, port, timeout: 4500 }, () => {
        sock.destroy();
        resolve();
      });
      sock.on('error', reject);
      sock.on('timeout', () => {
        sock.destroy();
        reject(new Error('TCP timeout'));
      });
    });

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ reachable: true, host, resolvedIp: targetIp, port }));
  } catch (err) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
  }
});

server.listen(PORT, () => {
  console.log(`External TLS probe listening on :${PORT}`);
});
