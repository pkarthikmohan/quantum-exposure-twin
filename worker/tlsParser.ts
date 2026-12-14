export const GROUP_NAMES: Record<number, string> = {
  0x11ec: 'X25519MLKEM768',
  0x6399: 'X25519Kyber768Draft00',
  0x11eb: 'SecP256r1MLKEM768',
  0x11ed: 'SecP384r1MLKEM1024',
  0x0202: 'MLKEM768',
  0x0203: 'MLKEM1024',
  0x001d: 'X25519',
  0x001e: 'X448',
  0x0017: 'secp256r1 (P-256)',
  0x0018: 'secp384r1 (P-384)',
  0x0019: 'secp521r1 (P-521)',
};

export const OID_NAMES: Record<string, string> = {
  '1.2.840.113549.1.1.1': 'RSA',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.2.1': 'EC',
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
  '2.16.840.1.101.3.4.3.20': 'SLH-DSA-SHA2-128s',
  '2.16.840.1.101.3.4.3.21': 'SLH-DSA-SHA2-128f',
};

// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
export const HRR_RANDOM_HEX =
  'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

export function isPrivateOrDisallowedHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.arpa')
  ) {
    return true;
  }

  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const octets = ipv4.slice(1).map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return true;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }

  if (h.includes(':')) {
    return true;
  }
  return false;
}

export function normalizeTargetHost(raw: string): {
  hostname: string;
  port: number;
} {
  let cleaned = raw.trim();
  if (!cleaned) {
    throw new Error('Enter a domain or hostname to scan (e.g., google.com).');
  }
  cleaned = cleaned.replace(/^https?:\/\//i, '');
  cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0];

  let hostname = cleaned;
  let port = 443;
  const colonIdx = cleaned.lastIndexOf(':');
  if (colonIdx > 0) {
    const portStr = cleaned.slice(colonIdx + 1);
    hostname = cleaned.slice(0, colonIdx);
    const parsedPort = Number(portStr);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      throw new Error(`Invalid port "${portStr}". Expected 1–65535.`);
    }
    port = parsedPort;
  }

  hostname = hostname.toLowerCase().replace(/\.$/, '');
  if (
    !hostname ||
    hostname.length > 253 ||
    !/^[a-z0-9.-]+$/.test(hostname) ||
    !hostname.includes('.') ||
    hostname.startsWith('.') ||
    hostname.startsWith('-')
  ) {
    throw new Error(`Invalid public hostname "${hostname}".`);
  }

  if (isPrivateOrDisallowedHost(hostname)) {
    throw new Error(`Private or loopback targets are blocked (${hostname}).`);
  }

  return { hostname, port };
}

export function u16(n: number): number[] {
  return [(n >> 8) & 0xff, n & 0xff];
}

export function u24(n: number): number[] {
  return [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}

export function tlsExt(type: number, data: number[]): number[] {
  return [...u16(type), ...u16(data.length), ...data];
}

export function randomBytes(length: number): number[] {
  const arr = new Uint8Array(length);
  crypto.getRandomValues(arr);
  return Array.from(arr);
}

export function buildClientHello(
  hostname: string,
  options: {
    includeTls13: boolean;
    sendKeyShare: boolean;
    customX25519Pub?: Uint8Array;
    tls13AesOnly?: boolean;
  },
): Uint8Array {
  const hostBytes = Array.from(new TextEncoder().encode(hostname));
  const sniEntry = [0x00, ...u16(hostBytes.length), ...hostBytes];
  const sniExt = tlsExt(0x0000, [...u16(sniEntry.length), ...sniEntry]);

  const groups = options.customX25519Pub
    ? [0x001d]
    : [0x11ec, 0x6399, 0x11eb, 0x001d, 0x0017, 0x0018];
  const groupBytes = groups.flatMap(u16);
  const groupsExt = tlsExt(0x000a, [...u16(groupBytes.length), ...groupBytes]);

  const ecFormatsExt = tlsExt(0x000b, [0x01, 0x00]);
  const sigAlgs = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
    0x0807,
  ];
  const sigAlgsExt = tlsExt(0x000d, [
    ...u16(sigAlgs.length * 2),
    ...sigAlgs.flatMap(u16),
  ]);

  const extensions = [...sniExt, ...ecFormatsExt, ...groupsExt, ...sigAlgsExt];

  if (options.includeTls13) {
    extensions.push(...tlsExt(0x002b, [0x04, 0x03, 0x04, 0x03, 0x03]));
    extensions.push(...tlsExt(0x002d, [0x01, 0x01]));
    if (options.sendKeyShare) {
      const ksPub = options.customX25519Pub
        ? Array.from(options.customX25519Pub)
        : randomBytes(32);
      const entry = [...u16(0x001d), ...u16(ksPub.length), ...ksPub];
      extensions.push(...tlsExt(0x0033, [...u16(entry.length), ...entry]));
    } else {
      extensions.push(...tlsExt(0x0033, [0x00, 0x00]));
    }
  }

  const cipherSuites = options.tls13AesOnly
    ? [0x1301, 0x1302]
    : [
        0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b, 0xc030, 0xc02c, 0xcca8, 0xcca9,
        0x009e, 0x009c, 0x002f, 0x0035,
      ];
  const csBytes = cipherSuites.flatMap(u16);
  const random = randomBytes(32);
  const sessionId = options.includeTls13 ? randomBytes(32) : [];

  const body = [
    0x03,
    0x03,
    ...random,
    sessionId.length,
    ...sessionId,
    ...u16(csBytes.length),
    ...csBytes,
    0x01,
    0x00,
    ...u16(extensions.length),
    ...extensions,
  ];
  const handshake = [0x01, ...u24(body.length), ...body];
  return new Uint8Array([
    0x16,
    0x03,
    0x01,
    ...u16(handshake.length),
    ...handshake,
  ]);
}

export function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

export function readU16BE(buf: Uint8Array, off: number): number {
  return (buf[off] << 8) | buf[off + 1];
}

export function toHex(buf: Uint8Array): string {
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export interface ParsedTlsRecords {
  alert: { level: number; desc: number } | null;
  messages: Array<{ type: number; data: Uint8Array }>;
  sawPostHelloRecord: boolean;
}

export function parseTlsRecords(buf: Uint8Array): ParsedTlsRecords {
  let off = 0;
  const handshakeChunks: Uint8Array[] = [];
  let alert: { level: number; desc: number } | null = null;
  let sawPostHelloRecord = false;

  while (off + 5 <= buf.length) {
    const rt = buf[off];
    const rlen = readU16BE(buf, off + 3);
    if (off + 5 + rlen > buf.length) break;
    const payload = buf.subarray(off + 5, off + 5 + rlen);
    if (rt === 0x16) {
      handshakeChunks.push(payload);
    } else if (rt === 0x15 && payload.length >= 2) {
      alert = { level: payload[0], desc: payload[1] };
    } else if ((rt === 0x14 || rt === 0x17) && handshakeChunks.length > 0) {
      sawPostHelloRecord = true;
    }
    off += 5 + rlen;
  }

  const hs = concatBytes(handshakeChunks);
  const messages: Array<{ type: number; data: Uint8Array }> = [];
  let hOff = 0;
  while (hOff + 4 <= hs.length) {
    const mt = hs[hOff];
    const mlen = (hs[hOff + 1] << 16) | (hs[hOff + 2] << 8) | hs[hOff + 3];
    if (hOff + 4 + mlen > hs.length) break;
    messages.push({ type: mt, data: hs.subarray(hOff + 4, hOff + 4 + mlen) });
    hOff += 4 + mlen;
  }

  return { alert, messages, sawPostHelloRecord };
}

export function parseServerHello(data: Uint8Array): {
  version: string;
  isHrr: boolean;
  cipherSuite: string;
  keyExchange: string | null;
} {
  let off = 2;
  const randomHex = toHex(data.subarray(off, off + 32));
  off += 32;
  const sidLen = data[off++];
  off += sidLen;
  const cipherNum = readU16BE(data, off);
  off += 2;
  off += 1;

  let version = 'TLS 1.2';
  let keyExchange: string | null = null;
  const isHrr = randomHex === HRR_RANDOM_HEX;

  if (off + 2 <= data.length) {
    const extTotal = readU16BE(data, off);
    off += 2;
    const end = Math.min(data.length, off + extTotal);
    while (off + 4 <= end) {
      const et = readU16BE(data, off);
      const el = readU16BE(data, off + 2);
      off += 4;
      const ev = data.subarray(off, off + el);
      if (et === 0x002b && el >= 2 && readU16BE(ev, 0) === 0x0304) {
        version = 'TLS 1.3';
      }
      if (et === 0x0033 && el >= 2) {
        const grp = readU16BE(ev, 0);
        keyExchange = GROUP_NAMES[grp] ?? `0x${grp.toString(16)}`;
      }
      off += el;
    }
  }

  if (version === 'TLS 1.2' && !keyExchange) {
    keyExchange = 'ECDHE (TLS 1.2)';
  }

  return {
    version,
    isHrr,
    cipherSuite: `0x${cipherNum.toString(16).padStart(4, '0')}`,
    keyExchange,
  };
}

export function extractTls13ServerShare(shData: Uint8Array): {
  cipherSuiteId: number;
  pubKey: Uint8Array;
} | null {
  if (shData.length < 38) return null;
  let off = 34;
  const sidLen = shData[off++];
  off += sidLen;
  if (off + 3 > shData.length) return null;
  const cipherSuiteId = readU16BE(shData, off);
  off += 3;
  if (off + 2 > shData.length) return null;
  const extTotal = readU16BE(shData, off);
  off += 2;
  const extEnd = Math.min(shData.length, off + extTotal);
  while (off + 4 <= extEnd) {
    const extType = readU16BE(shData, off);
    const extLen = readU16BE(shData, off + 2);
    off += 4;
    if (extType === 0x0033 && extLen >= 4) {
      const grp = readU16BE(shData, off);
      const keyLen = readU16BE(shData, off + 2);
      if (grp === 0x001d && 4 + keyLen <= extLen) {
        return { cipherSuiteId, pubKey: shData.subarray(off + 4, off + 4 + keyLen) };
      }
    }
    off += extLen;
  }
  return null;
}

interface DerNode {
  tag: number;
  end: number;
  value: Uint8Array;
}

function readDerNode(buf: Uint8Array, startOff: number): DerNode {
  let off = startOff;
  const tag = buf[off++];
  let len = buf[off++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) {
      len = (len << 8) | buf[off++];
    }
  }
  return { tag, end: off + len, value: buf.subarray(off, off + len) };
}

function readDerChildren(buf: Uint8Array): DerNode[] {
  const items: DerNode[] = [];
  let off = 0;
  while (off < buf.length) {
    const node = readDerNode(buf, off);
    items.push(node);
    if (node.end <= off) break;
    off = node.end;
  }
  return items;
}

function decodeOid(buf: Uint8Array): string {
  if (buf.length === 0) return '';
  const parts = [Math.floor(buf[0] / 40), buf[0] % 40];
  let val = 0;
  for (let i = 1; i < buf.length; i++) {
    val = (val << 7) | (buf[i] & 0x7f);
    if ((buf[i] & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join('.');
}

function decodeAsciiOrUtf8(buf: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(buf);
}

function parseDn(seqBuf: Uint8Array): string {
  const out: Record<string, string> = {};
  for (const setNode of readDerChildren(seqBuf)) {
    for (const atv of readDerChildren(setNode.value)) {
      const ch = readDerChildren(atv.value);
      if (ch.length >= 2) {
        out[decodeOid(ch[0].value)] = decodeAsciiOrUtf8(ch[1].value);
      }
    }
  }
  return out['2.5.4.3'] || out['2.5.4.10'] || '';
}

function formatX509Time(raw: string): string {
  if (/^\d{12}Z$/i.test(raw)) {
    const yy = Number(raw.slice(0, 2));
    const yyyy = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${yyyy}-${raw.slice(2, 4)}-${raw.slice(4, 6)}`;
  }
  if (/^\d{14}Z$/i.test(raw)) {
    return `${raw.slice(0, 4)}-${raw.slice(4, 6)}-${raw.slice(6, 8)}`;
  }
  return raw;
}

export interface ParsedCertSummary {
  subject: string;
  issuer: string;
  notAfter: string;
  sigAlg: string;
  keyLabel: string;
  daysUntilExpiry: number | null;
  expiringSoon: boolean;
  isExpired: boolean;
}

export function parseSingleDerCert(
  der: Uint8Array,
  nowMs = Date.now(),
): ParsedCertSummary | null {
  try {
    const root = readDerNode(der, 0);
    const rootChildren = readDerChildren(root.value);
    if (rootChildren.length < 2) return null;

    const tbs = readDerChildren(rootChildren[0].value);
    const sigAlgSeq = readDerChildren(rootChildren[1].value);
    const sigAlgOid = decodeOid(sigAlgSeq[0].value);

    let idx = 0;
    if (tbs[0]?.tag === 0xa0) idx++;
    idx++; // serialNumber
    idx++; // signature
    const issuer = tbs[idx] ? parseDn(tbs[idx++].value) : '';
    const validity = tbs[idx] ? readDerChildren(tbs[idx++].value) : [];
    const notAfterRaw = validity[1] ? decodeAsciiOrUtf8(validity[1].value) : '';
    const notAfter = formatX509Time(notAfterRaw);
    const subject = tbs[idx] ? parseDn(tbs[idx++].value) : '';
    const spki = tbs[idx] ? readDerChildren(tbs[idx].value) : [];

    let keyLabel = OID_NAMES[sigAlgOid] ?? sigAlgOid;
    if (spki.length >= 2) {
      const spkiAlgChildren = readDerChildren(spki[0].value);
      const keyAlgOid = spkiAlgChildren[0]
        ? decodeOid(spkiAlgChildren[0].value)
        : '';
      keyLabel = OID_NAMES[keyAlgOid] ?? keyAlgOid;
      if (keyAlgOid === '1.2.840.113549.1.1.1') {
        const bitStr = spki[1].value.subarray(1);
        const rsaSeq = readDerChildren(readDerNode(bitStr, 0).value);
        if (rsaSeq[0]) {
          const mod = rsaSeq[0].value;
          const bitLen = (mod[0] === 0 ? mod.length - 1 : mod.length) * 8;
          keyLabel = `RSA-${bitLen}`;
        }
      } else if (keyAlgOid === '1.2.840.10045.2.1' && spkiAlgChildren[1]) {
        const curveOid = decodeOid(spkiAlgChildren[1].value);
        keyLabel = `ECDSA ${OID_NAMES[curveOid] ?? curveOid}`;
      }
    }

    let daysUntilExpiry: number | null = null;
    if (/^\d{4}-\d{2}-\d{2}$/.test(notAfter)) {
      const expMs = Date.parse(`${notAfter}T23:59:59Z`);
      if (Number.isFinite(expMs)) {
        daysUntilExpiry = Math.floor((expMs - nowMs) / (1000 * 60 * 60 * 24));
      }
    }

    return {
      subject,
      issuer,
      notAfter,
      sigAlg: OID_NAMES[sigAlgOid] ?? sigAlgOid,
      keyLabel,
      daysUntilExpiry,
      expiringSoon: daysUntilExpiry !== null && daysUntilExpiry <= 30,
      isExpired: daysUntilExpiry !== null && daysUntilExpiry < 0,
    };
  } catch {
    return null;
  }
}

export function parseCertChain(
  msgData: Uint8Array,
  isTls13 = false,
  nowMs = Date.now(),
): ParsedCertSummary[] {
  if (msgData.length < 10) return [];
  const totalLen = (msgData[0] << 16) | (msgData[1] << 8) | msgData[2];
  if (totalLen < 4) return [];

  const certs: ParsedCertSummary[] = [];
  let off = 3;
  const end = Math.min(msgData.length, 3 + totalLen);
  while (off + 3 <= end) {
    const certLen = (msgData[off] << 16) | (msgData[off + 1] << 8) | msgData[off + 2];
    off += 3;
    if (certLen <= 0 || off + certLen > end) break;
    const der = msgData.subarray(off, off + certLen);
    off += certLen;
    if (isTls13) {
      if (off + 2 > end) break;
      const extLen = readU16BE(msgData, off);
      off += 2 + extLen;
    }
    const parsed = parseSingleDerCert(der, nowMs);
    if (parsed) certs.push(parsed);
  }
  return certs;
}

export function parseLeafCert(
  msgData: Uint8Array,
  nowMs = Date.now(),
): ParsedCertSummary | null {
  return parseCertChain(msgData, false, nowMs)[0] ?? null;
}

export function classifyScanScores(
  tlsVersion: string | null,
  keyExchange: string | null,
  keyLabel: string | null,
): { transportScore: number | null; signatureScore: number | null } {
  let transportScore: number | null = null;
  if (tlsVersion) {
    const upperGroup = (keyExchange ?? '').toUpperCase();
    const isMlKem =
      upperGroup.includes('MLKEM') ||
      upperGroup.includes('ML-KEM') ||
      upperGroup.includes('KYBER');
    if (tlsVersion.includes('1.3') && isMlKem) {
      transportScore = 1;
    } else if (tlsVersion.includes('1.3')) {
      transportScore = 0.5;
    } else {
      transportScore = 0;
    }
  }

  let signatureScore: number | null = null;
  if (keyLabel) {
    const upperKey = keyLabel.toUpperCase();
    if (upperKey.includes('ML-DSA') || upperKey.includes('SLH-DSA')) {
      signatureScore = 1;
    } else {
      signatureScore = 0;
    }
  }

  return { transportScore, signatureScore };
}
