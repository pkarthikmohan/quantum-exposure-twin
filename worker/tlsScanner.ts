import { connect } from 'cloudflare:sockets';
import {
  buildClientHello,
  classifyScanScores,
  concatBytes,
  extractTls13ServerShare,
  normalizeTargetHost,
  parseCertChain,
  parseServerHello,
  parseTlsRecords,
  readU16BE,
  u16,
  u24,
  type ParsedCertSummary,
} from './tlsParser';

export interface TlsScanResult {
  id: string;
  hostname: string;
  port: number;
  status: 'ok' | 'cf-edge' | 'http-only' | 'cf-blocked' | 'error';
  tlsVersion: string | null;
  keyExchange: string | null;
  cipherSuite: string | null;
  signatureAlg: string | null;
  keyLabel: string | null;
  certSubject: string | null;
  certIssuer: string | null;
  certExpiry: string | null;
  certChainCount?: number | null;
  certChainSubjects?: string[] | null;
  daysUntilExpiry?: number | null;
  certExpiringSoon?: boolean | null;
  certExpired?: boolean | null;
  transportScore: number | null;
  signatureScore: number | null;
  httpStatus?: number | null;
  edgeRay?: string | null;
  hstsHeader?: string | null;
  httpRedirectsToHttps?: boolean | null;
  detail: string;
  scannedAt: string;
}

export interface EdgeProbeContext {
  ownHost?: string;
  inboundTlsVersion?: string | null;
  inboundTlsCipher?: string | null;
  externalProbeUrl?: string;
  externalProbeToken?: string;
}

async function socketProbe(
  hostname: string,
  port: number,
  clientHello: Uint8Array,
  wantCertificate: boolean,
  timeoutMs = 4500,
): Promise<Uint8Array> {
  const socket = connect(
    { hostname, port },
    { secureTransport: 'off', allowHalfOpen: false },
  );
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();

  const chunks: Uint8Array[] = [];
  const deadline = Date.now() + timeoutMs;

  try {
    await socket.opened;
    await writer.write(clientHello);

    while (Date.now() < deadline) {
      const remaining = Math.max(50, deadline - Date.now());
      const readResult = await Promise.race([
        reader.read(),
        new Promise<{ done: true; value: undefined }>((resolve) =>
          setTimeout(() => resolve({ done: true, value: undefined }), remaining),
        ),
      ]);

      if (readResult.value) {
        chunks.push(readResult.value);
        const total = concatBytes(chunks);
        const parsed = parseTlsRecords(total);
        if (parsed.alert) {
          return total;
        }
        const hasServerHello = parsed.messages.some((m) => m.type === 2);
        const hasCert = parsed.messages.some((m) => m.type === 11);
        const hasHelloDone = parsed.messages.some((m) => m.type === 14);
        if (!wantCertificate && hasServerHello) {
          return total;
        }
        if (wantCertificate && (hasHelloDone || (hasServerHello && hasCert))) {
          return total;
        }
        if (total.length > 65536) {
          return total;
        }
      }
      if (readResult.done) break;
    }

    return concatBytes(chunks);
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore release errors when socket already closed.
    }
    try {
      writer.releaseLock();
    } catch {
      // Ignore release errors when socket already closed.
    }
    try {
      await socket.close();
    } catch {
      // Ignore close errors.
    }
  }
}

function normalizeCfTlsLabel(raw?: string | null): string {
  if (!raw) return 'TLS 1.3 (CF Edge HTTPS)';
  if (raw === 'TLSv1.3') return 'TLS 1.3 (CF Edge HTTPS)';
  if (raw === 'TLSv1.2') return 'TLS 1.2 (CF Edge HTTPS)';
  return `${raw} (CF Edge HTTPS)`;
}

async function probeHttpReachability(
  scheme: 'https' | 'http',
  hostname: string,
  port: number,
): Promise<{
  status: number;
  server: string | null;
  cfRay: string | null;
  location: string | null;
  hsts: string | null;
} | null> {
  const defaultPort = scheme === 'https' ? 443 : 80;
  const hostAuthority = port !== defaultPort ? `${hostname}:${port}` : hostname;
  try {
    const res = await fetch(`${scheme}://${hostAuthority}/`, {
      method: 'HEAD',
      redirect: 'manual',
      headers: {
        'User-Agent': 'Quantum-Exposure-Twin-v2',
        'x-crw-probe': '1',
      },
      signal: AbortSignal.timeout(5500),
    });
    return {
      status: res.status,
      server: res.headers.get('server'),
      cfRay: res.headers.get('cf-ray'),
      location: res.headers.get('location'),
      hsts: res.headers.get('strict-transport-security'),
    };
  } catch {
    return null;
  }
}

function toArrayBuffer(u8: Uint8Array): ArrayBuffer {
  return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) as ArrayBuffer;
}

async function hmacDigest(
  hashAlg: 'SHA-256' | 'SHA-384',
  keyBytes: Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: hashAlg },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, toArrayBuffer(data));
  return new Uint8Array(sig);
}

async function hkdfExpandLabel(
  hashAlg: 'SHA-256' | 'SHA-384',
  secret: Uint8Array,
  label: string,
  context: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  const fullLabel = new TextEncoder().encode(`tls13 ${label}`);
  const hkdfLabel = new Uint8Array([
    ...u16(length),
    fullLabel.length,
    ...fullLabel,
    context.length,
    ...context,
  ]);

  let t: Uint8Array = new Uint8Array(0);
  const chunks: Uint8Array[] = [];
  let counter = 1;
  let total = 0;
  while (total < length) {
    const input = concatBytes([t, hkdfLabel, new Uint8Array([counter++])]);
    t = await hmacDigest(hashAlg, secret, input);
    chunks.push(t);
    total += t.length;
  }
  return concatBytes(chunks).subarray(0, length);
}

async function tryTls13X25519CertFallback(
  hostname: string,
  port: number,
): Promise<Uint8Array | null> {
  try {
    const kp = (await crypto.subtle.generateKey(
      { name: 'X25519' },
      true,
      ['deriveBits'],
    )) as CryptoKeyPair;
    const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    const chPacket = buildClientHello(hostname, {
      includeTls13: true,
      sendKeyShare: true,
      customX25519Pub: rawPub,
      tls13AesOnly: true,
    });
    const chHandshake = chPacket.subarray(5);
    const rawResp = await socketProbe(hostname, port, chPacket, true, 4500);
    const parsed = parseTlsRecords(rawResp);
    const shMsg = parsed.messages.find((m) => m.type === 2);
    if (!shMsg) return null;

    const share = extractTls13ServerShare(shMsg.data);
    if (!share || (share.cipherSuiteId !== 0x1301 && share.cipherSuiteId !== 0x1302)) {
      return null;
    }

    const hashAlg: 'SHA-256' | 'SHA-384' =
      share.cipherSuiteId === 0x1302 ? 'SHA-384' : 'SHA-256';
    const hashLen = hashAlg === 'SHA-384' ? 48 : 32;
    const keyLen = share.cipherSuiteId === 0x1302 ? 32 : 16;

    const peerKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(share.pubKey),
      { name: 'X25519' },
      false,
      [],
    );
    const sharedSecret = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'X25519', public: peerKey },
        kp.privateKey,
        256,
      ),
    );

    const shHandshake = concatBytes([
      new Uint8Array([0x02, ...u24(shMsg.data.length)]),
      shMsg.data,
    ]);
    const transcriptHash = new Uint8Array(
      await crypto.subtle.digest(
        hashAlg,
        toArrayBuffer(concatBytes([chHandshake, shHandshake])),
      ),
    );
    const emptyHash = new Uint8Array(
      await crypto.subtle.digest(hashAlg, new ArrayBuffer(0)),
    );

    const zeros = new Uint8Array(hashLen);
    const earlySecret = await hmacDigest(hashAlg, zeros, zeros);
    const derived = await hkdfExpandLabel(hashAlg, earlySecret, 'derived', emptyHash, hashLen);
    const hsSecret = await hmacDigest(hashAlg, derived, sharedSecret);
    const sHsTraffic = await hkdfExpandLabel(
      hashAlg,
      hsSecret,
      's hs traffic',
      transcriptHash,
      hashLen,
    );
    const sKeyBytes = await hkdfExpandLabel(hashAlg, sHsTraffic, 'key', new Uint8Array(0), keyLen);
    const sIv = await hkdfExpandLabel(hashAlg, sHsTraffic, 'iv', new Uint8Array(0), 12);
    const aesKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(sKeyBytes),
      { name: 'AES-GCM' },
      false,
      ['decrypt'],
    );

    const decryptedHsChunks: Uint8Array[] = [];
    let off = 0;
    let seq = 0;
    while (off + 5 <= rawResp.length) {
      const rt = rawResp[off];
      const rlen = readU16BE(rawResp, off + 3);
      if (off + 5 + rlen > rawResp.length) break;
      const aad = rawResp.subarray(off, off + 5);
      const payload = rawResp.subarray(off + 5, off + 5 + rlen);
      off += 5 + rlen;
      if (rt !== 0x17) continue;

      const nonce = new Uint8Array(sIv);
      const seqBytes = [
        (seq >>> 24) & 0xff,
        (seq >>> 16) & 0xff,
        (seq >>> 8) & 0xff,
        seq & 0xff,
      ];
      for (let i = 0; i < 4; i++) {
        nonce[8 + i] ^= seqBytes[i];
      }
      seq++;

      const plain = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: toArrayBuffer(aad) },
          aesKey,
          toArrayBuffer(payload),
        ),
      );

      let end = plain.length - 1;
      while (end >= 0 && plain[end] === 0) end--;
      if (end < 0) continue;
      const innerType = plain[end];
      if (innerType === 0x16) {
        decryptedHsChunks.push(plain.subarray(0, end));
      }
    }

    const decHs = concatBytes(decryptedHsChunks);
    let hOff = 0;
    while (hOff + 4 <= decHs.length) {
      const mt = decHs[hOff];
      const mlen = (decHs[hOff + 1] << 16) | (decHs[hOff + 2] << 8) | decHs[hOff + 3];
      if (hOff + 4 + mlen > decHs.length) break;
      if (mt === 11 && mlen > 4) {
        const certMsg = decHs.subarray(hOff + 4, hOff + 4 + mlen);
        const ctxLen = certMsg[0];
        if (1 + ctxLen < certMsg.length) {
          return certMsg.subarray(1 + ctxLen);
        }
      }
      hOff += 4 + mlen;
    }
    return null;
  } catch {
    return null;
  }
}

export async function scanTlsEndpoint(
  rawHost: string,
  edgeCtx?: EdgeProbeContext,
): Promise<TlsScanResult> {
  const { hostname, port } = normalizeTargetHost(rawHost);
  const scannedAt = new Date().toISOString();
  const id = crypto.randomUUID();

  try {
    let raw1 = await socketProbe(
      hostname,
      port,
      buildClientHello(hostname, { includeTls13: true, sendKeyShare: false }),
      false,
    );
    let parsed1 = parseTlsRecords(raw1);
    let shMsg = parsed1.messages.find((m) => m.type === 2);

    if (!shMsg) {
      raw1 = await socketProbe(
        hostname,
        port,
        buildClientHello(hostname, { includeTls13: true, sendKeyShare: true }),
        false,
      );
      parsed1 = parseTlsRecords(raw1);
      shMsg = parsed1.messages.find((m) => m.type === 2);
    }

    if (!shMsg) {
      if (port === 443) {
        const plainHttp = await probeHttpReachability('http', hostname, 80);
        if (plainHttp) {
          return {
            id,
            hostname,
            port: 80,
            status: 'http-only',
            tlsVersion: 'HTTP (cleartext :80)',
            keyExchange: 'No TLS (:443 unreachable)',
            cipherSuite: null,
            signatureAlg: null,
            keyLabel: null,
            certSubject: null,
            certIssuer: null,
            certExpiry: null,
            transportScore: 0,
            signatureScore: 0,
            httpStatus: plainHttp.status,
            edgeRay: plainHttp.cfRay,
            detail: `Plain HTTP on :80 responded (HTTP ${plainHttp.status}); TLS :443 produced no ServerHello.`,
            scannedAt,
          };
        }
      }

      return {
        id,
        hostname,
        port,
        status: 'error',
        tlsVersion: null,
        keyExchange: null,
        cipherSuite: null,
        signatureAlg: null,
        keyLabel: null,
        certSubject: null,
        certIssuer: null,
        certExpiry: null,
        transportScore: null,
        signatureScore: null,
        detail: parsed1.alert
          ? `TLS alert received during handshake (code ${parsed1.alert.desc}).`
          : 'No TLS ServerHello response received.',
        scannedAt,
      };
    }

    const sh = parseServerHello(shMsg.data);
    let certMsg = parsed1.messages.find((m) => m.type === 11);

    if (!certMsg) {
      try {
        const raw2 = await socketProbe(
          hostname,
          port,
          buildClientHello(hostname, { includeTls13: false, sendKeyShare: false }),
          true,
        );
        const parsed2 = parseTlsRecords(raw2);
        certMsg = parsed2.messages.find((m) => m.type === 11);
      } catch {
        // Ignore if strict TLS 1.3-only endpoint rejects legacy TLS 1.2 ClientHello.
      }
    }

    let certChain: ParsedCertSummary[] = certMsg ? parseCertChain(certMsg.data, false) : [];
    if (certChain.length === 0 && sh.version === 'TLS 1.3') {
      const tls13CertList = await tryTls13X25519CertFallback(hostname, port);
      if (tls13CertList) {
        certChain = parseCertChain(tls13CertList, true);
      }
    }
    const cert = certChain[0] ?? null;
    const keyLabel = cert?.keyLabel ?? null;
    const { transportScore, signatureScore } = classifyScanScores(
      sh.version,
      sh.keyExchange,
      keyLabel,
    );
    const expiryNote = cert?.isExpired
      ? ' · EXPIRED'
      : cert?.expiringSoon && cert.daysUntilExpiry !== null
        ? ` · expires in ${cert.daysUntilExpiry}d`
        : '';

    return {
      id,
      hostname,
      port,
      status: 'ok',
      tlsVersion: sh.version,
      keyExchange: sh.keyExchange,
      cipherSuite: sh.cipherSuite,
      signatureAlg: cert?.sigAlg ?? null,
      keyLabel,
      certSubject: cert?.subject ?? null,
      certIssuer: cert?.issuer ?? null,
      certExpiry: cert?.notAfter ?? null,
      certChainCount: certChain.length > 0 ? certChain.length : null,
      certChainSubjects:
        certChain.length > 0
          ? certChain.map((c) => c.subject || c.issuer || 'Unknown CA')
          : null,
      daysUntilExpiry: cert?.daysUntilExpiry ?? null,
      certExpiringSoon: cert?.expiringSoon ?? null,
      certExpired: cert?.isExpired ?? null,
      transportScore,
      signatureScore,
      detail: `${sh.version} (${sh.keyExchange ?? 'classical'})${cert ? ` · Cert ${cert.keyLabel}` : ''}${certChain.length > 1 ? ` · Chain(${certChain.length})` : ''}${expiryNote}`,
      scannedAt,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const isCfProxyBlock =
      /cloudflare|cannot connect|proxy request failed|network/i.test(msg);

    if (isCfProxyBlock) {
      if (edgeCtx?.externalProbeUrl) {
        try {
          const headers: Record<string, string> = {
            'Content-Type': 'application/json',
          };
          if (edgeCtx.externalProbeToken) {
            headers['x-probe-token'] = edgeCtx.externalProbeToken;
          }
          const extRes = await fetch(edgeCtx.externalProbeUrl, {
            method: 'POST',
            headers,
            body: JSON.stringify({ host: hostname, port }),
            signal: AbortSignal.timeout(6000),
          });
          if (extRes.ok) {
            const extJson = (await extRes.json()) as { scan?: TlsScanResult };
            if (extJson?.scan?.status === 'ok') {
              return { ...extJson.scan, id, hostname, port, scannedAt };
            }
          }
        } catch {
          // Fall through cleanly to Cloudflare Edge HTTPS probe.
        }
      }

      if (edgeCtx?.ownHost && hostname === edgeCtx.ownHost) {
        const tlsLabel = normalizeCfTlsLabel(edgeCtx.inboundTlsVersion);
        return {
          id,
          hostname,
          port,
          status: 'cf-edge',
          tlsVersion: tlsLabel,
          keyExchange: 'Cloudflare Edge Proxy',
          cipherSuite: edgeCtx.inboundTlsCipher ?? null,
          signatureAlg: null,
          keyLabel: null,
          certSubject: hostname,
          certIssuer: 'Cloudflare Edge TLS',
          certExpiry: null,
          transportScore: null,
          signatureScore: null,
          httpStatus: 200,
          edgeRay: null,
          hstsHeader: null,
          httpRedirectsToHttps: true,
          detail: `Cloudflare Edge Proxy (HTTP 200 · ${edgeCtx.inboundTlsVersion ?? 'TLSv1.3'} active on edge; Workers TCP socket skips self-probe)`,
          scannedAt,
        };
      }

      const [httpsEdge, httpCheck] = await Promise.all([
        probeHttpReachability('https', hostname, port),
        probeHttpReachability('http', hostname, 80),
      ]);
      if (httpsEdge) {
        const isOriginDown =
          httpsEdge.status === 530 ||
          (httpsEdge.status >= 520 && httpsEdge.status <= 526);
        const httpRedirects = Boolean(
          httpCheck &&
            httpCheck.status >= 300 &&
            httpCheck.status < 400 &&
            httpCheck.location?.toLowerCase().startsWith('https://'),
        );
        const hstsSummary = httpsEdge.hsts ? ' · HSTS' : ' · no HSTS';
        const redirectSummary = httpCheck
          ? httpRedirects
            ? ' · HTTP→HTTPS'
            : ` · HTTP:${httpCheck.status}`
          : '';
        const rayInfo = httpsEdge.cfRay ? ` · cf-ray ${httpsEdge.cfRay}` : '';
        const detail = isOriginDown
          ? `Cloudflare Edge reachable (HTTP ${httpsEdge.status} — origin/tunnel offline${hstsSummary}${redirectSummary}${rayInfo}; raw TCP socket blocked from Workers)`
          : `Cloudflare Edge Proxy live (HTTP ${httpsEdge.status}${hstsSummary}${redirectSummary}${rayInfo}; edge terminates HTTPS, raw TCP socket blocked from Workers)`;
        return {
          id,
          hostname,
          port,
          status: 'cf-edge',
          tlsVersion: 'TLS 1.3 (CF Edge HTTPS)',
          keyExchange: 'Cloudflare Edge Proxy',
          cipherSuite: null,
          signatureAlg: null,
          keyLabel: null,
          certSubject: hostname,
          certIssuer:
            httpsEdge.server?.toLowerCase().includes('cloudflare')
              ? 'Cloudflare Edge Proxy'
              : httpsEdge.server ?? 'Cloudflare Proxy',
          certExpiry: null,
          transportScore: null,
          signatureScore: null,
          httpStatus: httpsEdge.status,
          edgeRay: httpsEdge.cfRay,
          hstsHeader: httpsEdge.hsts,
          httpRedirectsToHttps: httpCheck ? httpRedirects : null,
          detail,
          scannedAt,
        };
      }
    } else if (port === 443) {
      const plainHttp = await probeHttpReachability('http', hostname, 80);
      if (plainHttp) {
        return {
          id,
          hostname,
          port: 80,
          status: 'http-only',
          tlsVersion: 'HTTP (cleartext :80)',
          keyExchange: 'No TLS (:443 closed)',
          cipherSuite: null,
          signatureAlg: null,
          keyLabel: null,
          certSubject: null,
          certIssuer: null,
          certExpiry: null,
          transportScore: 0,
          signatureScore: 0,
          httpStatus: plainHttp.status,
          edgeRay: plainHttp.cfRay,
          hstsHeader: plainHttp.hsts,
          httpRedirectsToHttps: false,
          detail: `Plain HTTP on :80 responded (HTTP ${plainHttp.status}); TLS port 443 unreachable (${msg}).`,
          scannedAt,
        };
      }
    }

    return {
      id,
      hostname,
      port,
      status: isCfProxyBlock ? 'cf-blocked' : 'error',
      tlsVersion: null,
      keyExchange: null,
      cipherSuite: null,
      signatureAlg: null,
      keyLabel: null,
      certSubject: null,
      certIssuer: null,
      certExpiry: null,
      transportScore: null,
      signatureScore: null,
      detail: isCfProxyBlock
        ? `Cloudflare Workers outbound TCP sockets cannot connect directly to Cloudflare-proxied IPs (${msg}). Try a direct non-Cloudflare endpoint (e.g. github.com, google.com, microsoft.com, aws.amazon.com, mit.edu) or import its CBOM.`
        : `TLS probe failed: ${msg}`,
      scannedAt,
    };
  }
}
