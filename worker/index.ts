import { scanGithubRepo } from './repoScanner';
import { normalizeTargetHost } from './tlsParser';
import { scanTlsEndpoint, type TlsScanResult } from './tlsScanner';

const MAX_WORKSPACE_JSON_BYTES = 512 * 1024;
const MAX_PROOF_BYTES = 128 * 1024;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_SCAN_PER_MIN = 60;
const scanRateMap = new Map<string, { count: number; resetAt: number }>();

type WorkerEnv = Env & {
  EXTERNAL_TLS_PROBE_URL?: string;
  EXTERNAL_TLS_PROBE_TOKEN?: string;
  RESEND_API_KEY?: string;
  ALERT_FROM_EMAIL?: string;
};

interface WorkspaceSaveBody {
  id?: string;
  name: string;
  sourceType?: string;
  editPin?: string;
  dataset: {
    assessed_on: string;
    suppliers: unknown[];
  };
}

interface OrgSession {
  orgId: string;
  name: string;
  email: string;
  githubToken: string | null;
}

function jsonError(message: string, status = 400): Response {
  return Response.json({ error: message }, { status });
}

function checkRateLimit(clientKey: string): boolean {
  const now = Date.now();
  const entry = scanRateMap.get(clientKey);
  if (!entry || now >= entry.resetAt) {
    scanRateMap.set(clientKey, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return true;
  }
  if (entry.count >= RATE_MAX_SCAN_PER_MIN) return false;
  entry.count++;
  return true;
}

async function sha256Hex(raw: string): Promise<string> {
  const bytes = new TextEncoder().encode(raw);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hashPassword(password: string, saltHex: string): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const saltBytes = new Uint8Array(
    (saltHex.match(/.{1,2}/g) ?? []).map((b) => parseInt(b, 16)),
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 100_000,
      hash: 'SHA-256',
    },
    keyMaterial,
    256,
  );
  return Array.from(new Uint8Array(bits))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function randomHex(byteLen = 16): string {
  const arr = new Uint8Array(byteLen);
  crypto.getRandomValues(arr);
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function getAuthenticatedOrg(
  request: Request,
  env: WorkerEnv,
): Promise<OrgSession | null> {
  const auth = request.headers.get('authorization');
  const bearer = auth?.toLowerCase().startsWith('bearer ')
    ? auth.slice(7).trim()
    : '';
  const token = bearer || request.headers.get('x-org-session')?.trim() || '';
  if (!token) return null;

  const row = await env.DB.prepare(
    `SELECT o.id AS orgId, o.name, o.email, o.github_token AS githubToken, s.expires_at AS expiresAt
     FROM org_sessions s
     JOIN orgs o ON o.id = s.org_id
     WHERE s.token = ?`,
  )
    .bind(token)
    .first<OrgSession & { expiresAt: string }>();

  if (!row) return null;
  if (Date.parse(row.expiresAt) <= Date.now()) {
    await env.DB.prepare('DELETE FROM org_sessions WHERE token = ?').bind(token).run();
    return null;
  }
  return {
    orgId: row.orgId,
    name: row.name,
    email: row.email,
    githubToken: row.githubToken,
  };
}

async function insertScanRow(env: WorkerEnv, scan: TlsScanResult): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO scan_history (
      id, hostname, port, tls_version, key_exchange, signature_alg,
      cert_subject, cert_issuer, cert_expiry, transport_score,
      signature_score, status, detail, scanned_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      scan.id,
      scan.hostname,
      scan.port,
      scan.tlsVersion,
      scan.keyExchange,
      scan.keyLabel ?? scan.signatureAlg,
      scan.certSubject,
      scan.certIssuer,
      scan.certExpiry,
      scan.transportScore,
      scan.signatureScore,
      scan.status,
      scan.detail,
      scan.scannedAt,
    )
    .run();
}

async function runDriftCheck(
  env: WorkerEnv,
  maxHosts = 8,
): Promise<{
  checked: number;
  driftsDetected: number;
  checkedAt: string;
}> {
  const hostRows = await env.DB.prepare(
    `SELECT DISTINCT hostname
     FROM scan_history
     WHERE status IN ('ok', 'cf-edge', 'http-only')
     ORDER BY scanned_at DESC
     LIMIT ?`,
  )
    .bind(maxHosts)
    .all<{ hostname: string }>();

  const hosts = (hostRows.results ?? []).map((r) => r.hostname);
  let driftsDetected = 0;

  const driftDetails: string[] = [];

  for (const hostname of hosts) {
    const prev = await env.DB.prepare(
      `SELECT status, key_exchange AS keyExchange, transport_score AS transportScore
       FROM scan_history
       WHERE hostname = ?
       ORDER BY scanned_at DESC
       LIMIT 1`,
    )
      .bind(hostname)
      .first<{
        status: string;
        keyExchange: string | null;
        transportScore: number | null;
      }>();

    const scan = await scanTlsEndpoint(hostname, {
      externalProbeUrl: env.EXTERNAL_TLS_PROBE_URL,
      externalProbeToken: env.EXTERNAL_TLS_PROBE_TOKEN,
    });
    await insertScanRow(env, scan);

    if (
      prev &&
      (prev.status !== scan.status ||
        (prev.keyExchange ?? null) !== (scan.keyExchange ?? null) ||
        (prev.transportScore ?? null) !== (scan.transportScore ?? null))
    ) {
      driftsDetected++;
      const summary = `${hostname}: ${prev.status} (${prev.keyExchange ?? 'none'}, ${prev.transportScore ?? 'n/a'}) -> ${scan.status} (${scan.keyExchange ?? 'none'}, ${scan.transportScore ?? 'n/a'})`;
      driftDetails.push(summary);
      await env.DB.prepare(
        `INSERT INTO drift_events (
          id, hostname, prev_status, next_status, prev_key_exchange,
          next_key_exchange, prev_score, next_score, summary, detected_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          crypto.randomUUID(),
          hostname,
          prev.status,
          scan.status,
          prev.keyExchange,
          scan.keyExchange,
          prev.transportScore,
          scan.transportScore,
          summary,
          scan.scannedAt,
        )
        .run();
    }
  }

  const checkedAt = new Date().toISOString();
  if (driftsDetected > 0) {
    const alertConfigs = await env.DB.prepare(
      `SELECT id, webhook_url AS webhookUrl, email_to AS emailTo
       FROM drift_alert_configs
       WHERE enabled = 1`,
    ).all<{ id: string; webhookUrl: string | null; emailTo: string | null }>();

    for (const cfg of alertConfigs.results ?? []) {
      const statuses: string[] = [];
      if (cfg.webhookUrl) {
        try {
          const wRes = await fetch(cfg.webhookUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              event: 'quantum_drift_detected',
              driftsDetected,
              summaries: driftDetails,
              checkedAt,
            }),
            signal: AbortSignal.timeout(5000),
          });
          statuses.push(`webhook:${wRes.status}`);
        } catch (err) {
          statuses.push(`webhook:err(${err instanceof Error ? err.message : 'failed'})`);
        }
      }
      if (cfg.emailTo) {
        if (env.RESEND_API_KEY) {
          try {
            const eRes = await fetch('https://api.resend.com/emails', {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${env.RESEND_API_KEY}`,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({
                from: env.ALERT_FROM_EMAIL ?? 'alerts@crw.us.ci',
                to: [cfg.emailTo],
                subject: `[Quantum Exposure Twin] ${driftsDetected} Cryptographic Drift Alert(s)`,
                text: driftDetails.join('\n'),
              }),
              signal: AbortSignal.timeout(5000),
            });
            statuses.push(`email:${eRes.status}`);
          } catch {
            statuses.push('email:err');
          }
        } else {
          statuses.push('email:RESEND_API_KEY not configured');
        }
      }
      await env.DB.prepare(
        `UPDATE drift_alert_configs
         SET last_alert_at = ?, last_alert_status = ?
         WHERE id = ?`,
      )
        .bind(checkedAt, statuses.join(', ') || 'none', cfg.id)
        .run();
    }
  }

  return {
    checked: hosts.length,
    driftsDetected,
    checkedAt,
  };
}

export default {
  async fetch(
    request: Request,
    env: WorkerEnv,
    _ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (!pathname.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    if (request.headers.get('x-crw-probe') === '1') {
      return jsonError('Recursive probe rejected.', 400);
    }

    try {
      if (pathname === '/api/health' && request.method === 'GET') {
        const wsCount = await env.DB.prepare(
          'SELECT COUNT(*) AS count FROM workspaces',
        ).first<{ count: number }>();
        const scanCount = await env.DB.prepare(
          'SELECT COUNT(*) AS count FROM scan_history',
        ).first<{ count: number }>();
        return Response.json({
          ok: true,
          mode: 'v2',
          workspaces: wsCount?.count ?? 0,
          scans: scanCount?.count ?? 0,
        });
      }

      if (pathname === '/api/scan' && request.method === 'POST') {
        const clientIp = request.headers.get('cf-connecting-ip') ?? 'unknown';
        if (!checkRateLimit(`scan:${clientIp}`)) {
          return jsonError('Rate limit exceeded (max 60 scans/min).', 429);
        }
        const body = (await request.json()) as { host?: string };
        const hostInput = typeof body?.host === 'string' ? body.host : '';
        const cfMeta = request.cf as
          | { tlsVersion?: string; tlsCipher?: string }
          | undefined;
        const scan = await scanTlsEndpoint(hostInput, {
          ownHost: url.hostname.toLowerCase(),
          inboundTlsVersion: cfMeta?.tlsVersion ?? null,
          inboundTlsCipher: cfMeta?.tlsCipher ?? null,
          externalProbeUrl: env.EXTERNAL_TLS_PROBE_URL,
          externalProbeToken: env.EXTERNAL_TLS_PROBE_TOKEN,
        });

        await insertScanRow(env, scan);

        console.log(
          JSON.stringify({
            event: 'tls_scan',
            hostname: scan.hostname,
            status: scan.status,
            tlsVersion: scan.tlsVersion,
            keyExchange: scan.keyExchange,
          }),
        );

        return Response.json({ scan });
      }

      if (pathname === '/api/scans' && request.method === 'GET') {
        const rows = await env.DB.prepare(
          `SELECT id, hostname, port, tls_version AS tlsVersion,
            key_exchange AS keyExchange, signature_alg AS keyLabel,
            cert_subject AS certSubject, cert_issuer AS certIssuer,
            cert_expiry AS certExpiry, transport_score AS transportScore,
            signature_score AS signatureScore, status, detail,
            scanned_at AS scannedAt
          FROM scan_history
          ORDER BY scanned_at DESC
          LIMIT 15`,
        ).all();
        return Response.json({ scans: rows.results ?? [] });
      }

      if (pathname === '/api/repo-cbom' && request.method === 'POST') {
        const clientIp = request.headers.get('cf-connecting-ip') ?? 'unknown';
        if (!checkRateLimit(`repo:${clientIp}`)) {
          return jsonError('Rate limit exceeded (max 60 scans/min).', 429);
        }
        const org = await getAuthenticatedOrg(request, env);
        const body = (await request.json()) as { repo?: string };
        const repoInput = typeof body?.repo === 'string' ? body.repo : '';
        const result = await scanGithubRepo(repoInput, org?.githubToken ?? undefined);
        console.log(
          JSON.stringify({
            event: 'repo_cbom_scan',
            repo: result.repo,
            rawCbomFound: result.rawCbomFound,
            findingsCount: result.findings.length,
          }),
        );
        return Response.json(result);
      }

      if (pathname === '/api/auth/register' && request.method === 'POST') {
        const body = (await request.json()) as {
          orgName?: string;
          email?: string;
          password?: string;
        };
        const orgName = typeof body?.orgName === 'string' ? body.orgName.trim() : '';
        const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
        const password = typeof body?.password === 'string' ? body.password : '';
        if (orgName.length < 2 || orgName.length > 80) {
          return jsonError('Organisation name must be 2–80 characters.');
        }
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
          return jsonError('Valid email address is required.');
        }
        if (password.length < 8) {
          return jsonError('Password must be at least 8 characters.');
        }
        const existing = await env.DB.prepare('SELECT id FROM orgs WHERE email = ?')
          .bind(email)
          .first();
        if (existing) {
          return jsonError('An organisation with that email already exists.', 409);
        }
        const orgId = crypto.randomUUID();
        const salt = randomHex(16);
        const passwordHash = await hashPassword(password, salt);
        const now = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO orgs (id, name, email, password_hash, salt, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
          .bind(orgId, orgName, email, passwordHash, salt, now)
          .run();

        const sessionToken = randomHex(24);
        const expiresAt = new Date(Date.now() + 7 * 24 * 3600_000).toISOString();
        await env.DB.prepare(
          `INSERT INTO org_sessions (token, org_id, expires_at, created_at)
           VALUES (?, ?, ?, ?)`,
        )
          .bind(sessionToken, orgId, expiresAt, now)
          .run();

        return Response.json({
          token: sessionToken,
          org: { id: orgId, name: orgName, email, hasGithubToken: false },
        });
      }

      if (pathname === '/api/auth/login' && request.method === 'POST') {
        const body = (await request.json()) as { email?: string; password?: string };
        const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
        const password = typeof body?.password === 'string' ? body.password : '';
        const org = await env.DB.prepare(
          `SELECT id, name, email, password_hash AS passwordHash, salt, github_token AS githubToken
           FROM orgs WHERE email = ?`,
        )
          .bind(email)
          .first<{
            id: string;
            name: string;
            email: string;
            passwordHash: string;
            salt: string;
            githubToken: string | null;
          }>();
        if (!org || (await hashPassword(password, org.salt)) !== org.passwordHash) {
          return jsonError('Invalid email or password.', 401);
        }
        const sessionToken = randomHex(24);
        const now = new Date().toISOString();
        const expiresAt = new Date(Date.now() + 7 * 24 * 3600_000).toISOString();
        await env.DB.prepare(
          `INSERT INTO org_sessions (token, org_id, expires_at, created_at)
           VALUES (?, ?, ?, ?)`,
        )
          .bind(sessionToken, org.id, expiresAt, now)
          .run();

        return Response.json({
          token: sessionToken,
          org: {
            id: org.id,
            name: org.name,
            email: org.email,
            hasGithubToken: Boolean(org.githubToken),
          },
        });
      }

      if (pathname === '/api/auth/me' && request.method === 'GET') {
        const org = await getAuthenticatedOrg(request, env);
        return Response.json({
          org: org
            ? {
                id: org.orgId,
                name: org.name,
                email: org.email,
                hasGithubToken: Boolean(org.githubToken),
              }
            : null,
        });
      }

      if (pathname === '/api/auth/logout' && request.method === 'POST') {
        const auth = request.headers.get('authorization');
        const token =
          (auth?.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '') ||
          request.headers.get('x-org-session')?.trim() ||
          '';
        if (token) {
          await env.DB.prepare('DELETE FROM org_sessions WHERE token = ?')
            .bind(token)
            .run();
        }
        return Response.json({ ok: true });
      }

      if (pathname === '/api/auth/github-token' && request.method === 'POST') {
        const org = await getAuthenticatedOrg(request, env);
        if (!org) {
          return jsonError(
            'Organisation login required before storing a private GitHub token.',
            401,
          );
        }
        const body = (await request.json()) as { token?: string };
        const ghToken = typeof body?.token === 'string' ? body.token.trim() : '';
        await env.DB.prepare('UPDATE orgs SET github_token = ? WHERE id = ?')
          .bind(ghToken || null, org.orgId)
          .run();
        return Response.json({ hasGithubToken: Boolean(ghToken) });
      }

      if (pathname === '/api/questionnaires' && request.method === 'GET') {
        const org = await getAuthenticatedOrg(request, env);
        const rows = org
          ? await env.DB.prepare(
              `SELECT token, supplier_id AS supplierId, supplier_name AS supplierName,
                      expires_at AS expiresAt, submitted_at AS submittedAt,
                      response_json AS responseJson, proof_name AS proofName, created_at AS createdAt
               FROM questionnaire_links
               WHERE org_id = ? OR org_id IS NULL
               ORDER BY created_at DESC LIMIT 20`,
            )
              .bind(org.orgId)
              .all()
          : await env.DB.prepare(
              `SELECT token, supplier_id AS supplierId, supplier_name AS supplierName,
                      expires_at AS expiresAt, submitted_at AS submittedAt,
                      response_json AS responseJson, proof_name AS proofName, created_at AS createdAt
               FROM questionnaire_links
               WHERE org_id IS NULL
               ORDER BY created_at DESC LIMIT 20`,
            ).all();
        return Response.json({ links: rows.results ?? [] });
      }

      if (pathname === '/api/questionnaires' && request.method === 'POST') {
        const org = await getAuthenticatedOrg(request, env);
        const body = (await request.json()) as {
          supplierId?: string;
          supplierName?: string;
          supplier?: unknown;
          expiresInDays?: number;
        };
        if (!body?.supplierId || !body?.supplierName || !body?.supplier) {
          return jsonError('supplierId, supplierName, and supplier are required.');
        }
        const days = Math.max(1, Math.min(30, Number(body.expiresInDays ?? 7)));
        const token = randomHex(18);
        const now = new Date().toISOString();
        const expiresAt = new Date(Date.now() + days * 24 * 3600_000).toISOString();
        await env.DB.prepare(
          `INSERT INTO questionnaire_links (
             token, org_id, supplier_id, supplier_name, supplier_json, expires_at, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
          .bind(
            token,
            org?.orgId ?? null,
            body.supplierId,
            body.supplierName,
            JSON.stringify(body.supplier),
            expiresAt,
            now,
          )
          .run();
        return Response.json({
          link: {
            token,
            url: `/q/${token}`,
            supplierId: body.supplierId,
            supplierName: body.supplierName,
            expiresAt,
          },
        });
      }

      if (pathname.startsWith('/api/questionnaires/')) {
        const token = pathname.slice('/api/questionnaires/'.length).trim();
        if (!token || token.includes('/')) {
          return jsonError('Invalid questionnaire token.', 400);
        }
        const row = await env.DB.prepare(
          `SELECT token, supplier_id AS supplierId, supplier_name AS supplierName,
                  supplier_json AS supplierJson, expires_at AS expiresAt,
                  submitted_at AS submittedAt, response_json AS responseJson,
                  proof_name AS proofName
           FROM questionnaire_links WHERE token = ?`,
        )
          .bind(token)
          .first<{
            token: string;
            supplierId: string;
            supplierName: string;
            supplierJson: string;
            expiresAt: string;
            submittedAt: string | null;
            responseJson: string | null;
            proofName: string | null;
          }>();
        if (!row) {
          return jsonError('Questionnaire link not found.', 404);
        }
        if (Date.parse(row.expiresAt) <= Date.now()) {
          return jsonError('This supplier questionnaire link has expired.', 410);
        }

        if (request.method === 'GET') {
          return Response.json({
            questionnaire: {
              token: row.token,
              supplierId: row.supplierId,
              supplierName: row.supplierName,
              supplier: JSON.parse(row.supplierJson),
              expiresAt: row.expiresAt,
              submittedAt: row.submittedAt,
              response: row.responseJson ? JSON.parse(row.responseJson) : null,
              proofName: row.proofName,
            },
          });
        }

        if (request.method === 'POST') {
          const body = (await request.json()) as {
            disclosures?: unknown;
            proofName?: string;
            proofContent?: string;
          };
          const proofContent =
            typeof body?.proofContent === 'string' ? body.proofContent : '';
          if (proofContent.length > MAX_PROOF_BYTES) {
            return jsonError('Proof attachment exceeds 128 KB limit.', 413);
          }
          const proofName =
            typeof body?.proofName === 'string'
              ? body.proofName.trim().slice(0, 120)
              : null;
          const submittedAt = new Date().toISOString();
          await env.DB.prepare(
            `UPDATE questionnaire_links
             SET submitted_at = ?, response_json = ?, proof_name = ?, proof_content = ?
             WHERE token = ?`,
          )
            .bind(
              submittedAt,
              JSON.stringify(body.disclosures ?? []),
              proofName,
              proofContent || null,
              token,
            )
            .run();
          return Response.json({ ok: true, submittedAt });
        }
      }

      if (pathname === '/api/drift' && request.method === 'GET') {
        const events = await env.DB.prepare(
          `SELECT id, hostname, prev_status AS prevStatus, next_status AS nextStatus,
                  prev_key_exchange AS prevKeyExchange, next_key_exchange AS nextKeyExchange,
                  prev_score AS prevScore, next_score AS nextScore,
                  summary, detected_at AS detectedAt
           FROM drift_events
           ORDER BY detected_at DESC
           LIMIT 15`,
        ).all();
        const monitored = await env.DB.prepare(
          `SELECT COUNT(DISTINCT hostname) AS count
           FROM scan_history
           WHERE status IN ('ok', 'cf-edge', 'http-only')`,
        ).first<{ count: number }>();
        return Response.json({
          monitoredHosts: monitored?.count ?? 0,
          cronSchedule: '0 */6 * * *',
          externalProbeConfigured: Boolean(env.EXTERNAL_TLS_PROBE_URL),
          events: events.results ?? [],
        });
      }

      if (pathname === '/api/drift/check' && request.method === 'POST') {
        const summary = await runDriftCheck(env, 8);
        return Response.json(summary);
      }

      if (pathname === '/api/drift/alerts' && request.method === 'GET') {
        const org = await getAuthenticatedOrg(request, env);
        const rows = org
          ? await env.DB.prepare(
              `SELECT id, webhook_url AS webhookUrl, email_to AS emailTo, enabled,
                      last_alert_at AS lastAlertAt, last_alert_status AS lastAlertStatus
               FROM drift_alert_configs
               WHERE org_id = ? OR org_id IS NULL
               ORDER BY created_at DESC LIMIT 10`,
            )
              .bind(org.orgId)
              .all()
          : await env.DB.prepare(
              `SELECT id, webhook_url AS webhookUrl, email_to AS emailTo, enabled,
                      last_alert_at AS lastAlertAt, last_alert_status AS lastAlertStatus
               FROM drift_alert_configs
               WHERE org_id IS NULL
               ORDER BY created_at DESC LIMIT 10`,
            ).all();
        return Response.json({ alerts: rows.results ?? [] });
      }

      if (pathname === '/api/drift/alerts' && request.method === 'POST') {
        const org = await getAuthenticatedOrg(request, env);
        const body = (await request.json()) as {
          webhookUrl?: string;
          emailTo?: string;
          enabled?: boolean;
        };
        const webhookUrl = typeof body?.webhookUrl === 'string' ? body.webhookUrl.trim() : '';
        const emailTo = typeof body?.emailTo === 'string' ? body.emailTo.trim() : '';
        if (!webhookUrl && !emailTo) {
          return jsonError('Provide a webhook URL or alert email address.');
        }
        if (webhookUrl) {
          let parsedUrl: URL;
          try {
            parsedUrl = new URL(webhookUrl);
          } catch {
            return jsonError('Invalid webhook URL.');
          }
          if (parsedUrl.protocol !== 'https:') {
            return jsonError('Webhook URL must use HTTPS.');
          }
          normalizeTargetHost(parsedUrl.hostname);
        }
        if (emailTo && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(emailTo)) {
          return jsonError('Invalid alert email address.');
        }
        const id = crypto.randomUUID();
        const now = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO drift_alert_configs (id, org_id, webhook_url, email_to, enabled, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
          .bind(
            id,
            org?.orgId ?? null,
            webhookUrl || null,
            emailTo || null,
            body.enabled === false ? 0 : 1,
            now,
          )
          .run();
        return Response.json({
          alert: {
            id,
            webhookUrl: webhookUrl || null,
            emailTo: emailTo || null,
            enabled: body.enabled !== false,
          },
        });
      }

      if (pathname === '/api/workspaces' && request.method === 'GET') {
        const org = await getAuthenticatedOrg(request, env);
        const rows = org
          ? await env.DB.prepare(
              `SELECT id, name, source_type AS sourceType, partner_count AS partnerCount,
                      is_locked AS isLocked, updated_at AS updatedAt
               FROM workspaces
               WHERE org_id = ? OR org_id IS NULL
               ORDER BY updated_at DESC
               LIMIT 30`,
            )
              .bind(org.orgId)
              .all()
          : await env.DB.prepare(
              `SELECT id, name, source_type AS sourceType, partner_count AS partnerCount,
                      is_locked AS isLocked, updated_at AS updatedAt
               FROM workspaces
               WHERE org_id IS NULL
               ORDER BY updated_at DESC
               LIMIT 30`,
            ).all();
        const workspaces = (rows.results ?? []).map((r) => ({
          ...r,
          isLocked: Boolean((r as { isLocked?: number }).isLocked),
        }));
        return Response.json({ workspaces });
      }

      if (pathname === '/api/workspaces' && request.method === 'POST') {
        const org = await getAuthenticatedOrg(request, env);
        const rawBody = await request.text();
        if (rawBody.length > MAX_WORKSPACE_JSON_BYTES) {
          return jsonError('Workspace payload exceeds 512 KB limit.', 413);
        }
        const body = JSON.parse(rawBody) as WorkspaceSaveBody;
        const name = typeof body?.name === 'string' ? body.name.trim() : '';
        if (!name || name.length > 80) {
          return jsonError('Workspace name is required (1–80 chars).');
        }
        if (
          !body?.dataset ||
          !Array.isArray(body.dataset.suppliers) ||
          body.dataset.suppliers.length === 0
        ) {
          return jsonError('Workspace dataset must contain a non-empty suppliers array.');
        }

        const id =
          typeof body.id === 'string' && /^[a-z0-9_-]{3,64}$/i.test(body.id)
            ? body.id
            : crypto.randomUUID();
        const existing = await env.DB.prepare(
          'SELECT is_locked AS isLocked, edit_token_hash AS editTokenHash FROM workspaces WHERE id = ?',
        )
          .bind(id)
          .first<{ isLocked: number; editTokenHash: string | null }>();

        const headerPin = request.headers.get('x-workspace-pin')?.trim() ?? '';
        const bodyPin = typeof body.editPin === 'string' ? body.editPin.trim() : '';
        const providedPin = headerPin || bodyPin;

        if (existing?.isLocked && existing.editTokenHash) {
          if (!providedPin || (await sha256Hex(providedPin)) !== existing.editTokenHash) {
            return jsonError('Valid Edit PIN required to overwrite locked workspace.', 403);
          }
        }

        const nextTokenHash = bodyPin
          ? await sha256Hex(bodyPin)
          : existing?.editTokenHash ?? null;
        const nextLocked = nextTokenHash ? 1 : 0;

        const sourceType =
          typeof body.sourceType === 'string' && body.sourceType.trim()
            ? body.sourceType.trim().slice(0, 24)
            : 'custom';
        const datasetJson = JSON.stringify(body.dataset);
        const updatedAt = new Date().toISOString();

        await env.DB.prepare(
          `INSERT INTO workspaces (
             id, org_id, name, source_type, dataset_json, partner_count,
             edit_token_hash, is_locked, updated_at
           )
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             name = excluded.name,
             source_type = excluded.source_type,
             dataset_json = excluded.dataset_json,
             partner_count = excluded.partner_count,
             edit_token_hash = excluded.edit_token_hash,
             is_locked = excluded.is_locked,
             updated_at = excluded.updated_at`,
        )
          .bind(
            id,
            org?.orgId ?? null,
            name,
            sourceType,
            datasetJson,
            body.dataset.suppliers.length,
            nextTokenHash,
            nextLocked,
            updatedAt,
          )
          .run();

        console.log(
          JSON.stringify({
            event: 'workspace_saved',
            id,
            name,
            partnerCount: body.dataset.suppliers.length,
            isLocked: Boolean(nextLocked),
          }),
        );

        return Response.json({
          workspace: {
            id,
            name,
            sourceType,
            partnerCount: body.dataset.suppliers.length,
            isLocked: Boolean(nextLocked),
            updatedAt,
          },
        });
      }

      if (pathname.startsWith('/api/workspaces/')) {
        const id = pathname.slice('/api/workspaces/'.length).trim();
        if (!id || id.includes('/')) {
          return jsonError('Invalid workspace ID.', 400);
        }

        if (request.method === 'GET') {
          const row = await env.DB.prepare(
            `SELECT id, name, source_type AS sourceType, dataset_json AS datasetJson,
                    partner_count AS partnerCount, is_locked AS isLocked, updated_at AS updatedAt
             FROM workspaces WHERE id = ?`,
          )
            .bind(id)
            .first<{
              id: string;
              name: string;
              sourceType: string;
              datasetJson: string;
              partnerCount: number;
              isLocked: number;
              updatedAt: string;
            }>();
          if (!row) {
            return jsonError('Workspace not found.', 404);
          }
          return Response.json({
            workspace: {
              id: row.id,
              name: row.name,
              sourceType: row.sourceType,
              partnerCount: row.partnerCount,
              isLocked: Boolean(row.isLocked),
              updatedAt: row.updatedAt,
              dataset: JSON.parse(row.datasetJson),
            },
          });
        }

        if (request.method === 'DELETE') {
          const row = await env.DB.prepare(
            'SELECT is_locked AS isLocked, edit_token_hash AS editTokenHash FROM workspaces WHERE id = ?',
          )
            .bind(id)
            .first<{ isLocked: number; editTokenHash: string | null }>();
          if (!row) {
            return jsonError('Workspace not found.', 404);
          }
          if (row.isLocked && row.editTokenHash) {
            const pin = request.headers.get('x-workspace-pin')?.trim() ?? '';
            if (!pin || (await sha256Hex(pin)) !== row.editTokenHash) {
              return jsonError('Valid Edit PIN required to delete locked workspace.', 403);
            }
          }
          await env.DB.prepare('DELETE FROM workspaces WHERE id = ?')
            .bind(id)
            .run();
          return Response.json({ deleted: true, id });
        }
      }

      return jsonError('API route not found.', 404);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(
        JSON.stringify({ event: 'api_error', path: pathname, error: msg }),
      );
      return jsonError(msg, 400);
    }
  },

  async scheduled(
    _controller: ScheduledController,
    env: WorkerEnv,
    ctx: ExecutionContext,
  ): Promise<void> {
    ctx.waitUntil(
      runDriftCheck(env, 8).then((res) => {
        console.log(JSON.stringify({ event: 'cron_drift_check', ...res }));
      }),
    );
  },
} satisfies ExportedHandler<WorkerEnv>;
