import { useEffect, useState } from 'react';
import type { AssessedNetwork, NetworkDataset, SupplierInput } from '../score';
import { assessMoscaRisk, formatScore, planMigrationBudget } from '../score';
import { parseDomainCsv } from '../csvScan';
import type { OrgProfile } from './OrgAuthModal';

export interface LiveTlsScan {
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

interface DriftEvent {
  id: string;
  hostname: string;
  prevStatus: string | null;
  nextStatus: string;
  prevKeyExchange: string | null;
  nextKeyExchange: string | null;
  prevScore: number | null;
  nextScore: number | null;
  summary: string;
  detectedAt: string;
}

type CfEdgeProfile = 'cf-tunnel-http' | 'cf-edge-mlkem' | 'cf-unverified';

interface RepoScanResponse {
  repo: string;
  defaultBranch: string;
  description: string | null;
  rawCbomFound: boolean;
  cbomFiles: string[];
  findings: Array<{
    file: string;
    signalKind: 'cbom' | 'pqc-sig' | 'pqc-kem' | 'classical-crypto';
    label: string;
    evidenceScope?: 'cbom' | 'manifest' | 'library-present';
  }>;
  suggestedSupplier: SupplierInput;
}

interface SavedWorkspaceMeta {
  id: string;
  name: string;
  sourceType: string;
  partnerCount: number;
  isLocked?: boolean;
  updatedAt: string;
}

interface CompareEntry {
  host: string;
  loading: boolean;
  scan?: LiveTlsScan;
  error?: string;
  tier?: 1 | 2;
  retentionYears?: number;
}

interface DriftAlertConfig {
  id: string;
  webhookUrl: string | null;
  emailTo: string | null;
  enabled: boolean;
  lastAlertAt: string | null;
  lastAlertStatus: string | null;
}

interface QuestionnaireLinkSummary {
  token: string;
  supplierId: string;
  supplierName: string;
  expiresAt: string;
  submittedAt: string | null;
  proofName: string | null;
  createdAt: string;
}

interface V2WorkbenchProps {
  network: AssessedNetwork;
  activeDataset: NetworkDataset;
  quantumHorizonYear: number;
  v2Label: string | null;
  authToken?: string | null;
  orgProfile?: OrgProfile | null;
  onAddOrUpdateSupplier: (supplier: SupplierInput) => void;
  onLoadWorkspaceDataset: (dataset: NetworkDataset, label: string) => void;
  onResetDefaultDataset: () => void;
  onStartBlankDataset: () => void;
}

const COMPARE_HOSTS = [
  'google.com',
  'microsoft.com',
  'github.com',
  'mit.edu',
];

function parseHostTokens(raw: string): string[] {
  const parts = raw
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return Array.from(new Set(parts)).slice(0, 8);
}

function isAddableScan(scan?: LiveTlsScan): boolean {
  return Boolean(
    scan &&
      (scan.status === 'ok' ||
        scan.status === 'cf-edge' ||
        scan.status === 'http-only'),
  );
}

interface SupplierMetadataOptions {
  tier?: 1 | 2;
  retentionYears?: number;
  businessWeight?: number;
  soleSource?: boolean;
  cfProfile?: CfEdgeProfile;
}

function tlsScanToSupplier(
  scan: LiveTlsScan,
  upstreamId: string,
  opts: SupplierMetadataOptions = {},
): SupplierInput {
  const tier = opts.tier ?? 1;
  const retentionYears = opts.retentionYears ?? 10;
  const businessWeight = opts.businessWeight ?? 4;
  const soleSource = opts.soleSource ?? false;
  const cfProfile = opts.cfProfile ?? 'cf-tunnel-http';

  const id = scan.hostname
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');

  if (scan.status === 'http-only') {
    return {
      id: id || 'live-http-endpoint',
      name: scan.hostname,
      role: `Plain HTTP endpoint (port ${scan.port})`,
      tier,
      business_weight: businessWeight,
      sole_source: soleSource,
      migration_status: 'none',
      data_classes: ['partner-api', 'web-origin'],
      depends_on: upstreamId ? [upstreamId] : [],
      documents: [
        {
          type: 'Partner API',
          must_stay_verifiable_years: retentionYears,
          signature: { disclosed: false },
          transport: {
            disclosed: true,
            version: 'HTTP :80',
            group: 'Unencrypted cleartext',
          },
          disclosed: true,
          source: 'public certificate',
        },
      ],
    };
  }

  if (scan.status === 'cf-edge') {
    const httpNote = scan.httpStatus ? `HTTP ${scan.httpStatus}` : 'Cloudflare Edge';
    if (cfProfile === 'cf-edge-mlkem') {
      return {
        id: id || 'cf-edge-endpoint',
        name: scan.hostname,
        role: `Cloudflare Edge HTTPS (${httpNote})`,
        tier,
        business_weight: businessWeight,
        sole_source: soleSource,
        migration_status: 'in-progress',
        data_classes: ['edge-proxy', 'partner-api'],
        depends_on: upstreamId ? [upstreamId] : [],
        documents: [
          {
            type: 'Public Edge HTTPS',
            must_stay_verifiable_years: retentionYears,
            signature: { disclosed: false },
            transport: {
              disclosed: true,
              version: 'TLS 1.3',
              group: 'X25519MLKEM768',
            },
            disclosed: true,
            source: 'public certificate',
          },
        ],
      };
    }

    if (cfProfile === 'cf-unverified') {
      return {
        id: id || 'cf-edge-endpoint',
        name: scan.hostname,
        role: `Cloudflare Edge Proxy (${httpNote}; origin unprobed)`,
        tier,
        business_weight: businessWeight,
        sole_source: soleSource,
        migration_status: 'not-disclosed',
        data_classes: ['edge-proxy', 'partner-api'],
        depends_on: upstreamId ? [upstreamId] : [],
        documents: [
          {
            type: 'Public Edge HTTPS',
            must_stay_verifiable_years: retentionYears,
            signature: { disclosed: false },
            transport: { disclosed: false },
            disclosed: false,
            source: 'none',
          },
        ],
      };
    }

    return {
      id: id || 'cf-tunnel-endpoint',
      name: scan.hostname,
      role: `Origin via Cloudflare Tunnel/Edge (${httpNote})`,
      tier,
      business_weight: businessWeight,
      sole_source: soleSource,
      migration_status: 'planned',
      data_classes: ['web-origin', 'tunnel-egress'],
      depends_on: upstreamId ? [upstreamId] : [],
      documents: [
        {
          type: 'Public Edge HTTPS',
          must_stay_verifiable_years: retentionYears,
          signature: { disclosed: false },
          transport: {
            disclosed: true,
            version: 'TLS 1.3',
            group: 'X25519MLKEM768',
          },
          disclosed: true,
          source: 'public certificate',
        },
        {
          type: 'Origin Link (http://)',
          must_stay_verifiable_years: retentionYears,
          signature: { disclosed: false },
          transport: { disclosed: false },
          disclosed: false,
          source: 'none',
        },
      ],
    };
  }

  const hasMlKem = scan.transportScore !== null && scan.transportScore >= 1;
  const hasTls13 = Boolean(scan.tlsVersion?.includes('1.3'));
  const hasPqcSig = scan.signatureScore !== null && scan.signatureScore >= 1;

  const migrationStatus =
    hasMlKem && hasPqcSig
      ? 'complete'
      : hasMlKem
        ? 'in-progress'
        : hasTls13
          ? 'planned'
          : 'none';

  return {
    id: id || 'live-endpoint',
    name: scan.hostname,
    role: `Live TLS endpoint (${scan.certSubject ?? scan.hostname})`,
    tier,
    business_weight: businessWeight,
    sole_source: soleSource,
    migration_status: migrationStatus,
    data_classes: ['partner-api', 'transport-telemetry'],
    depends_on: upstreamId ? [upstreamId] : [],
    documents: [
      {
        type: 'Partner API',
        must_stay_verifiable_years: retentionYears,
        signature: scan.keyLabel
          ? { disclosed: true, algorithm: scan.keyLabel }
          : { disclosed: false },
        transport: scan.tlsVersion
          ? {
              disclosed: true,
              version: scan.tlsVersion,
              group: scan.keyExchange ?? 'classical',
            }
          : { disclosed: false },
        disclosed: Boolean(scan.keyLabel || scan.tlsVersion),
        source: 'public certificate',
      },
    ],
  };
}

function isMlKemScan(scan: LiveTlsScan): boolean {
  return Boolean(
    scan.keyExchange && /ml-?kem|kyber/i.test(scan.keyExchange),
  );
}

export function V2Workbench({
  network,
  activeDataset,
  quantumHorizonYear,
  v2Label,
  authToken,
  orgProfile,
  onAddOrUpdateSupplier,
  onLoadWorkspaceDataset,
  onResetDefaultDataset,
  onStartBlankDataset,
}: V2WorkbenchProps) {
  const [panelTab, setPanelTab] = useState<'tls' | 'repo' | 'db' | 'drift' | 'budget'>('tls');

  // Live TLS scanner state
  const [hostInput, setHostInput] = useState('google.com');
  const [scanningTls, setScanningTls] = useState(false);
  const [tlsError, setTlsError] = useState<string | null>(null);
  const [latestScan, setLatestScan] = useState<LiveTlsScan | null>(null);
  const [recentScans, setRecentScans] = useState<LiveTlsScan[]>([]);
  const [tlsUpstreamId, setTlsUpstreamId] = useState('');
  const [tlsTier, setTlsTier] = useState<1 | 2>(1);
  const [retentionYears, setRetentionYears] = useState<number>(10);
  const [businessWeight, setBusinessWeight] = useState<number>(4);
  const [soleSource, setSoleSource] = useState<boolean>(false);
  const [cfEdgeProfile, setCfEdgeProfile] =
    useState<CfEdgeProfile>('cf-tunnel-http');

  // Parallel endpoint race state
  const [comparing, setComparing] = useState(false);
  const [compareEntries, setCompareEntries] = useState<CompareEntry[]>([]);

  // GitHub repo CBOM scanner state
  const [repoInput, setRepoInput] = useState('paulmillr/noble-post-quantum');
  const [scanningRepo, setScanningRepo] = useState(false);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [repoResult, setRepoResult] = useState<RepoScanResponse | null>(null);
  const [repoUpstreamId, setRepoUpstreamId] = useState('');
  const [repoTier, setRepoTier] = useState<1 | 2>(1);

  // D1 Saved workspaces & PIN state
  const [workspaceName, setWorkspaceName] = useState('Live Supply-Chain Twin');
  const [workspacePin, setWorkspacePin] = useState('');
  const [workspaces, setWorkspaces] = useState<SavedWorkspaceMeta[]>([]);
  const [dbBusy, setDbBusy] = useState(false);
  const [dbStatus, setDbStatus] = useState<string | null>(null);

  // Scheduled Drift Monitor state
  const [driftEvents, setDriftEvents] = useState<DriftEvent[]>([]);
  const [monitoredHosts, setMonitoredHosts] = useState(0);
  const [cronSchedule, setCronSchedule] = useState('0 */6 * * *');
  const [externalProbeConfigured, setExternalProbeConfigured] = useState(false);
  const [checkingDrift, setCheckingDrift] = useState(false);
  const [driftStatus, setDriftStatus] = useState<string | null>(null);
  const [driftAlerts, setDriftAlerts] = useState<DriftAlertConfig[]>([]);
  const [alertWebhookInput, setAlertWebhookInput] = useState('');
  const [alertEmailInput, setAlertEmailInput] = useState('');
  const [savingAlert, setSavingAlert] = useState(false);

  // Questionnaire links & Budget planner state
  const [questionnaireLinks, setQuestionnaireLinks] = useState<QuestionnaireLinkSummary[]>([]);
  const [budgetLimit, setBudgetLimit] = useState<number>(8);

  function authHeaders(extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = { ...(extra ?? {}) };
    if (authToken) h.Authorization = `Bearer ${authToken}`;
    return h;
  }

  async function refreshScans() {
    try {
      const res = await fetch('/api/scans');
      if (!res.ok) return;
      const data = (await res.json()) as { scans?: LiveTlsScan[] };
      setRecentScans(data.scans ?? []);
    } catch {
      // Ignore offline/local vite dev errors cleanly.
    }
  }

  async function refreshWorkspaces() {
    try {
      const res = await fetch('/api/workspaces', {
        headers: authHeaders(),
      });
      if (!res.ok) return;
      const data = (await res.json()) as { workspaces?: SavedWorkspaceMeta[] };
      setWorkspaces(data.workspaces ?? []);
    } catch {
      // Ignore offline/local vite dev errors cleanly.
    }
  }

  async function refreshDriftAlerts() {
    try {
      const res = await fetch('/api/drift/alerts', {
        headers: authHeaders(),
      });
      if (!res.ok) return;
      const data = (await res.json()) as { alerts?: DriftAlertConfig[] };
      setDriftAlerts(data.alerts ?? []);
    } catch {
      // Ignore offline/local vite dev errors cleanly.
    }
  }

  async function refreshQuestionnaires() {
    try {
      const res = await fetch('/api/questionnaires', {
        headers: authHeaders(),
      });
      if (!res.ok) return;
      const data = (await res.json()) as { links?: QuestionnaireLinkSummary[] };
      setQuestionnaireLinks(data.links ?? []);
    } catch {
      // Ignore offline/local vite dev errors cleanly.
    }
  }

  async function refreshDrift() {
    try {
      const res = await fetch('/api/drift');
      if (!res.ok) return;
      const data = (await res.json()) as {
        monitoredHosts?: number;
        cronSchedule?: string;
        externalProbeConfigured?: boolean;
        events?: DriftEvent[];
      };
      setMonitoredHosts(data.monitoredHosts ?? 0);
      if (data.cronSchedule) setCronSchedule(data.cronSchedule);
      setExternalProbeConfigured(Boolean(data.externalProbeConfigured));
      setDriftEvents(data.events ?? []);
    } catch {
      // Ignore offline/local vite dev errors cleanly.
    }
  }

  useEffect(() => {
    void refreshScans();
    void refreshDrift();
  }, []);

  useEffect(() => {
    void refreshWorkspaces();
    void refreshDriftAlerts();
    void refreshQuestionnaires();
  }, [authToken]);

  async function runSingleScanApi(hostToScan: string): Promise<LiveTlsScan> {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: hostToScan }),
    });
    const payload = (await res.json()) as {
      scan?: LiveTlsScan;
      error?: string;
    };
    if (!res.ok || !payload.scan) {
      throw new Error(payload.error ?? `Scan failed (HTTP ${res.status}).`);
    }
    return payload.scan;
  }

  async function runBatchScan(
    hosts: Array<string | { host: string; tier?: 1 | 2; retentionYears?: number }>,
  ) {
    const normalized = hosts.map((h) =>
      typeof h === 'string' ? { host: h } : h,
    );
    setComparing(true);
    setTlsError(null);
    setCompareEntries(
      normalized.map((h) => ({
        host: h.host,
        tier: h.tier,
        retentionYears: h.retentionYears,
        loading: true,
      })),
    );

    await Promise.all(
      normalized.map(async (entry) => {
        try {
          const scan = await runSingleScanApi(entry.host);
          setCompareEntries((prev) =>
            prev.map((item) =>
              item.host === entry.host
                ? { ...item, loading: false, scan }
                : item,
            ),
          );
        } catch (err) {
          setCompareEntries((prev) =>
            prev.map((item) =>
              item.host === entry.host
                ? {
                    ...item,
                    loading: false,
                    error: err instanceof Error ? err.message : 'Scan failed',
                  }
                : item,
            ),
          );
        }
      }),
    );

    setComparing(false);
    void refreshScans();
  }

  async function handleCsvUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const text = await file.text();
    const parsed = parseDomainCsv(text, 25);
    if (parsed.length === 0) {
      setTlsError(
        'No valid domain rows found in CSV (expected domain/host column).',
      );
      return;
    }
    await runBatchScan(parsed);
  }

  async function handleRunTlsScan(targetHost?: string) {
    const tokens = parseHostTokens(targetHost ?? hostInput);
    if (tokens.length === 0) return;

    if (tokens.length > 1) {
      await runBatchScan(tokens);
      return;
    }

    const hostToScan = tokens[0];
    if (targetHost) setHostInput(hostToScan);

    setScanningTls(true);
    setTlsError(null);
    try {
      const scan = await runSingleScanApi(hostToScan);
      setLatestScan(scan);
      void refreshScans();
    } catch (err) {
      setTlsError(
        err instanceof Error
          ? err.message
          : 'Live TLS API unavailable (run on Workers or wrangler dev).',
      );
    } finally {
      setScanningTls(false);
    }
  }

  async function handleCompareEndpoints() {
    await runBatchScan(COMPARE_HOSTS);
  }

  async function handleRunRepoScan(targetRepo?: string) {
    const repoToScan = (targetRepo ?? repoInput).trim();
    if (!repoToScan) return;
    if (targetRepo) setRepoInput(targetRepo);

    setScanningRepo(true);
    setRepoError(null);
    try {
      const res = await fetch('/api/repo-cbom', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ repo: repoToScan }),
      });
      const payload = (await res.json()) as RepoScanResponse & { error?: string };
      if (!res.ok || !payload.suggestedSupplier) {
        throw new Error(payload.error ?? `Repo scan failed (HTTP ${res.status}).`);
      }
      setRepoResult(payload);
    } catch (err) {
      setRepoError(
        err instanceof Error ? err.message : 'GitHub CBOM scan failed.',
      );
    } finally {
      setScanningRepo(false);
    }
  }

  async function handleSaveWorkspace() {
    if (activeDataset.suppliers.length === 0) {
      setDbStatus('Add at least one provider before saving to D1.');
      return;
    }
    const name = workspaceName.trim();
    if (!name) {
      setDbStatus('Enter a workspace name before saving.');
      return;
    }
    setDbBusy(true);
    setDbStatus(null);
    try {
      const res = await fetch('/api/workspaces', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          name,
          sourceType: 'live-v2',
          editPin: workspacePin.trim() || undefined,
          dataset: activeDataset,
        }),
      });
      const payload = (await res.json()) as {
        workspace?: SavedWorkspaceMeta;
        error?: string;
      };
      if (!res.ok || !payload.workspace) {
        throw new Error(payload.error ?? `Save failed (HTTP ${res.status}).`);
      }
      setDbStatus(
        `Saved "${payload.workspace.name}"${payload.workspace.isLocked ? ' (PIN protected)' : ''} to Cloudflare D1.`,
      );
      void refreshWorkspaces();
    } catch (err) {
      setDbStatus(
        err instanceof Error ? err.message : 'Failed to save workspace.',
      );
    } finally {
      setDbBusy(false);
    }
  }

  async function handleLoadWorkspace(id: string) {
    setDbBusy(true);
    setDbStatus(null);
    try {
      const res = await fetch(`/api/workspaces/${encodeURIComponent(id)}`, {
        headers: authHeaders(),
      });
      const payload = (await res.json()) as {
        workspace?: { name: string; dataset: NetworkDataset };
        error?: string;
      };
      if (!res.ok || !payload.workspace) {
        throw new Error(payload.error ?? `Load failed (HTTP ${res.status}).`);
      }
      onLoadWorkspaceDataset(payload.workspace.dataset, payload.workspace.name);
      setDbStatus(`Loaded "${payload.workspace.name}" from D1.`);
    } catch (err) {
      setDbStatus(
        err instanceof Error ? err.message : 'Failed to load workspace.',
      );
    } finally {
      setDbBusy(false);
    }
  }

  async function handleDeleteWorkspace(ws: SavedWorkspaceMeta) {
    let pinHeader = workspacePin.trim();
    if (ws.isLocked && !pinHeader && typeof window !== 'undefined') {
      pinHeader = window.prompt(`Enter Edit PIN to delete "${ws.name}":`)?.trim() ?? '';
      if (!pinHeader) return;
    }

    setDbBusy(true);
    setDbStatus(null);
    try {
      const headers = authHeaders();
      if (pinHeader) headers['x-workspace-pin'] = pinHeader;
      const res = await fetch(`/api/workspaces/${encodeURIComponent(ws.id)}`, {
        method: 'DELETE',
        headers,
      });
      const payload = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        throw new Error(payload.error ?? `Delete failed (HTTP ${res.status}).`);
      }
      setDbStatus(`Deleted "${ws.name}".`);
      void refreshWorkspaces();
    } catch (err) {
      setDbStatus(
        err instanceof Error ? err.message : 'Failed to delete workspace.',
      );
    } finally {
      setDbBusy(false);
    }
  }

  async function handleRunDriftCheck() {
    setCheckingDrift(true);
    setDriftStatus(null);
    try {
      const res = await fetch('/api/drift/check', { method: 'POST' });
      const payload = (await res.json()) as {
        checked?: number;
        driftsDetected?: number;
        error?: string;
      };
      if (!res.ok) {
        throw new Error(payload.error ?? `Drift check failed (HTTP ${res.status}).`);
      }
      setDriftStatus(
        `Checked ${payload.checked ?? 0} monitored endpoints — ${payload.driftsDetected ?? 0} drift event(s) detected.`,
      );
      void refreshDrift();
      void refreshDriftAlerts();
      void refreshScans();
    } catch (err) {
      setDriftStatus(
        err instanceof Error ? err.message : 'Drift check failed.',
      );
    } finally {
      setCheckingDrift(false);
    }
  }

  async function handleSaveDriftAlert() {
    const webhookUrl = alertWebhookInput.trim();
    const emailTo = alertEmailInput.trim();
    if (!webhookUrl && !emailTo) {
      setDriftStatus('Enter a webhook URL or alert email address first.');
      return;
    }
    setSavingAlert(true);
    setDriftStatus(null);
    try {
      const res = await fetch('/api/drift/alerts', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          webhookUrl: webhookUrl || undefined,
          emailTo: emailTo || undefined,
          enabled: true,
        }),
      });
      const payload = (await res.json()) as {
        alert?: DriftAlertConfig;
        error?: string;
      };
      if (!res.ok || !payload.alert) {
        throw new Error(payload.error ?? `Failed to save alert (HTTP ${res.status}).`);
      }
      setAlertWebhookInput('');
      setAlertEmailInput('');
      setDriftStatus('Drift alert destination saved.');
      void refreshDriftAlerts();
    } catch (err) {
      setDriftStatus(
        err instanceof Error ? err.message : 'Failed to save drift alert.',
      );
    } finally {
      setSavingAlert(false);
    }
  }

  // Executive Posture Telemetry Strip calculations
  const partnerCount = network.suppliers.length;
  const avgReadiness =
    partnerCount > 0
      ? network.suppliers.reduce((sum, s) => sum + s.readinessLow, 0) /
        partnerCount
      : 0;
  const readinessPct = Math.round((avgReadiness / 10) * 100);
  const ringRadius = 21;
  const ringCircumference = 2 * Math.PI * ringRadius;
  const ringOffset = ringCircumference * (1 - readinessPct / 100);
  const ringColor =
    readinessPct >= 50 ? '#15803D' : readinessPct >= 20 ? '#B45309' : '#CC0000';

  const pqcSignalPartners = network.suppliers.filter((s) =>
    s.documents.some(
      (d) =>
        (d.signature.score ?? 0) >= 1 || (d.transport.score ?? 0) >= 1,
    ),
  ).length;

  const exposedHorizonCount = network.suppliers.filter(
    (s) =>
      assessMoscaRisk(s, network.assessedYear, quantumHorizonYear)
        .atRiskBeforeHorizon,
  ).length;

  const longestRetentionPartner =
    partnerCount > 0
      ? network.suppliers.reduce(
          (best, cur) =>
            cur.verifiableUntilYear > best.verifiableUntilYear ? cur : best,
          network.suppliers[0],
        )
      : null;

  const uniqueRecentScans = Array.from(
    new Map(
      recentScans.filter((s) => isAddableScan(s)).map((s) => [s.hostname, s]),
    ).values(),
  ).slice(0, 6);

  return (
    <div className="v2-stack">
      {/* Executive Posture Gauge Strip */}
      <section
        className="v2-posture-strip"
        aria-label="Live network quantum posture summary"
      >
        <div className="posture-card posture-card--ring">
          <svg
            width="54"
            height="54"
            viewBox="0 0 54 54"
            className="posture-ring-svg"
            aria-hidden="true"
          >
            <circle
              cx="27"
              cy="27"
              r={ringRadius}
              fill="none"
              stroke="rgba(24, 21, 18, 0.14)"
              strokeWidth="5"
            />
            <circle
              cx="27"
              cy="27"
              r={ringRadius}
              fill="none"
              stroke={ringColor}
              strokeWidth="5"
              strokeLinecap="round"
              strokeDasharray={ringCircumference}
              strokeDashoffset={ringOffset}
              transform="rotate(-90 27 27)"
              className="posture-ring-arc"
            />
            <text
              x="27"
              y="31"
              textAnchor="middle"
              className="posture-ring-text"
            >
              {readinessPct}%
            </text>
          </svg>
          <div>
            <div className="posture-card__label">Avg PQC Floor</div>
            <div className="posture-card__value">
              {formatScore(avgReadiness, 1)} <span className="posture-card__sub">/ 10</span>
            </div>
          </div>
        </div>

        <div className="posture-card">
          <div className="posture-card__label">
            <span className="live-dot" aria-hidden="true" /> PQC / ML-KEM Active
          </div>
          <div className="posture-card__value">
            {pqcSignalPartners}{' '}
            <span className="posture-card__sub">/ {network.suppliers.length} partners</span>
          </div>
        </div>

        <div
          className={`posture-card${exposedHorizonCount > 0 ? ' posture-card--critical' : ' posture-card--safe'}`}
        >
          <div className="posture-card__label">
            Exposed Past {quantumHorizonYear}
          </div>
          <div className="posture-card__value">
            {exposedHorizonCount}{' '}
            <span className="posture-card__sub">/ {network.suppliers.length} partners</span>
          </div>
        </div>

        <div className="posture-card">
          <div className="posture-card__label">Longest Secret Window</div>
          <div className="posture-card__value">
            {longestRetentionPartner?.verifiableUntilYear ?? '—'}{' '}
            <span className="posture-card__sub">
              {longestRetentionPartner
                ? `(${longestRetentionPartner.supplier.name})`
                : '(empty stack)'}
            </span>
          </div>
        </div>
      </section>

      {/* Live Workbench Card */}
      <section
        className="card v2-workbench"
        aria-label="Live scanning and persistence workbench"
      >
        <div className="v2-workbench__top">
          <div
            className="detail-tabs v2-tabs"
            role="tablist"
            aria-label="Live capabilities"
          >
            <button
              type="button"
              role="tab"
              aria-selected={panelTab === 'tls'}
              className={`detail-tab${panelTab === 'tls' ? ' detail-tab--active' : ''}`}
              onClick={() => setPanelTab('tls')}
            >
              Live TLS Scanner
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={panelTab === 'repo'}
              className={`detail-tab${panelTab === 'repo' ? ' detail-tab--active' : ''}`}
              onClick={() => setPanelTab('repo')}
            >
              GitHub Repo CBOM
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={panelTab === 'db'}
              className={`detail-tab${panelTab === 'db' ? ' detail-tab--active' : ''}`}
              onClick={() => setPanelTab('db')}
            >
              Saved D1 Workspaces ({workspaces.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={panelTab === 'drift'}
              className={`detail-tab${panelTab === 'drift' ? ' detail-tab--active' : ''}`}
              onClick={() => setPanelTab('drift')}
            >
              Drift Monitor ({driftEvents.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={panelTab === 'budget'}
              className={`detail-tab${panelTab === 'budget' ? ' detail-tab--active' : ''}`}
              onClick={() => setPanelTab('budget')}
            >
              Budget Planner
            </button>
          </div>
          <div className="v2-workbench__right">
            {activeDataset.suppliers.length > 0 && (
              <button
                type="button"
                className="clear-btn"
                onClick={onStartBlankDataset}
              >
                Blank Stack
              </button>
            )}
            {v2Label ? (
              <button
                type="button"
                className="clear-btn"
                onClick={onResetDefaultDataset}
              >
                Reset seed ({activeDataset.suppliers.length})
              </button>
            ) : (
              <span className="v2-edge-hint">
                Workers TCP Sockets &amp; Cloudflare D1
              </span>
            )}
          </div>
        </div>

        {panelTab === 'tls' && (
          <div className="v2-panel">
            <div className="v2-form-row">
              <input
                type="text"
                className="v2-input"
                aria-label="Hostname or comma-separated host list to probe"
                placeholder="Domain or comma-separated stack (e.g. incog.us.ci, crw.us.ci, google.com, gmail.com, github.com)"
                value={hostInput}
                onChange={(e) => setHostInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleRunTlsScan();
                }}
              />
              <button
                type="button"
                className="v2-primary-btn"
                disabled={scanningTls || comparing}
                onClick={() => void handleRunTlsScan()}
              >
                {scanningTls || comparing
                  ? 'Scanning…'
                  : parseHostTokens(hostInput).length > 1
                    ? `Scan ${parseHostTokens(hostInput).length} Endpoints`
                    : 'Scan Endpoint'}
              </button>
              <button
                type="button"
                className="v2-compare-btn"
                disabled={comparing || scanningTls}
                onClick={() => void handleCompareEndpoints()}
              >
                {comparing ? 'Comparing 4 Hosts…' : '⚡ Compare Real Endpoints'}
              </button>
              <label className="import-btn" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                Upload CSV
                <input
                  type="file"
                  accept=".csv,.txt"
                  style={{ display: 'none' }}
                  onChange={(e) => void handleCsvUpload(e)}
                />
              </label>
            </div>

            <div className="v2-presets">
              <span className="v2-presets__label">Try:</span>
              {['google.com', 'gmail.com', 'github.com', 'microsoft.com', 'mit.edu'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  className="v2-chip-btn"
                  onClick={() => void handleRunTlsScan(sample)}
                >
                  {sample}
                </button>
              ))}
            </div>

            {tlsError && (
              <div className="import-modal__error" role="alert">
                {tlsError}
              </div>
            )}

            {latestScan && (
              <div className="v2-result-card">
                <div className="v2-result-card__head">
                  <div>
                    <strong>
                      {latestScan.hostname}:{latestScan.port}
                    </strong>
                    <span className="v2-result-detail">
                      {' '}
                      · {latestScan.detail}
                    </span>
                  </div>
                  {isAddableScan(latestScan) && (
                    <div className="v2-wire-actions">
                      {latestScan.status === 'cf-edge' && (
                        <select
                          aria-label="Cloudflare origin evidence mode"
                          className="v2-upstream-select"
                          value={cfEdgeProfile}
                          onChange={(e) =>
                            setCfEdgeProfile(e.target.value as CfEdgeProfile)
                          }
                        >
                          <option value="cf-tunnel-http">
                            Edge ML-KEM + http:// origin
                          </option>
                          <option value="cf-edge-mlkem">
                            Edge HTTPS only (TLS 1.3 + ML-KEM)
                          </option>
                          <option value="cf-unverified">
                            Mark Origin Undisclosed
                          </option>
                        </select>
                      )}
                      <select
                        aria-label="Assign supplier tier"
                        className="v2-upstream-select"
                        value={tlsTier}
                        onChange={(e) =>
                          setTlsTier(Number(e.target.value) as 1 | 2)
                        }
                      >
                        <option value={1}>Tier 1 Direct</option>
                        <option value={2}>Tier 2 Shared</option>
                      </select>
                      <select
                        aria-label="Assign upstream dependency"
                        className="v2-upstream-select"
                        value={tlsUpstreamId}
                        onChange={(e) => setTlsUpstreamId(e.target.value)}
                      >
                        <option value="">Upstream: Independent</option>
                        {activeDataset.suppliers
                          .filter(
                            (s) =>
                              s.id !==
                              latestScan.hostname
                                .toLowerCase()
                                .replace(/[^a-z0-9]+/g, '-'),
                          )
                          .map((s) => (
                            <option key={s.id} value={s.id}>
                              Depends on: {s.name}
                            </option>
                          ))}
                      </select>
                      <select
                        aria-label="Assign record retention horizon"
                        className="v2-upstream-select"
                        value={retentionYears}
                        onChange={(e) => setRetentionYears(Number(e.target.value))}
                      >
                        <option value={5}>5y retention</option>
                        <option value={10}>10y retention</option>
                        <option value={15}>15y retention</option>
                        <option value={20}>20y retention</option>
                        <option value={25}>25y retention</option>
                      </select>
                      <select
                        aria-label="Assign business criticality weight"
                        className="v2-upstream-select"
                        value={businessWeight}
                        onChange={(e) => setBusinessWeight(Number(e.target.value))}
                      >
                        <option value={1}>Weight 1</option>
                        <option value={2}>Weight 2</option>
                        <option value={3}>Weight 3</option>
                        <option value={4}>Weight 4</option>
                        <option value={5}>Weight 5 (Critical)</option>
                      </select>
                      <label className="v2-sole-toggle">
                        <input
                          type="checkbox"
                          checked={soleSource}
                          onChange={(e) => setSoleSource(e.target.checked)}
                        />
                        Sole source
                      </label>
                      {(() => {
                        const candidate = tlsScanToSupplier(
                          latestScan,
                          tlsUpstreamId,
                          {
                            tier: tlsTier,
                            retentionYears,
                            businessWeight,
                            soleSource,
                            cfProfile: cfEdgeProfile,
                          },
                        );
                        const alreadyAdded = activeDataset.suppliers.some(
                          (s) => s.id === candidate.id,
                        );
                        return (
                          <button
                            type="button"
                            className="import-preset-btn"
                            onClick={() => onAddOrUpdateSupplier(candidate)}
                          >
                            {alreadyAdded ? '✓ Update in Twin' : '+ Add to Twin'}
                          </button>
                        );
                      })()}
                    </div>
                  )}
                </div>

                {(latestScan.hstsHeader !== undefined ||
                  latestScan.httpRedirectsToHttps !== undefined) &&
                  latestScan.status === 'cf-edge' && (
                    <div className="v2-result-meta">
                      <span>
                        HSTS:{' '}
                        <strong>
                          {latestScan.hstsHeader ? 'Enabled' : 'Missing'}
                        </strong>
                      </span>
                      <span>
                        HTTP→HTTPS redirect:{' '}
                        <strong>
                          {latestScan.httpRedirectsToHttps === true
                            ? 'Enforced'
                            : latestScan.httpRedirectsToHttps === false
                              ? 'Not redirecting'
                              : 'Unknown'}
                        </strong>
                      </span>
                    </div>
                  )}

                {latestScan.status === 'ok' && (
                  <div className="tls-pipeline" aria-label="TLS handshake telemetry stages">
                    <div className="tls-stage">
                      <div className="tls-stage__step">1. ClientHello</div>
                      <div className="tls-stage__main">Offered ML-KEM + X25519</div>
                      <div className="tls-stage__sub">
                        <code>0x11ec</code> · <code>0x001d</code> · <code>P-256</code>
                      </div>
                    </div>

                    <span className="tls-stage__arrow" aria-hidden="true">
                      →
                    </span>

                    <div
                      className={`tls-stage ${
                        isMlKemScan(latestScan)
                          ? 'tls-stage--pqc'
                          : 'tls-stage--warn'
                      }`}
                    >
                      <div className="tls-stage__step">
                        2. ServerHello ({latestScan.tlsVersion ?? 'TLS'})
                      </div>
                      <div className="tls-stage__main">
                        {latestScan.keyExchange ?? 'Classical'}
                      </div>
                      <div className="tls-stage__sub">
                        {isMlKemScan(latestScan)
                          ? 'Quantum-Safe Key Exchange (1.0)'
                          : 'HNDL Vulnerable Exchange'}
                      </div>
                    </div>

                    <span className="tls-stage__arrow" aria-hidden="true">
                      →
                    </span>

                    <div className="tls-stage">
                      <div className="tls-stage__step">3. Leaf Certificate</div>
                      <div className="tls-stage__main">
                        {latestScan.keyLabel ?? 'TLS 1.3 Encrypted'}
                      </div>
                      <div className="tls-stage__sub">
                        {latestScan.certIssuer
                          ? `${latestScan.certIssuer} · exp ${latestScan.certExpiry ?? 'n/a'}`
                          : 'Certificate protected by TLS 1.3'}
                        {typeof latestScan.certChainCount === 'number' &&
                          ` · chain ${latestScan.certChainCount}`}
                        {latestScan.certExpired ? (
                          <span className="mosca-tag"> EXPIRED</span>
                        ) : latestScan.certExpiringSoon &&
                          typeof latestScan.daysUntilExpiry === 'number' ? (
                          <span className="mosca-tag">
                            {' '}
                            Expires in {latestScan.daysUntilExpiry}d
                          </span>
                        ) : typeof latestScan.daysUntilExpiry === 'number' ? (
                          ` · ${latestScan.daysUntilExpiry}d left`
                        ) : null}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {compareEntries.length > 0 && (
              <>
                {compareEntries.some((e) => !e.loading && isAddableScan(e.scan)) && (
                  <div className="v2-presets">
                    <button
                      type="button"
                      className="import-preset-btn"
                      onClick={() => {
                        for (const entry of compareEntries) {
                          if (isAddableScan(entry.scan) && entry.scan) {
                            onAddOrUpdateSupplier(
                              tlsScanToSupplier(entry.scan, tlsUpstreamId, {
                                tier: entry.tier ?? tlsTier,
                                retentionYears:
                                  entry.retentionYears ?? retentionYears,
                                businessWeight,
                                soleSource,
                                cfProfile: cfEdgeProfile,
                              }),
                            );
                          }
                        }
                      }}
                    >
                      + Add All Scanned ({compareEntries.filter((e) => isAddableScan(e.scan)).length})
                    </button>
                  </div>
                )}
                <div className="compare-grid" aria-label="Parallel endpoint comparison">
                {compareEntries.map((entry) => {
                  const s = entry.scan;
                  const pqc = s ? isMlKemScan(s) : false;
                  const isEdge = s?.status === 'cf-edge';
                  const isHttpOnly = s?.status === 'http-only';
                  const cardTone =
                    s?.status === 'ok'
                      ? pqc
                        ? ' compare-card--pqc'
                        : (s.transportScore ?? 0) === 0
                          ? ' compare-card--legacy'
                          : ' compare-card--warn'
                      : isEdge
                        ? ' compare-card--edge'
                        : isHttpOnly
                          ? ' compare-card--legacy'
                          : '';
                  return (
                    <div key={entry.host} className={`compare-card${cardTone}`}>
                      <div className="compare-card__head">
                        <strong>{entry.host}</strong>
                        {entry.loading ? (
                          <span className="status-badge">Probing…</span>
                        ) : s?.status === 'ok' ? (
                          <span className={pqc ? 'mosca-clear-tag' : 'mosca-tag'}>
                            {pqc ? 'ML-KEM' : s.keyExchange ?? 'Classical'}
                          </span>
                        ) : isEdge ? (
                          <span className="status-badge">
                            CF Edge {s?.httpStatus ?? ''}
                          </span>
                        ) : isHttpOnly ? (
                          <span className="mosca-tag">HTTP :80</span>
                        ) : (
                          <span className="sole-badge">Error</span>
                        )}
                      </div>
                      {s && isAddableScan(s) ? (
                        <>
                          <div className="compare-card__meta">
                            <span>{s.tlsVersion}</span>
                            {s.keyLabel && (
                              <>
                                <span>·</span>
                                <span>{s.keyLabel}</span>
                              </>
                            )}
                            {s.transportScore !== null && (
                              <>
                                <span>·</span>
                                <span>Score {s.transportScore}</span>
                              </>
                            )}
                            {typeof s.certChainCount === 'number' && (
                              <>
                                <span>·</span>
                                <span>Chain {s.certChainCount}</span>
                              </>
                            )}
                            {s.certExpired ? (
                              <span className="mosca-tag">EXPIRED</span>
                            ) : s.certExpiringSoon &&
                              typeof s.daysUntilExpiry === 'number' ? (
                              <span className="mosca-tag">
                                {s.daysUntilExpiry}d left
                              </span>
                            ) : null}
                          </div>
                          <button
                            type="button"
                            className="v2-chip-btn"
                            onClick={() =>
                              onAddOrUpdateSupplier(
                                tlsScanToSupplier(s, tlsUpstreamId, {
                                  tier: tlsTier,
                                  retentionYears,
                                  businessWeight,
                                  soleSource,
                                  cfProfile: cfEdgeProfile,
                                }),
                              )
                            }
                          >
                            + Add {entry.host}
                          </button>
                        </>
                      ) : (
                        !entry.loading && (
                          <div className="compare-card__err">
                            {entry.error ?? s?.detail ?? 'Failed'}
                          </div>
                        )
                      )}
                    </div>
                  );
                })}
                </div>
              </>
            )}

            {uniqueRecentScans.length > 0 && (
              <div className="v2-history-strip">
                <span className="v2-presets__label">Recent D1 scans:</span>
                {uniqueRecentScans.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    className="v2-chip-btn"
                    title={s.detail}
                    onClick={() => {
                      setLatestScan(s);
                      setHostInput(s.hostname);
                    }}
                  >
                    {s.hostname} ({s.keyExchange ?? s.tlsVersion})
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {panelTab === 'repo' && (
          <div className="v2-panel">
            <div className="v2-form-row">
              <input
                type="text"
                className="v2-input"
                aria-label="GitHub repository owner/name"
                placeholder="owner/repo (e.g. paulmillr/noble-post-quantum)"
                value={repoInput}
                onChange={(e) => setRepoInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleRunRepoScan();
                }}
              />
              <button
                type="button"
                className="v2-primary-btn"
                disabled={scanningRepo}
                onClick={() => void handleRunRepoScan()}
              >
                {scanningRepo ? 'Scanning Repo…' : 'Scan GitHub Repo'}
              </button>
            </div>

            <div className="v2-presets">
              <span className="v2-presets__label">Try:</span>
              {['paulmillr/noble-post-quantum', 'auth0/node-jsonwebtoken'].map(
                (sample) => (
                  <button
                    key={sample}
                    type="button"
                    className="v2-chip-btn"
                    onClick={() => void handleRunRepoScan(sample)}
                  >
                    {sample}
                  </button>
                ),
              )}
              <span className="v2-result-detail">
                {orgProfile?.hasGithubToken
                  ? '✓ Org GitHub token active (private repos enabled)'
                  : 'Public repos only · lockfile matches labeled "library present"'}
              </span>
            </div>

            {repoError && (
              <div className="import-modal__error" role="alert">
                {repoError}
              </div>
            )}

            {repoResult && (
              <div className="v2-result-card">
                <div className="v2-result-card__head">
                  <div>
                    <strong>{repoResult.repo}</strong>
                    <span className="v2-result-detail">
                      {' '}
                      · branch <code>{repoResult.defaultBranch}</code> ·{' '}
                      {repoResult.rawCbomFound
                        ? 'CycloneDX CBOM found'
                        : `${repoResult.findings.length} crypto signal(s)`}
                    </span>
                  </div>
                  <div className="v2-wire-actions">
                    <select
                      aria-label="Assign supplier tier for repo"
                      className="v2-upstream-select"
                      value={repoTier}
                      onChange={(e) =>
                        setRepoTier(Number(e.target.value) as 1 | 2)
                      }
                    >
                      <option value={1}>Tier 1 Direct</option>
                      <option value={2}>Tier 2 Shared</option>
                    </select>
                    <select
                      aria-label="Assign upstream dependency for repo"
                      className="v2-upstream-select"
                      value={repoUpstreamId}
                      onChange={(e) => setRepoUpstreamId(e.target.value)}
                    >
                      <option value="">Upstream: Independent</option>
                      {activeDataset.suppliers
                        .filter((s) => s.id !== repoResult.suggestedSupplier.id)
                        .map((s) => (
                          <option key={s.id} value={s.id}>
                            Depends on: {s.name}
                          </option>
                        ))}
                    </select>
                    {(() => {
                      const alreadyAdded = activeDataset.suppliers.some(
                        (s) => s.id === repoResult.suggestedSupplier.id,
                      );
                      const preparedSupplier: SupplierInput = {
                        ...repoResult.suggestedSupplier,
                        tier: repoTier,
                        business_weight: businessWeight,
                        sole_source: soleSource,
                        depends_on: repoUpstreamId ? [repoUpstreamId] : [],
                        documents: repoResult.suggestedSupplier.documents.map((d) => ({
                          ...d,
                          must_stay_verifiable_years: retentionYears,
                        })),
                      };
                      return (
                        <button
                          type="button"
                          className="import-preset-btn"
                          onClick={() =>
                            onAddOrUpdateSupplier(preparedSupplier)
                          }
                        >
                          {alreadyAdded
                            ? '✓ Update Repo in Twin'
                            : '+ Add Repo to Twin'}
                        </button>
                      );
                    })()}
                  </div>
                </div>
                {repoResult.findings.length > 0 && (
                  <div className="v2-result-meta">
                    {repoResult.findings.slice(0, 6).map((f, idx) => (
                      <span key={`${f.file}-${idx}`}>
                        <code>{f.file}</code>: {f.label}
                        {f.evidenceScope === 'library-present' && (
                          <span className="status-badge">
                            {' '}
                            Library present (lockfile — runtime usage unverified)
                          </span>
                        )}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {panelTab === 'db' && (
          <div className="v2-panel">
            <div className="v2-form-row">
              <input
                type="text"
                className="v2-input"
                aria-label="Workspace snapshot name"
                placeholder="Workspace name (e.g. Q4 Healthcare Audit)"
                value={workspaceName}
                onChange={(e) => setWorkspaceName(e.target.value)}
              />
              <input
                type="password"
                className="v2-input v2-pin-input"
                aria-label="Optional Edit PIN"
                placeholder="Optional Edit PIN (locks delete)"
                value={workspacePin}
                onChange={(e) => setWorkspacePin(e.target.value)}
              />
              <button
                type="button"
                className="v2-primary-btn"
                disabled={dbBusy}
                onClick={() => void handleSaveWorkspace()}
              >
                {dbBusy ? 'Saving…' : 'Save Current Twin to D1'}
              </button>
            </div>

            {dbStatus && (
              <div className="v2-db-status" role="status">
                {dbStatus}
              </div>
            )}

            {workspaces.length === 0 ? (
              <p className="detail-muted">
                No workspaces saved to D1 yet. Save the current network snapshot to persist scanned partners across refreshes.
              </p>
            ) : (
              <ul className="v2-workspace-list">
                {workspaces.map((ws) => (
                  <li key={ws.id} className="v2-workspace-item">
                    <div>
                      <strong>
                        {ws.isLocked ? '🔒 ' : ''}
                        {ws.name}
                      </strong>{' '}
                      <span className="v2-result-detail">
                        · {ws.partnerCount} partners · updated{' '}
                        {ws.updatedAt.slice(0, 16).replace('T', ' ')}
                      </span>
                    </div>
                    <div className="v2-workspace-actions">
                      <button
                        type="button"
                        className="import-preset-btn"
                        onClick={() => void handleLoadWorkspace(ws.id)}
                      >
                        Load
                      </button>
                      <button
                        type="button"
                        className="clear-btn"
                        onClick={() => void handleDeleteWorkspace(ws)}
                      >
                        Delete
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            )}

            {questionnaireLinks.length > 0 && (
              <div style={{ marginTop: '12px' }}>
                <div className="v2-presets__label">
                  Supplier Questionnaire Links ({questionnaireLinks.length})
                </div>
                <ul className="v2-workspace-list">
                  {questionnaireLinks.slice(0, 6).map((ql) => (
                    <li key={ql.token} className="v2-workspace-item">
                      <div>
                        <strong>{ql.supplierName}</strong>{' '}
                        <span className="v2-result-detail">
                          · {ql.submittedAt ? `Submitted ${ql.submittedAt.slice(0, 10)}` : `Expires ${ql.expiresAt.slice(0, 10)}`}
                          {ql.proofName ? ` · proof: ${ql.proofName}` : ''}
                        </span>
                      </div>
                      <a
                        className="v2-chip-btn"
                        href={`/q/${ql.token}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Open /q/{ql.token.slice(0, 6)}…
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {panelTab === 'drift' && (
          <div className="v2-panel">
            <div className="v2-result-card__head">
              <div className="v2-result-meta">
                <span>
                  Cron schedule: <code>{cronSchedule}</code>
                </span>
                <span>
                  Monitored endpoints: <strong>{monitoredHosts}</strong>
                </span>
                <span>
                  External non-CF TCP agent:{' '}
                  <strong>
                    {externalProbeConfigured ? 'Configured' : 'Not configured (Workers edge mode)'}
                  </strong>
                </span>
              </div>
              <button
                type="button"
                className="v2-primary-btn"
                disabled={checkingDrift}
                onClick={() => void handleRunDriftCheck()}
              >
                {checkingDrift ? 'Checking Drift…' : 'Run Drift Check Now'}
              </button>
            </div>

            {driftStatus && (
              <div className="v2-db-status" role="status">
                {driftStatus}
              </div>
            )}

            <div className="v2-form-row" style={{ marginTop: '8px' }}>
              <input
                type="url"
                className="v2-input"
                aria-label="Drift webhook URL"
                placeholder="Webhook URL (https://hooks.slack.com/...)"
                value={alertWebhookInput}
                onChange={(e) => setAlertWebhookInput(e.target.value)}
              />
              <input
                type="email"
                className="v2-input"
                aria-label="Drift alert email"
                placeholder="Alert email (security@company.com)"
                value={alertEmailInput}
                onChange={(e) => setAlertEmailInput(e.target.value)}
              />
              <button
                type="button"
                className="import-preset-btn"
                disabled={savingAlert}
                onClick={() => void handleSaveDriftAlert()}
              >
                {savingAlert ? 'Saving…' : 'Save Alert Rule'}
              </button>
            </div>

            {driftAlerts.length > 0 && (
              <div className="v2-result-meta" style={{ marginBottom: '8px' }}>
                {driftAlerts.map((al) => (
                  <span key={al.id}>
                    {al.webhookUrl ? `Webhook: ${al.webhookUrl}` : ''}
                    {al.webhookUrl && al.emailTo ? ' · ' : ''}
                    {al.emailTo ? `Email: ${al.emailTo}` : ''}
                    {al.lastAlertStatus ? ` (${al.lastAlertStatus})` : ''}
                  </span>
                ))}
              </div>
            )}

            {driftEvents.length === 0 ? (
              <p className="detail-muted">
                No cryptographic drift events recorded yet. Cron checks run automatically every 6 hours, or click <strong>Run Drift Check Now</strong> to verify monitored endpoints immediately.
              </p>
            ) : (
              <ul className="v2-workspace-list">
                {driftEvents.map((ev) => (
                  <li key={ev.id} className="v2-workspace-item">
                    <div>
                      <strong>{ev.hostname}</strong>{' '}
                      <span className="v2-result-detail">· {ev.summary}</span>
                    </div>
                    <span className="v2-result-detail">
                      {ev.detectedAt.slice(0, 16).replace('T', ' ')}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {panelTab === 'budget' && (
          <div className="v2-panel">
            {(() => {
              const plan = planMigrationBudget(network, budgetLimit);
              return (
                <>
                  <div className="v2-result-card__head">
                    <div>
                      <strong>Migration Budget Planner</strong>
                      <div className="v2-result-detail">
                        Pilot calibration model: treats each supplier&apos;s{' '}
                        <code>migration_difficulty</code> (1–5) as effort units; run a pilot before locking real budget weights.
                      </div>
                    </div>
                    <label className="horizon-control">
                      <span className="horizon-control__label">
                        Effort Budget: <strong>{plan.budget}</strong> units
                      </span>
                      <input
                        type="range"
                        min={1}
                        max={20}
                        step={1}
                        value={budgetLimit}
                        onChange={(e) => setBudgetLimit(Number(e.target.value))}
                      />
                    </label>
                  </div>

                  <div className="v2-result-meta">
                    <span>
                      Used effort: <strong>{plan.usedBudget}</strong> / {plan.budget}
                    </span>
                    <span>
                      Exposure mitigated:{' '}
                      <strong>{formatScore(plan.totalExposureGain)}</strong> /{' '}
                      {formatScore(plan.totalNetworkExposure)}
                    </span>
                    <span>
                      Selected partners: <strong>{plan.selected.length}</strong>
                    </span>
                  </div>

                  {plan.selected.length === 0 ? (
                    <p className="detail-muted">
                      No partners fit within {plan.budget} effort units, or all partners are already at full PQC readiness.
                    </p>
                  ) : (
                    <ul className="v2-workspace-list">
                      {plan.selected.map((item) => (
                        <li key={item.supplierId} className="v2-workspace-item">
                          <div>
                            <strong>{item.supplierName}</strong>{' '}
                            <span className="v2-result-detail">
                              · effort cost {item.difficultyCost} · readiness{' '}
                              {item.currentBand} · +{formatScore(item.exposureGain)}{' '}
                              exposure mitigated
                            </span>
                          </div>
                          <span className="status-badge">
                            {formatScore(item.efficiency)} / unit
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              );
            })()}
          </div>
        )}
      </section>
    </div>
  );
}
