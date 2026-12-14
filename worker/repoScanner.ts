export interface RepoScanFinding {
  file: string;
  signalKind: 'cbom' | 'pqc-sig' | 'pqc-kem' | 'classical-crypto';
  label: string;
  evidenceScope?: 'cbom' | 'manifest' | 'library-present';
}

export interface RepoCbomScanResult {
  repo: string;
  defaultBranch: string;
  description: string | null;
  rawCbomFound: boolean;
  cbomFiles: string[];
  findings: RepoScanFinding[];
  suggestedSupplier: {
    id: string;
    name: string;
    role: string;
    tier: number;
    business_weight: number;
    sole_source: boolean;
    migration_status:
      | 'none'
      | 'planned'
      | 'in-progress'
      | 'complete'
      | 'not-disclosed';
    data_classes: string[];
    depends_on: string[];
    documents: Array<{
      type: string;
      must_stay_verifiable_years: number;
      signature: { disclosed: boolean; algorithm?: string };
      transport: { disclosed: boolean; version?: string; group?: string };
      disclosed: boolean;
      source: 'supplier questionnaire' | 'public certificate' | 'none';
    }>;
  };
}

function parseRepoSlug(rawInput: string): { owner: string; repo: string } {
  const cleaned = rawInput
    .trim()
    .replace(/^https?:\/\/(www\.)?github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');
  const parts = cleaned.split('/').filter(Boolean);
  if (parts.length < 2) {
    throw new Error(
      'Enter a GitHub repository like "owner/repo" or "https://github.com/owner/repo".',
    );
  }
  const [owner, repo] = parts;
  if (!/^[a-z0-9_.-]+$/i.test(owner) || !/^[a-z0-9_.-]+$/i.test(repo)) {
    throw new Error('Invalid GitHub owner or repository name.');
  }
  return { owner, repo };
}

async function fetchBoundedText(
  url: string,
  maxBytes = 128 * 1024,
  githubToken?: string,
): Promise<string | null> {
  const headers: Record<string, string> = {
    'User-Agent': 'Quantum-Exposure-Twin-v2',
  };
  if (githubToken) {
    headers.Authorization = `Bearer ${githubToken}`;
  }
  const res = await fetch(url, { headers });
  if (!res.ok || !res.body) return null;

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        const take = Math.min(value.length, maxBytes - total);
        if (take > 0) {
          chunks.push(value.subarray(0, take));
          total += take;
        }
        if (total >= maxBytes) {
          await reader.cancel();
          break;
        }
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore release failure.
    }
  }

  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(out);
}

const DETECTION_RULES: Array<{
  pattern: RegExp;
  signalKind: RepoScanFinding['signalKind'];
  label: string;
}> = [
  { pattern: /\b(ml-dsa|mldsa|dilithium|slh-dsa|sphincs|fips[- ]?204|fips[- ]?205)\b/i, signalKind: 'pqc-sig', label: 'NIST ML-DSA / SLH-DSA' },
  { pattern: /\b(ml-kem|mlkem|kyber|x25519mlkem768|fips[- ]?203|@noble\/post-quantum|liboqs)\b/i, signalKind: 'pqc-kem', label: 'NIST ML-KEM / Post-Quantum KEM' },
  { pattern: /\b(jsonwebtoken|node-rsa|node-forge|elliptic|secp256k1|ssh2|ecdsa|rsa)\b/i, signalKind: 'classical-crypto', label: 'Classical RSA / ECDSA dependency' },
];

const DEFAULT_CANDIDATE_CBOMS = ['cbom.json', 'bom.json', 'cyclonedx.json'];
const DEFAULT_CANDIDATE_MANIFESTS = [
  'package.json',
  'Cargo.toml',
  'go.mod',
  'requirements.txt',
  'pyproject.toml',
  'pom.xml',
];
const DEFAULT_CANDIDATE_LOCKFILES = [
  'package-lock.json',
  'Cargo.lock',
  'go.sum',
];

export async function scanGithubRepo(
  rawRepo: string,
  githubToken?: string,
): Promise<RepoCbomScanResult> {
  const { owner, repo } = parseRepoSlug(rawRepo);
  const fullSlug = `${owner}/${repo}`;

  let defaultBranch = 'HEAD';
  let description: string | null = null;
  let cbomFiles: string[] = [];
  let manifestCandidates: string[] = [];
  let lockfileCandidates: string[] = [];

  const apiHeaders: Record<string, string> = {
    'User-Agent': 'Quantum-Exposure-Twin-v2',
    Accept: 'application/vnd.github+json',
  };
  if (githubToken) {
    apiHeaders.Authorization = `Bearer ${githubToken}`;
  }

  try {
    const metaRes = await fetch(`https://api.github.com/repos/${owner}/${repo}`, {
      headers: apiHeaders,
    });
    if (metaRes.status === 404) {
      throw new Error(`GitHub repository "${fullSlug}" was not found or is private.`);
    }
    if (metaRes.ok) {
      const meta = (await metaRes.json()) as {
        default_branch?: string;
        description?: string | null;
      };
      defaultBranch = meta.default_branch ?? 'HEAD';
      description = meta.description ?? null;

      const treeRes = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`,
        { headers: apiHeaders },
      );
      if (treeRes.ok) {
        const treeData = (await treeRes.json()) as {
          tree?: Array<{ path?: string; type?: string }>;
        };
        const files = (treeData.tree ?? [])
          .filter((entry) => entry.type === 'blob' && typeof entry.path === 'string')
          .map((entry) => entry.path as string);

        cbomFiles = files
          .filter((p) => /(^|\/)(cbom|.*cbom.*|cyclonedx.*)\.json$/i.test(p))
          .sort((a, b) => a.length - b.length)
          .slice(0, 2);

        manifestCandidates = files
          .filter((p) =>
            /(^|\/)(package\.json|requirements\.txt|pyproject\.toml|go\.mod|Cargo\.toml|pom\.xml)$/i.test(
              p,
            ),
          )
          .sort((a, b) => a.length - b.length)
          .slice(0, 4);

        lockfileCandidates = files
          .filter((p) =>
            /(^|\/)(package-lock\.json|Cargo\.lock|go\.sum)$/i.test(p),
          )
          .sort((a, b) => a.length - b.length)
          .slice(0, 2);
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('not found or is private')) {
      throw err;
    }
    // Fall back to direct raw.githubusercontent.com HEAD probing when GitHub API rate-limits shared egress IPs.
  }

  if (cbomFiles.length === 0 && manifestCandidates.length === 0) {
    cbomFiles = DEFAULT_CANDIDATE_CBOMS;
    manifestCandidates = DEFAULT_CANDIDATE_MANIFESTS;
    lockfileCandidates = DEFAULT_CANDIDATE_LOCKFILES;
  }

  const findings: RepoScanFinding[] = [];
  const discoveredCbomFiles: string[] = [];
  let rawCbomFound = false;
  let anyFileFetched = false;

  for (const file of cbomFiles) {
    const raw = await fetchBoundedText(
      `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(defaultBranch)}/${file}`,
      128 * 1024,
      githubToken,
    );
    if (!raw) continue;
    anyFileFetched = true;
    if (/"bomFormat"\s*:\s*"CycloneDX"|cryptoProperties/i.test(raw)) {
      rawCbomFound = true;
      discoveredCbomFiles.push(file);
      findings.push({
        file,
        signalKind: 'cbom',
        label: 'CycloneDX CBOM manifest detected',
        evidenceScope: 'cbom',
      });
      for (const rule of DETECTION_RULES) {
        if (rule.pattern.test(raw)) {
          findings.push({
            file,
            signalKind: rule.signalKind,
            label: rule.label,
            evidenceScope: 'cbom',
          });
        }
      }
    }
  }

  const [manifestResults, lockfileResults] = await Promise.all([
    Promise.all(
      manifestCandidates.map(async (file) => ({
        file,
        raw: await fetchBoundedText(
          `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(defaultBranch)}/${file}`,
          128 * 1024,
          githubToken,
        ),
      })),
    ),
    Promise.all(
      lockfileCandidates.map(async (file) => ({
        file,
        raw: await fetchBoundedText(
          `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(defaultBranch)}/${file}`,
          256 * 1024,
          githubToken,
        ),
      })),
    ),
  ]);

  for (const { file, raw } of manifestResults) {
    if (!raw) continue;
    anyFileFetched = true;
    for (const rule of DETECTION_RULES) {
      if (rule.pattern.test(raw)) {
        findings.push({
          file,
          signalKind: rule.signalKind,
          label: rule.label,
          evidenceScope: 'manifest',
        });
      }
    }
  }

  for (const { file, raw } of lockfileResults) {
    if (!raw) continue;
    anyFileFetched = true;
    for (const rule of DETECTION_RULES) {
      if (rule.pattern.test(raw)) {
        findings.push({
          file,
          signalKind: rule.signalKind,
          label: `${rule.label} — library present (lockfile; runtime usage unverified)`,
          evidenceScope: 'library-present',
        });
      }
    }
  }

  if (!anyFileFetched) {
    const pageCheck = await fetch(`https://github.com/${owner}/${repo}`, {
      method: 'HEAD',
      headers: { 'User-Agent': 'Quantum-Exposure-Twin-v2' },
    });
    if (!pageCheck.ok) {
      throw new Error(`GitHub repository "${fullSlug}" was not found or is private.`);
    }
  }

  const hasPqcSig = findings.some((f) => f.signalKind === 'pqc-sig');
  const hasPqcKem = findings.some((f) => f.signalKind === 'pqc-kem');
  const hasClassical = findings.some((f) => f.signalKind === 'classical-crypto');

  const sigSignal = hasPqcSig
    ? hasClassical
      ? { disclosed: true, algorithm: 'ML-DSA-65 + ECDSA (hybrid)' }
      : { disclosed: true, algorithm: 'ML-DSA-65' }
    : hasClassical
      ? { disclosed: true, algorithm: 'RSA-2048' }
      : { disclosed: false };

  const transSignal = hasPqcKem
    ? { disclosed: true, version: 'TLS 1.3', group: 'ML-KEM hybrid' }
    : hasClassical
      ? { disclosed: true, version: 'TLS 1.3', group: 'X25519' }
      : { disclosed: false };

  const disclosed = sigSignal.disclosed || transSignal.disclosed;
  const migrationStatus =
    hasPqcSig && hasPqcKem && !hasClassical
      ? 'complete'
      : hasPqcSig || hasPqcKem
        ? 'in-progress'
        : hasClassical
          ? 'none'
          : 'not-disclosed';

  return {
    repo: fullSlug,
    defaultBranch,
    description,
    rawCbomFound,
    cbomFiles: discoveredCbomFiles,
    findings,
    suggestedSupplier: {
      id: `repo-${owner}-${repo}`.toLowerCase().replace(/[^a-z0-9-]+/g, '-'),
      name: `${owner}/${repo}`,
      role: 'GitHub repo CBOM target',
      tier: 1,
      business_weight: 4,
      sole_source: false,
      migration_status: migrationStatus,
      data_classes: ['software-artifact', 'partner-api'],
      depends_on: [],
      documents: [
        {
          type: 'Partner API',
          must_stay_verifiable_years: 10,
          signature: sigSignal,
          transport: transSignal,
          disclosed,
          source: disclosed ? 'supplier questionnaire' : 'none',
        },
      ],
    },
  };
}
