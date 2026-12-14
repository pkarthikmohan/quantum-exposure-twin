export type MigrationStatus =
  | 'none'
  | 'planned'
  | 'in-progress'
  | 'complete'
  | 'not-disclosed';

export type DocumentSource =
  | 'supplier questionnaire'
  | 'public certificate'
  | 'none';

export interface SignatureInput {
  disclosed: boolean;
  algorithm?: string;
}

export interface TransportInput {
  disclosed: boolean;
  version?: string;
  group?: string;
}

export interface DocumentInput {
  type: string;
  must_stay_verifiable_years: number;
  signature: SignatureInput;
  transport: TransportInput;
  disclosed: boolean;
  source: DocumentSource;
}

export interface SupplierInput {
  id: string;
  name: string;
  role: string;
  tier: number;
  business_weight: number;
  sole_source: boolean;
  migration_status: MigrationStatus;
  data_classes: string[];
  depends_on: string[];
  documents: DocumentInput[];
}

export interface NetworkDataset {
  assessed_on: string;
  suppliers: SupplierInput[];
}

export interface BestByDocType {
  score: number;
  fromSuppliers: string[];
  hasDisclosedExample: boolean;
}

export interface ScoredDocument {
  index: number;
  type: string;
  must_stay_verifiable_years: number;
  disclosed: boolean;
  source: DocumentSource;
  signature: {
    disclosed: boolean;
    algorithm: string | null;
    score: number | null;
    reason: string;
  };
  transport: {
    disclosed: boolean;
    version: string | null;
    group: string | null;
    score: number | null;
    reason: string;
  };
  score: number | null;
  disclosureFraction: number;
  lowContribution: number;
  highContribution: number;
  docUpgradeNow: number;
  bestNetworkScore: number;
  bestNetworkSource: string;
  arithmetic: string;
}

export interface DifficultyFactorItem {
  label: string;
  active: boolean;
  reason: string;
}

export interface GeneratedQuestion {
  id: string;
  prompt: string;
  category:
    | 'undisclosed-signature'
    | 'undisclosed-transport'
    | 'missing-migration'
    | 'classical-device-identity'
    | 'classical-partner-api';
  exposureMove: number;
  arithmetic: string;
}

export interface SupplierAssessment {
  supplier: SupplierInput;
  documents: ScoredDocument[];
  disclosedCount: number;
  totalDocuments: number;
  downstreamSuppliers: SupplierInput[];
  downstreamTier1Count: number;
  upstreamSuppliers: SupplierInput[];
  readinessLow: number;
  readinessHigh: number;
  readinessArithmetic: string;
  readinessSummary: string;
  confidence: number;
  confidenceArithmetic: string;
  recordLifetime: number;
  lifetimeFactor: number;
  lifetimeArithmetic: string;
  criticality: number;
  criticalityArithmetic: string;
  migrationDifficulty: number;
  migrationDifficultyItems: DifficultyFactorItem[];
  migrationFactor: number;
  migrationArithmetic: string;
  exposure: number;
  exposureArithmetic: string;
  upgradeNow: number;
  upgradeNowArithmetic: string;
  askNow: number;
  askNowArithmetic: string;
  verifiableUntilYear: number;
  verifiableUntilArithmetic: string;
  readinessRank: number;
  exposureRank: number;
  upgradeNowRank: number;
  askNowRank: number;
  oneLineReason: string;
  plainSentence: string;
  undisclosedDocuments: ScoredDocument[];
  questions: GeneratedQuestion[];
}

export interface AssessedNetwork {
  assessedOn: string;
  assessedYear: number;
  bestByType: Record<string, BestByDocType>;
  suppliers: SupplierAssessment[];
  byId: Record<string, SupplierAssessment>;
}

// Rounds a number using round-half-to-even so displayed tenths match exact binary/decimal midpoints consistently.
export function roundHalfEven(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  const scaled = value * factor;
  const floor = Math.floor(scaled);
  const diff = scaled - floor;
  if (Math.abs(diff - 0.5) < 1e-9) {
    return (floor % 2 === 0 ? floor : floor + 1) / factor;
  }
  return Math.round(scaled) / factor;
}

export function formatScore(value: number, decimals = 1): string {
  return roundHalfEven(value, decimals).toFixed(decimals);
}

export function formatBand(low: number, high: number): string {
  return `${formatScore(low, 1)}–${formatScore(high, 1)}`;
}

// Scores a document's signature algorithm as 1 for FIPS 204/205 (ML-DSA or SLH-DSA), 0.5 for hybrid schemes, 0 for RSA or elliptic-curve schemes, or null when undisclosed.
export function scoreSignature(
  sig: SignatureInput,
  docDisclosed: boolean,
): { score: number | null; reason: string; isClassicalRsaOrEcdsa: boolean } {
  if (!docDisclosed || !sig.disclosed || !sig.algorithm) {
    return {
      score: null,
      reason: 'Undisclosed signature algorithm',
      isClassicalRsaOrEcdsa: false,
    };
  }

  const alg = sig.algorithm.trim();
  const upper = alg.toUpperCase();
  const hasFipsSig =
    upper.includes('ML-DSA') ||
    upper.includes('SLH-DSA') ||
    upper.includes('FIPS 204') ||
    upper.includes('FIPS 205');
  const hasClassicalSig =
    upper.includes('RSA') ||
    upper.includes('ECDSA') ||
    upper.includes('ED25519') ||
    upper.includes('P-256') ||
    upper.includes('P-384') ||
    upper.includes('P-521');

  if (upper.includes('HYBRID') || (hasFipsSig && hasClassicalSig)) {
    return {
      score: 0.5,
      reason: `${alg} is a hybrid signature scheme (0.5)`,
      isClassicalRsaOrEcdsa: hasClassicalSig,
    };
  }

  if (hasFipsSig) {
    return {
      score: 1,
      reason: `${alg} is a NIST FIPS 204/205 quantum-safe signature (1.0)`,
      isClassicalRsaOrEcdsa: false,
    };
  }

  return {
    score: 0,
    reason: `${alg} relies on classical public-key cryptography (0.0)`,
    isClassicalRsaOrEcdsa: true,
  };
}

// Scores transport security as 1 for TLS 1.3 with an ML-KEM hybrid group, 0.5 for TLS 1.3 with a classical group when supplier migration is planned/in-progress/complete, 0 for any other classical transport, or null when undisclosed.
export function scoreTransport(
  transport: TransportInput,
  docDisclosed: boolean,
  migrationStatus: MigrationStatus,
): { score: number | null; reason: string } {
  if (!docDisclosed || !transport.disclosed || !transport.version) {
    return {
      score: null,
      reason: 'Undisclosed transport protocol and key-exchange group',
    };
  }

  const version = transport.version.trim();
  const group = (transport.group ?? 'classical').trim();
  const upperVer = version.toUpperCase();
  const upperGrp = group.toUpperCase();

  const isTls13 = upperVer.includes('1.3');
  const isMlKemHybrid =
    upperGrp.includes('ML-KEM') ||
    upperGrp.includes('MLKEM') ||
    upperGrp.includes('FIPS 203');

  if (isTls13 && isMlKemHybrid) {
    return {
      score: 1,
      reason: `${version} with ${group} uses NIST FIPS 203 ML-KEM hybrid (1.0)`,
    };
  }

  const hasActiveMigration =
    migrationStatus === 'planned' ||
    migrationStatus === 'in-progress' ||
    migrationStatus === 'complete';

  if (isTls13 && hasActiveMigration) {
    return {
      score: 0.5,
      reason: `${version} (${group}) with supplier migration "${migrationStatus}" (0.5)`,
    };
  }

  return {
    score: 0,
    reason: `${version} (${group}) with migration "${migrationStatus}" runs classical-only transport (0.0)`,
  };
}

// Computes a document readiness score on a 0 to 10 scale from equal weights on signature and transport, returning null when both signals are undisclosed.
export function scoreDocument(
  sigScore: number | null,
  transScore: number | null,
): number | null {
  if (sigScore === null && transScore === null) {
    return null;
  }
  return 10 * (0.5 * (sigScore ?? 0) + 0.5 * (transScore ?? 0));
}

// Finds the best disclosed document score per document type across the entire network, defaulting to 10 when a type has no disclosed example anywhere.
export function computeBestDisclosedByType(
  suppliers: SupplierInput[],
): Record<string, BestByDocType> {
  const best: Record<string, BestByDocType> = {};

  for (const supplier of suppliers) {
    for (const doc of supplier.documents) {
      if (!best[doc.type]) {
        best[doc.type] = {
          score: 10,
          fromSuppliers: [],
          hasDisclosedExample: false,
        };
      }
      const sig = scoreSignature(doc.signature, doc.disclosed);
      const trans = scoreTransport(
        doc.transport,
        doc.disclosed,
        supplier.migration_status,
      );
      const docScore = scoreDocument(sig.score, trans.score);
      if (docScore !== null) {
        const entry = best[doc.type];
        if (!entry.hasDisclosedExample || docScore > entry.score) {
          entry.score = docScore;
          entry.fromSuppliers = [supplier.name];
          entry.hasDisclosedExample = true;
        } else if (
          docScore === entry.score &&
          !entry.fromSuppliers.includes(supplier.name)
        ) {
          entry.fromSuppliers.push(supplier.name);
        }
      }
    }
  }

  return best;
}

// Clamps a numeric value inclusively between min and max.
export function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

// Parses the assessment year from YYYY-MM-DD without calling Date() so every calculation stays deterministic.
export function parseAssessedYear(assessedOn: string): number {
  const year = Number(assessedOn.split('-')[0]);
  return Number.isFinite(year) ? year : 2026;
}

function formatDocTypeList(types: string[]): string {
  const unique = Array.from(new Set(types));
  const lowered = unique.map((t) => {
    if (t === 'Certificate of Origin') return 'certificates of origin';
    if (t === 'Quality Record') return 'quality records';
    if (t === 'Bill of Lading') return 'bills of lading';
    if (t === 'Batch Certificate') return 'batch certificates';
    if (t === 'Declaration Record') return 'declaration records';
    if (t === 'Device Identity') return 'device identities';
    if (t === 'Partner API') return 'partner APIs';
    return t.toLowerCase();
  });

  if (lowered.length === 0) return 'records';
  if (lowered.length === 1) return lowered[0];
  if (lowered.length === 2) return `${lowered[0]} and ${lowered[1]}`;
  return `${lowered.slice(0, -1).join(', ')}, and ${lowered[lowered.length - 1]}`;
}

function describeMigrationStatus(status: MigrationStatus): string {
  switch (status) {
    case 'none':
      return 'no migration plan';
    case 'not-disclosed':
      return 'no disclosed migration plan';
    case 'planned':
      return 'a planned migration';
    case 'in-progress':
      return 'migration in progress';
    case 'complete':
      return 'migration complete';
  }
}

function formatCountWord(count: number): string {
  const words = ['zero', 'one', 'two', 'three', 'four', 'five'];
  return count < words.length ? words[count] : String(count);
}

function buildPlainSentence(
  supplier: SupplierInput,
  scoredDocs: ScoredDocument[],
  disclosedCount: number,
  downstreamSuppliers: SupplierInput[],
  downstreamTier1Count: number,
  recordLifetime: number,
): string {
  const docList = formatDocTypeList(supplier.documents.map((d) => d.type));
  const hasDisclosedSig = scoredDocs.some((d) => d.signature.disclosed);
  const verb = hasDisclosedSig ? 'signs' : 'handles';

  let depClause = '';
  if (downstreamSuppliers.length > 0) {
    if (downstreamTier1Count === downstreamSuppliers.length) {
      depClause = ` that ${formatCountWord(downstreamTier1Count)} Tier-1 supplier${downstreamTier1Count === 1 ? '' : 's'} depend${downstreamTier1Count === 1 ? 's' : ''} on`;
    } else {
      depClause = ` that ${formatCountWord(downstreamSuppliers.length)} downstream supplier${downstreamSuppliers.length === 1 ? '' : 's'} depend${downstreamSuppliers.length === 1 ? 's' : ''} on`;
    }
  } else if (supplier.sole_source) {
    depClause = ' as a sole-source partner';
  }

  const lifetimeList = supplier.documents.map((d) => d.must_stay_verifiable_years);
  const minLife = Math.min(...lifetimeList);
  const lifetimeClause =
    minLife === recordLifetime
      ? `its records must stay verifiable for ${recordLifetime} years`
      : `its records must stay verifiable for up to ${recordLifetime} years`;

  const disclosedAlgs = Array.from(
    new Set(
      scoredDocs
        .map((d) => d.signature.algorithm)
        .filter((a): a is string => Boolean(a)),
    ),
  );
  const migText = describeMigrationStatus(supplier.migration_status);
  const disclosureDetail =
    disclosedAlgs.length > 0
      ? `: ${disclosedAlgs.join(' and ')} signatures with ${migText}`
      : ` with ${migText}`;

  const docCountText =
    disclosedCount === 0
      ? `zero documents of ${formatCountWord(supplier.documents.length)}`
      : `${formatCountWord(disclosedCount)} document${disclosedCount === 1 ? '' : 's'} of ${formatCountWord(supplier.documents.length)}`;

  return `${supplier.name} ${verb} ${docList}${depClause}; ${lifetimeClause}, and it has disclosed ${docCountText}${disclosureDetail}.`;
}

function buildOneLineReason(
  supplier: SupplierInput,
  disclosedCount: number,
  totalDocuments: number,
  downstreamTier1Count: number,
  downstreamTotal: number,
  recordLifetime: number,
  readinessLow: number,
  readinessHigh: number,
): string {
  const parts: string[] = [];
  if (supplier.sole_source) {
    parts.push('Sole source');
  }
  if (downstreamTier1Count > 0) {
    parts.push(`${downstreamTier1Count} Tier-1 depend on it`);
  } else if (downstreamTotal > 0) {
    parts.push(`${downstreamTotal} downstream depend on it`);
  }
  parts.push(`${recordLifetime}y records`);
  if (disclosedCount < totalDocuments) {
    parts.push(`${totalDocuments - disclosedCount} undisclosed`);
  } else if (readinessLow === 0 && readinessHigh === 0) {
    parts.push('Confirmed classical RSA/TLS 1.2');
  } else if (readinessLow >= 5) {
    parts.push('PQC verified on disclosed flow');
  } else {
    parts.push(describeMigrationStatus(supplier.migration_status));
  }
  return parts.join(' · ');
}

function buildReadinessSummary(
  documents: ScoredDocument[],
  readinessLow: number,
  readinessHigh: number,
): string {
  const disclosedDocs = documents.filter((d) => d.score !== null);
  const undisclosedDocs = documents.filter((d) => d.score === null);

  if (undisclosedDocs.length === 0) {
    const scoreDesc = disclosedDocs
      .map(
        (d) =>
          `${d.type} (${formatBand(d.lowContribution, d.highContribution)})`,
      )
      .join(', ');
    return `All ${documents.length} documents are disclosed (${scoreDesc}), so the readiness band narrows to ${formatBand(readinessLow, readinessHigh)}.`;
  }

  const lowAnchors =
    disclosedDocs.length > 0
      ? disclosedDocs
          .map(
            (d) =>
              `${d.type} (${formatBand(d.lowContribution, d.highContribution)})`,
          )
          .join(', ')
      : 'no disclosed documents (all treated as 0.0 worst-case)';

  const highPullers = undisclosedDocs
    .map(
      (d) =>
        `undisclosed ${d.type} (${formatBand(d.lowContribution, d.highContribution)}, ceiling from ${d.bestNetworkSource})`,
    )
    .join('; ');

  return `Band ${formatBand(readinessLow, readinessHigh)}: worst-case floor is anchored by ${lowAnchors} and 0.0 defaults; upper ceiling is pulled up by ${highPullers}.`;
}

// Generates up to five supplier-specific procurement questions from missing fields and classical device/API exposures, ordered by how much exposure or uncertainty-weighted exposure the answer moves.
function generateQuestions(
  supplier: SupplierInput,
  documents: ScoredDocument[],
  criticality: number,
  lifetimeFactor: number,
  recordLifetime: number,
  exposure: number,
): GeneratedQuestion[] {
  const candidates: GeneratedQuestion[] = [];
  const totalDocs = Math.max(1, documents.length);
  const difficultyStepMove = criticality * lifetimeFactor * 0.25;

  for (const doc of documents) {
    const docWeight = doc.must_stay_verifiable_years / Math.max(1, recordLifetime);
    if (!doc.signature.disclosed) {
      const move = exposure * (1 / totalDocs) * docWeight * 0.6;
      candidates.push({
        id: `sig-${doc.index}-${doc.type}`,
        category: 'undisclosed-signature',
        prompt: `Which signature algorithm and key size are used for ${doc.type} (${doc.must_stay_verifiable_years}-year retention)?`,
        exposureMove: move,
        arithmetic: `Exposure (${formatScore(exposure)}) × (1 / ${totalDocs} docs) × (${doc.must_stay_verifiable_years}y / ${recordLifetime}y) × 0.60 signature weight = ${formatScore(move, 2)}`,
      });
    }
    if (!doc.transport.disclosed) {
      const move = exposure * (1 / totalDocs) * docWeight * 0.4;
      candidates.push({
        id: `trans-${doc.index}-${doc.type}`,
        category: 'undisclosed-transport',
        prompt: `Which TLS version and key-exchange group does ${doc.type} (${doc.must_stay_verifiable_years}-year retention) travel over?`,
        exposureMove: move,
        arithmetic: `Exposure (${formatScore(exposure)}) × (1 / ${totalDocs} docs) × (${doc.must_stay_verifiable_years}y / ${recordLifetime}y) × 0.40 transport weight = ${formatScore(move, 2)}`,
      });
    }
  }

  if (
    supplier.migration_status === 'none' ||
    supplier.migration_status === 'not-disclosed'
  ) {
    candidates.push({
      id: 'migration-plan',
      category: 'missing-migration',
      prompt:
        'What is your post-quantum migration plan and target completion date for NIST FIPS 203/204/205?',
      exposureMove: difficultyStepMove,
      arithmetic: `Criticality (${formatScore(criticality)}) × Lifetime (${formatScore(lifetimeFactor)}) × 0.25 migration-factor step = ${formatScore(difficultyStepMove, 2)}`,
    });
  }

  const deviceDocs = documents.filter((d) => /device|firmware/i.test(d.type));
  const hasClassicalDeviceDoc = deviceDocs.some(
    (d) =>
      d.signature.disclosed &&
      ((d.signature.score ?? 0) < 1 || (d.transport.score ?? 0) < 1),
  );
  const hasDeviceDataClassClassical =
    deviceDocs.length === 0 &&
    supplier.data_classes.includes('device-identity') &&
    documents.some((d) => d.signature.disclosed && (d.signature.score ?? 0) < 1);

  if (hasClassicalDeviceDoc || hasDeviceDataClassClassical) {
    const devLifetime =
      deviceDocs.length > 0
        ? Math.max(...deviceDocs.map((d) => d.must_stay_verifiable_years))
        : recordLifetime;
    const move =
      difficultyStepMove * (devLifetime / Math.max(1, recordLifetime));
    candidates.push({
      id: 'classical-device-identity',
      category: 'classical-device-identity',
      prompt:
        'How are firmware and device identities signed today, and who holds the root signing keys?',
      exposureMove: move,
      arithmetic: `Criticality (${formatScore(criticality)}) × Lifetime (${formatScore(lifetimeFactor)}) × 0.25 difficulty step × (${devLifetime}y / ${recordLifetime}y) = ${formatScore(move, 2)}`,
    });
  }

  const apiDocs = documents.filter((d) => /partner api/i.test(d.type));
  const hasClassicalApiDoc = apiDocs.some(
    (d) =>
      d.signature.disclosed &&
      ((d.signature.score ?? 0) < 1 || (d.transport.score ?? 0) < 1),
  );
  if (hasClassicalApiDoc) {
    const apiLifetime = Math.max(
      ...apiDocs.map((d) => d.must_stay_verifiable_years),
    );
    const move =
      difficultyStepMove * (apiLifetime / Math.max(1, recordLifetime));
    candidates.push({
      id: 'classical-partner-api',
      category: 'classical-partner-api',
      prompt:
        'When will Partner API endpoints accept ML-DSA signatures or hybrid post-quantum TLS certificates?',
      exposureMove: move,
      arithmetic: `Criticality (${formatScore(criticality)}) × Lifetime (${formatScore(lifetimeFactor)}) × 0.25 difficulty step × (${apiLifetime}y / ${recordLifetime}y) = ${formatScore(move, 2)}`,
    });
  }

  candidates.sort((a, b) => b.exposureMove - a.exposureMove);
  return candidates.slice(0, 5);
}

// Evaluates the entire supplier dataset, computing every document score, readiness band, confidence, criticality, exposure, priority ranking, and explanation from suppliers.json.
export function assessNetwork(dataset: NetworkDataset): AssessedNetwork {
  const assessedYear = parseAssessedYear(dataset.assessed_on);
  const bestByType = computeBestDisclosedByType(dataset.suppliers);
  const supplierById: Record<string, SupplierInput> = {};
  const downstreamMap: Record<string, SupplierInput[]> = {};

  for (const s of dataset.suppliers) {
    supplierById[s.id] = s;
    downstreamMap[s.id] = [];
  }

  for (const s of dataset.suppliers) {
    for (const depId of s.depends_on) {
      if (downstreamMap[depId]) {
        downstreamMap[depId].push(s);
      }
    }
  }

  const rawAssessments: SupplierAssessment[] = dataset.suppliers.map(
    (supplier) => {
      const scoredDocs: ScoredDocument[] = supplier.documents.map(
        (doc, index) => {
          const sig = scoreSignature(doc.signature, doc.disclosed);
          const trans = scoreTransport(
            doc.transport,
            doc.disclosed,
            supplier.migration_status,
          );
          const docScore = scoreDocument(sig.score, trans.score);
          const bestEntry = bestByType[doc.type] ?? {
            score: 10,
            fromSuppliers: [],
            hasDisclosedExample: false,
          };
          const bestNetworkSource = bestEntry.hasDisclosedExample
            ? bestEntry.fromSuppliers.join(', ')
            : 'network fallback (no disclosed example)';

          const hasSig = doc.disclosed && doc.signature.disclosed && sig.score !== null;
          const hasTrans = doc.disclosed && doc.transport.disclosed && trans.score !== null;
          const disclosureFraction =
            hasSig && hasTrans ? 1 : hasSig || hasTrans ? 0.5 : 0;

          let lowContribution = 0;
          let highContribution = bestEntry.score;
          let arithmetic = '';

          if (hasSig && hasTrans && docScore !== null) {
            lowContribution = docScore;
            highContribution = docScore;
            arithmetic = `10 × (0.5 × ${sig.score ?? 0} sig + 0.5 × ${trans.score ?? 0} transport) = ${formatScore(docScore)}`;
          } else if (hasSig || hasTrans) {
            lowContribution = 10 * (0.5 * (sig.score ?? 0) + 0.5 * (trans.score ?? 0));
            highContribution = 10 * (0.5 * (sig.score ?? 1) + 0.5 * (trans.score ?? 1));
            arithmetic = `Partial (${hasSig ? `sig=${sig.score}` : 'sig=undisclosed'}, ${hasTrans ? `trans=${trans.score}` : 'trans=undisclosed'}) → low = ${formatScore(lowContribution)}, high = ${formatScore(highContribution)}`;
          } else {
            arithmetic = `Undisclosed (source: ${doc.source}) → low = 0.0, high = ${formatScore(bestEntry.score)} (${bestNetworkSource})`;
          }

          return {
            index,
            type: doc.type,
            must_stay_verifiable_years: doc.must_stay_verifiable_years,
            disclosed:
              doc.disclosed &&
              (doc.signature.disclosed || doc.transport.disclosed),
            source: doc.source,
            signature: {
              disclosed: doc.disclosed && doc.signature.disclosed,
              algorithm:
                doc.disclosed && doc.signature.disclosed
                  ? (doc.signature.algorithm ?? null)
                  : null,
              score: sig.score,
              reason: sig.reason,
            },
            transport: {
              disclosed: doc.disclosed && doc.transport.disclosed,
              version:
                doc.disclosed && doc.transport.disclosed
                  ? (doc.transport.version ?? null)
                  : null,
              group:
                doc.disclosed && doc.transport.disclosed
                  ? (doc.transport.group ?? null)
                  : null,
              score: trans.score,
              reason: trans.reason,
            },
            score: docScore,
            disclosureFraction,
            lowContribution,
            highContribution,
            docUpgradeNow: 0,
            bestNetworkScore: bestEntry.score,
            bestNetworkSource,
            arithmetic,
          };
        },
      );

      const totalDocuments = scoredDocs.length;
      const disclosedDocs = scoredDocs.filter((d) => d.disclosed);
      const disclosedCount = disclosedDocs.length;

      // Computes readiness low bound as the mean document score with undisclosed records counted as 0.
      const readinessLow =
        totalDocuments > 0
          ? scoredDocs.reduce((acc, d) => acc + d.lowContribution, 0) /
            totalDocuments
          : 0;

      // Computes readiness high bound as the mean document score with undisclosed records taking the network best for that document type.
      const readinessHigh =
        totalDocuments > 0
          ? scoredDocs.reduce((acc, d) => acc + d.highContribution, 0) /
            totalDocuments
          : 0;

      const lowTerms = scoredDocs
        .map((d) => formatScore(d.lowContribution))
        .join(' + ');
      const highTerms = scoredDocs
        .map((d) => formatScore(d.highContribution))
        .join(' + ');
      const readinessArithmetic = `Low: (${lowTerms}) / ${totalDocuments} = ${formatScore(readinessLow)} | High: (${highTerms}) / ${totalDocuments} = ${formatScore(readinessHigh)}`;

      // Computes confidence weighted by document retention years and half-disclosure fraction.
      const totalRetentionWeight = scoredDocs.reduce(
        (acc, d) => acc + Math.max(1, d.must_stay_verifiable_years),
        0,
      );
      const disclosedRetentionWeight = scoredDocs.reduce(
        (acc, d) =>
          acc + Math.max(1, d.must_stay_verifiable_years) * d.disclosureFraction,
        0,
      );
      const confidence =
        totalRetentionWeight > 0
          ? disclosedRetentionWeight / totalRetentionWeight
          : 0;
      const confidenceArithmetic = `weighted disclosed (${formatScore(disclosedRetentionWeight)} / ${formatScore(totalRetentionWeight)} yrs) = ${formatScore(confidence, 2)}`;

      // Computes record lifetime as the longest required verifiability horizon across all documents.
      const recordLifetime =
        totalDocuments > 0
          ? Math.max(...scoredDocs.map((d) => d.must_stay_verifiable_years))
          : 0;

      // Scales record lifetime relative to a 10-year baseline and clamps the multiplier to [1, 3].
      const lifetimeFactor = clamp(recordLifetime / 10, 1, 3);
      const lifetimeList = scoredDocs
        .map((d) => `${d.type} (${d.must_stay_verifiable_years}y)`)
        .join(', ');
      const lifetimeArithmetic = `max(${lifetimeList}) = ${recordLifetime}y → clamp(${recordLifetime} / 10, 1, 3) = ${formatScore(lifetimeFactor)}`;

      const downstreamSuppliers = downstreamMap[supplier.id] ?? [];
      const downstreamTier1Count = downstreamSuppliers.filter(
        (d) => d.tier === 1,
      ).length;
      const upstreamSuppliers = supplier.depends_on
        .map((id) => supplierById[id])
        .filter((s): s is SupplierInput => Boolean(s));

      // Computes criticality from business weight, 1.5 per downstream dependent supplier, and +2 if sole source.
      const criticality =
        supplier.business_weight +
        1.5 * downstreamSuppliers.length +
        (supplier.sole_source ? 2 : 0);
      const downstreamDesc =
        downstreamSuppliers.length > 0
          ? `${downstreamSuppliers.length} (${downstreamSuppliers.map((d) => d.name).join(', ')})`
          : '0';
      const criticalityArithmetic = `business_weight (${supplier.business_weight}) + 1.5 × downstream (${downstreamDesc}) + sole_source (${supplier.sole_source ? 2 : 0}) = ${formatScore(criticality)}`;

      const signsRsaOrEcdsa = scoredDocs.some((d) => {
        if (!d.signature.disclosed || !d.signature.algorithm) return false;
        return scoreSignature(
          { disclosed: true, algorithm: d.signature.algorithm },
          true,
        ).isClassicalRsaOrEcdsa;
      });
      const disclosedTransports = scoredDocs.filter((d) => d.transport.disclosed);
      const classicalTransportOnly =
        disclosedTransports.length > 0 &&
        disclosedTransports.every((d) => (d.transport.score ?? 0) < 1);
      const hasDeviceInScope =
        supplier.data_classes.includes('device-identity') ||
        supplier.documents.some((d) => /device|firmware/i.test(d.type));
      const hasPartnerApiInScope =
        supplier.documents.some((d) => /partner api/i.test(d.type)) ||
        /partner api/i.test(supplier.role);
      const noMigrationStarted =
        supplier.migration_status === 'none' ||
        supplier.migration_status === 'not-disclosed';

      const migrationDifficultyItems: DifficultyFactorItem[] = [
        {
          label: 'Signs with RSA or ECDSA',
          active: signsRsaOrEcdsa,
          reason: signsRsaOrEcdsa
            ? 'At least one disclosed signature uses RSA or ECDSA'
            : 'No disclosed RSA or ECDSA signing on file',
        },
        {
          label: 'Runs classical transport only',
          active: classicalTransportOnly,
          reason: classicalTransportOnly
            ? 'All disclosed transports use classical key exchange (ECDHE or X25519 without ML-KEM hybrid)'
            : disclosedTransports.length === 0
              ? 'No disclosed transport endpoints on file'
              : 'At least one endpoint uses ML-KEM hybrid TLS 1.3',
        },
        {
          label: 'Device or firmware identities in scope',
          active: hasDeviceInScope,
          reason: hasDeviceInScope
            ? 'Device identity records or data class in scope'
            : 'No device or firmware identity scope',
        },
        {
          label: 'Partner API in scope',
          active: hasPartnerApiInScope,
          reason: hasPartnerApiInScope
            ? 'Partner API integration in scope'
            : 'No partner API in scope',
        },
        {
          label: 'Migration not started or not disclosed',
          active: noMigrationStarted,
          reason: noMigrationStarted
            ? `Migration status is "${supplier.migration_status}"`
            : `Migration status is "${supplier.migration_status}"`,
        },
      ];

      const rawDifficulty =
        1 + migrationDifficultyItems.filter((item) => item.active).length;

      // Scores migration difficulty on a 1-to-5 scale from 1 base plus up to 4 active complexity conditions (clamped at 5).
      const migrationDifficulty = Math.min(5, rawDifficulty);

      // Maps migration difficulty [1..5] into a linear exposure multiplier [1.0..2.0].
      const migrationFactor = 1 + (migrationDifficulty - 1) / 4;
      const activeDifficultyLabels = migrationDifficultyItems
        .filter((i) => i.active)
        .map((i) => i.label);
      const migrationArithmetic = `1 base + ${rawDifficulty - 1} active (${activeDifficultyLabels.length > 0 ? activeDifficultyLabels.join(', ') : 'none'})${rawDifficulty > 5 ? ` = ${rawDifficulty}, clamped to 5` : ` = ${migrationDifficulty}`} → 1 + (${migrationDifficulty} − 1) / 4 = ${formatScore(migrationFactor, 2)}`;

      // Multiplies criticality, record lifetime factor, and migration factor to measure total cryptographic risk exposure.
      const exposure = criticality * lifetimeFactor * migrationFactor;
      const exposureArithmetic = `criticality (${formatScore(criticality)}) × lifetime_factor (${formatScore(lifetimeFactor)}) × migration_factor (${formatScore(migrationFactor, 2)}) = ${formatScore(exposure)}`;

      // Weights exposure by confidence and remaining readiness gap (1 - readinessLow / 10) to rank partners needing immediate upgrade action.
      const upgradeNow = exposure * confidence * (1 - readinessLow / 10);
      const upgradeNowArithmetic = `exposure (${formatScore(exposure)}) × weighted_confidence (${formatScore(confidence, 2)}) × (1 − ${formatScore(readinessLow)}/10) = ${formatScore(upgradeNow)}`;

      // Computes per-document Upgrade now contribution weighted by retention horizon and disclosure fraction.
      for (const doc of scoredDocs) {
        const weightShare =
          totalRetentionWeight > 0
            ? Math.max(1, doc.must_stay_verifiable_years) / totalRetentionWeight
            : 0;
        doc.docUpgradeNow =
          exposure *
          weightShare *
          doc.disclosureFraction *
          (1 - doc.lowContribution / 10);
      }

      // Weights exposure by missing-evidence uncertainty (1 - confidence) to rank partners needing immediate discovery questions.
      const askNow = exposure * (1 - confidence);
      const askNowArithmetic = `exposure (${formatScore(exposure)}) × (1 − ${formatScore(confidence, 2)}) = ${formatScore(askNow)}`;

      // Computes the year records signed on assessed_on must stay verifiable without calling Date().
      const verifiableUntilYear = assessedYear + recordLifetime;
      const verifiableUntilArithmetic = `assessed_on year (${assessedYear}) + max record lifetime (${recordLifetime}y) = ${verifiableUntilYear}`;

      const undisclosedDocuments = scoredDocs.filter((d) => !d.disclosed);
      const questions = generateQuestions(
        supplier,
        scoredDocs,
        criticality,
        lifetimeFactor,
        recordLifetime,
        exposure,
      );

      return {
        supplier,
        documents: scoredDocs,
        disclosedCount,
        totalDocuments,
        downstreamSuppliers,
        downstreamTier1Count,
        upstreamSuppliers,
        readinessLow,
        readinessHigh,
        readinessArithmetic,
        readinessSummary: buildReadinessSummary(
          scoredDocs,
          readinessLow,
          readinessHigh,
        ),
        confidence,
        confidenceArithmetic,
        recordLifetime,
        lifetimeFactor,
        lifetimeArithmetic,
        criticality,
        criticalityArithmetic,
        migrationDifficulty,
        migrationDifficultyItems,
        migrationFactor,
        migrationArithmetic,
        exposure,
        exposureArithmetic,
        upgradeNow,
        upgradeNowArithmetic,
        askNow,
        askNowArithmetic,
        verifiableUntilYear,
        verifiableUntilArithmetic,
        readinessRank: 0,
        exposureRank: 0,
        upgradeNowRank: 0,
        askNowRank: 0,
        oneLineReason: buildOneLineReason(
          supplier,
          disclosedCount,
          totalDocuments,
          downstreamTier1Count,
          downstreamSuppliers.length,
          recordLifetime,
          readinessLow,
          readinessHigh,
        ),
        plainSentence: buildPlainSentence(
          supplier,
          scoredDocs,
          disclosedCount,
          downstreamSuppliers,
          downstreamTier1Count,
          recordLifetime,
        ),
        undisclosedDocuments,
        questions,
      };
    },
  );

  // Assign deterministic ranks across all four orderings.
  const byExposure = [...rawAssessments].sort(
    (a, b) =>
      b.exposure - a.exposure ||
      b.criticality - a.criticality ||
      a.supplier.name.localeCompare(b.supplier.name),
  );
  byExposure.forEach((s, idx) => {
    s.exposureRank = idx + 1;
  });

  const byUpgrade = [...rawAssessments].sort(
    (a, b) =>
      b.upgradeNow - a.upgradeNow ||
      b.exposure - a.exposure ||
      a.supplier.name.localeCompare(b.supplier.name),
  );
  byUpgrade.forEach((s, idx) => {
    s.upgradeNowRank = idx + 1;
  });

  const byAsk = [...rawAssessments].sort(
    (a, b) =>
      b.askNow - a.askNow ||
      b.exposure - a.exposure ||
      a.supplier.name.localeCompare(b.supplier.name),
  );
  byAsk.forEach((s, idx) => {
    s.askNowRank = idx + 1;
  });

  // Orders readiness from highest worst-case score to lowest, breaking ties by confidence then high bound.
  const byReadiness = [...rawAssessments].sort(
    (a, b) =>
      b.readinessLow - a.readinessLow ||
      b.confidence - a.confidence ||
      b.readinessHigh - a.readinessHigh ||
      a.exposure - b.exposure,
  );
  byReadiness.forEach((s, idx) => {
    s.readinessRank = idx + 1;
  });

  const byId: Record<string, SupplierAssessment> = {};
  for (const s of rawAssessments) {
    byId[s.supplier.id] = s;
  }

  return {
    assessedOn: dataset.assessed_on,
    assessedYear,
    bestByType,
    suppliers: rawAssessments,
    byId,
  };
}

export interface MoscaRisk {
  breachYear: number;
  migrationYears: number;
  migrationFinishYear: number;
  quantumHorizonYear: number;
  migrationCollides: boolean;
  retentionCollides: boolean;
  atRiskBeforeHorizon: boolean;
  arithmetic: string;
}

// Evaluates Mosca's Theorem per supplier against a user-selected quantum arrival horizon year.
export function assessMoscaRisk(
  assessment: SupplierAssessment,
  assessedYear: number,
  quantumHorizonYear: number,
): MoscaRisk {
  const breachYear = assessedYear + assessment.recordLifetime;
  const migrationYears = assessment.migrationDifficulty;
  const migrationFinishYear = assessedYear + migrationYears;
  const migrationCollides = migrationFinishYear >= quantumHorizonYear;
  const retentionCollides =
    breachYear >= quantumHorizonYear && assessment.readinessLow < 10;
  const atRiskBeforeHorizon = migrationCollides || retentionCollides;

  const arithmetic = `Migration (${assessedYear} + ${migrationYears}y = ${migrationFinishYear}) vs. Horizon ${quantumHorizonYear}; Retention (${assessedYear} + ${assessment.recordLifetime}y = ${breachYear}) with readiness low ${formatScore(assessment.readinessLow)}/10`;

  return {
    breachYear,
    migrationYears,
    migrationFinishYear,
    quantumHorizonYear,
    migrationCollides,
    retentionCollides,
    atRiskBeforeHorizon,
    arithmetic,
  };
}

export interface MigrationBudgetItem {
  supplierId: string;
  supplierName: string;
  difficultyCost: number;
  exposureGain: number;
  efficiency: number;
  currentBand: string;
}

export interface MigrationBudgetPlan {
  budget: number;
  usedBudget: number;
  totalExposureGain: number;
  totalNetworkExposure: number;
  selected: MigrationBudgetItem[];
}

// Pilot calibration solver: selects the subset of partners maximizing exposure reduction within an integer migration-difficulty budget.
export function planMigrationBudget(
  network: AssessedNetwork,
  rawBudget: number,
): MigrationBudgetPlan {
  const budget = Math.max(0, Math.min(40, Math.floor(rawBudget)));
  const totalNetworkExposure = network.suppliers.reduce(
    (sum, s) => sum + s.exposure,
    0,
  );
  const candidates: MigrationBudgetItem[] = network.suppliers
    .filter((s) => s.readinessLow < 10)
    .map((s) => {
      const difficultyCost = Math.max(1, Math.round(s.migrationDifficulty));
      const exposureGain = s.exposure * (1 - s.readinessLow / 10);
      return {
        supplierId: s.supplier.id,
        supplierName: s.supplier.name,
        difficultyCost,
        exposureGain,
        efficiency: exposureGain / difficultyCost,
        currentBand: formatBand(s.readinessLow, s.readinessHigh),
      };
    });

  if (budget === 0 || candidates.length === 0) {
    return {
      budget,
      usedBudget: 0,
      totalExposureGain: 0,
      totalNetworkExposure,
      selected: [],
    };
  }

  const n = candidates.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () =>
    new Array(budget + 1).fill(0),
  );

  for (let i = 1; i <= n; i++) {
    const item = candidates[i - 1];
    for (let w = 0; w <= budget; w++) {
      dp[i][w] = dp[i - 1][w];
      if (item.difficultyCost <= w) {
        const take =
          dp[i - 1][w - item.difficultyCost] + item.exposureGain;
        if (take > dp[i][w]) {
          dp[i][w] = take;
        }
      }
    }
  }

  const selected: MigrationBudgetItem[] = [];
  let rem = budget;
  for (let i = n; i >= 1; i--) {
    if (dp[i][rem] > dp[i - 1][rem] + 1e-9) {
      const item = candidates[i - 1];
      selected.push(item);
      rem -= item.difficultyCost;
    }
  }
  selected.sort((a, b) => b.exposureGain - a.exposureGain);

  const usedBudget = selected.reduce((sum, s) => sum + s.difficultyCost, 0);
  const totalExposureGain = selected.reduce(
    (sum, s) => sum + s.exposureGain,
    0,
  );

  return {
    budget,
    usedBudget,
    totalExposureGain,
    totalNetworkExposure,
    selected,
  };
}
