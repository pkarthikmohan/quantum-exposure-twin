import { useEffect, useRef, useState } from 'react';
import type {
  AssessedNetwork,
  DocumentInput,
  NetworkDataset,
  SignatureInput,
  SupplierAssessment,
  TransportInput,
} from '../score';
import { assessMoscaRisk, formatBand, formatScore } from '../score';
import { ExpandableScore } from './ExpandableScore';
import { ReadinessBar } from './ReadinessBar';

export type SignatureChoice =
  | 'ML-DSA'
  | 'SLH-DSA'
  | 'Hybrid'
  | 'ECDSA/RSA'
  | 'Undisclosed';

export type TransportChoice =
  | 'TLS 1.3 + ML-KEM hybrid'
  | 'TLS 1.3 classical'
  | 'Other classical'
  | 'Undisclosed';

export interface DocWhatIfOverride {
  signature?: SignatureChoice;
  transport?: TransportChoice;
}

export type WhatIfOverrides = Record<string, Record<number, DocWhatIfOverride>>;

export const SIGNATURE_OPTIONS: SignatureChoice[] = [
  'ML-DSA',
  'SLH-DSA',
  'Hybrid',
  'ECDSA/RSA',
  'Undisclosed',
];

export const TRANSPORT_OPTIONS: TransportChoice[] = [
  'TLS 1.3 + ML-KEM hybrid',
  'TLS 1.3 classical',
  'Other classical',
  'Undisclosed',
];

export function getDocumentChoices(doc: {
  disclosed: boolean;
  signature: { disclosed: boolean; algorithm?: string | null };
  transport: {
    disclosed: boolean;
    version?: string | null;
    group?: string | null;
  };
}): { signature: SignatureChoice; transport: TransportChoice } {
  let signature: SignatureChoice = 'Undisclosed';
  if (doc.disclosed && doc.signature.disclosed && doc.signature.algorithm) {
    const upper = doc.signature.algorithm.toUpperCase();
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
      signature = 'Hybrid';
    } else if (upper.includes('ML-DSA') || upper.includes('FIPS 204')) {
      signature = 'ML-DSA';
    } else if (upper.includes('SLH-DSA') || upper.includes('FIPS 205')) {
      signature = 'SLH-DSA';
    } else {
      signature = 'ECDSA/RSA';
    }
  }

  let transport: TransportChoice = 'Undisclosed';
  if (doc.disclosed && doc.transport.disclosed && doc.transport.version) {
    const upperVer = doc.transport.version.toUpperCase();
    const upperGrp = (doc.transport.group ?? '').toUpperCase();
    const isTls13 = upperVer.includes('1.3');
    const isMlKem =
      upperGrp.includes('ML-KEM') ||
      upperGrp.includes('MLKEM') ||
      upperGrp.includes('FIPS 203');
    if (isTls13 && isMlKem) {
      transport = 'TLS 1.3 + ML-KEM hybrid';
    } else if (isTls13) {
      transport = 'TLS 1.3 classical';
    } else {
      transport = 'Other classical';
    }
  }

  return { signature, transport };
}

function signatureChoiceToInput(
  choice: SignatureChoice,
  original: SignatureInput,
  originalChoice: SignatureChoice,
): SignatureInput {
  if (choice === originalChoice) {
    return { ...original };
  }
  switch (choice) {
    case 'ML-DSA':
      return { disclosed: true, algorithm: 'ML-DSA-65' };
    case 'SLH-DSA':
      return { disclosed: true, algorithm: 'SLH-DSA-128f' };
    case 'Hybrid':
      return { disclosed: true, algorithm: 'ML-DSA-65 + ECDSA (hybrid)' };
    case 'ECDSA/RSA':
      return { disclosed: true, algorithm: 'RSA-2048' };
    case 'Undisclosed':
      return { disclosed: false };
  }
}

function transportChoiceToInput(
  choice: TransportChoice,
  original: TransportInput,
  originalChoice: TransportChoice,
): TransportInput {
  if (choice === originalChoice) {
    return { ...original };
  }
  switch (choice) {
    case 'TLS 1.3 + ML-KEM hybrid':
      return { disclosed: true, version: 'TLS 1.3', group: 'ML-KEM hybrid' };
    case 'TLS 1.3 classical':
      return { disclosed: true, version: 'TLS 1.3', group: 'X25519' };
    case 'Other classical':
      return { disclosed: true, version: 'TLS 1.2', group: 'ECDHE-P256' };
    case 'Undisclosed':
      return { disclosed: false };
  }
}

export function applyWhatIfOverrides(
  dataset: NetworkDataset,
  overrides: WhatIfOverrides,
): NetworkDataset {
  return {
    assessed_on: dataset.assessed_on,
    suppliers: dataset.suppliers.map((supplier) => {
      const supplierOverrides = overrides[supplier.id];
      const copiedDocs: DocumentInput[] = supplier.documents.map((doc, idx) => {
        const docOverride = supplierOverrides?.[idx];
        if (!docOverride) {
          return {
            ...doc,
            signature: { ...doc.signature },
            transport: { ...doc.transport },
          };
        }

        const baseChoices = getDocumentChoices(doc);
        const sigChoice = docOverride.signature ?? baseChoices.signature;
        const transChoice = docOverride.transport ?? baseChoices.transport;

        const nextSig = signatureChoiceToInput(
          sigChoice,
          doc.signature,
          baseChoices.signature,
        );
        const nextTrans = transportChoiceToInput(
          transChoice,
          doc.transport,
          baseChoices.transport,
        );
        const anyDisclosed = nextSig.disclosed || nextTrans.disclosed;

        return {
          ...doc,
          signature: nextSig,
          transport: nextTrans,
          disclosed: anyDisclosed,
          source: anyDisclosed
            ? doc.source === 'none'
              ? 'supplier questionnaire'
              : doc.source
            : 'none',
        };
      });

      return {
        ...supplier,
        data_classes: [...supplier.data_classes],
        depends_on: [...supplier.depends_on],
        documents: copiedDocs,
      };
    }),
  };
}

interface SupplierDetailProps {
  assessment: SupplierAssessment | null;
  baselineAssessment: SupplierAssessment | null;
  network: AssessedNetwork;
  quantumHorizonYear: number;
  isWhatIfActive: boolean;
  onChangeWhatIf: (
    supplierId: string,
    docIndex: number,
    patch: { signature?: SignatureChoice; transport?: TransportChoice },
  ) => void;
  onResetWhatIf: () => void;
  onSelect: (id: string) => void;
  onClear: () => void;
  authToken?: string | null;
}

export function buildAuditEmail(
  assessment: SupplierAssessment,
  network: AssessedNetwork,
): string {
  const { supplier } = assessment;
  const flaggedDocs = assessment.documents.filter(
    (doc) =>
      !doc.disclosed ||
      (doc.signature.score ?? 0) < 1 ||
      (doc.transport.score ?? 0) < 1,
  );

  const flaggedLines =
    flaggedDocs.length > 0
      ? flaggedDocs.map((doc) => {
          const statusDesc = !doc.disclosed
            ? 'undisclosed signature and transport'
            : [
                doc.signature.disclosed
                  ? `signature: ${doc.signature.algorithm}`
                  : 'signature: undisclosed',
                doc.transport.disclosed
                  ? `transport: ${doc.transport.version} (${doc.transport.group})`
                  : 'transport: undisclosed',
              ].join(', ');
          return `- ${doc.type} (${doc.must_stay_verifiable_years}-year retention): ${statusDesc}`;
        })
      : [
          '- All currently disclosed documents use NIST FIPS 203/204/205 algorithms; sending for annual compliance attestation.',
        ];

  const questionLines =
    assessment.questions.length > 0
      ? assessment.questions.map(
          (q, idx) =>
            `${idx + 1}. [Exposure Impact +${formatScore(q.exposureMove, 2)}] ${q.prompt}`,
        )
      : [
          '1. Please confirm your target validation schedule for ongoing NIST FIPS 203/204/205 compliance.',
        ];

  return [
    'Subject: Action Required: Post-Quantum Cryptography (NIST FIPS 203/204/205) Supply-Chain Review',
    '',
    `Dear ${supplier.name} Security Team,`,
    '',
    `As part of our supply-chain post-quantum readiness review (assessed ${network.assessedOn}), your records carry a maximum ${assessment.recordLifetime}-year retention requirement (verifiable until ${assessment.verifiableUntilYear}) and include undisclosed or classical cryptographic dependencies:`,
    '',
    ...flaggedLines,
    '',
    `Under the NIST IR 8547 (2030/2035) transition timeline—deprecating RSA, ECDSA, and classical ECDH/X25519 key exchange in 2030 and disallowing them after 2035—records requiring verification past ${assessment.verifiableUntilYear} face Harvest-Now-Decrypt-Later and signature-forgery exposure unless migrated.`,
    '',
    'Please provide documented responses to the priority items below (ranked by Exposure Impact):',
    '',
    ...questionLines,
    '',
    'Thank you,',
    'Supply-Chain Security & Procurement Review Team',
  ].join('\n');
}

async function copyTextToClipboard(text: string): Promise<void> {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall through to execCommand copy fallback when clipboard permission is unavailable.
    }
  }

  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.left = '-9999px';
  document.body.appendChild(textarea);
  textarea.select();
  document.execCommand('copy');
  document.body.removeChild(textarea);
}

export function SupplierDetail({
  assessment,
  baselineAssessment,
  network,
  quantumHorizonYear,
  isWhatIfActive,
  onChangeWhatIf,
  onResetWhatIf,
  onSelect,
  onClear,
  authToken,
}: SupplierDetailProps) {
  const [copied, setCopied] = useState(false);
  const [activeTab, setActiveTab] = useState<'overview' | 'math' | 'whatif'>('overview');
  const [creatingLink, setCreatingLink] = useState(false);
  const [generatedLink, setGeneratedLink] = useState<{
    url: string;
    expiresAt: string;
  } | null>(null);
  const [linkError, setLinkError] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const activeSupplierId = assessment?.supplier.id ?? null;

  useEffect(() => {
    setCopied(false);
    setGeneratedLink(null);
    setLinkError(null);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  }, [activeSupplierId]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);
  if (!assessment) {
    return (
      <section
        className="card detail-card detail-card--empty"
        aria-label="Supplier assessment detail"
      >
        <h2 className="section-heading">Partner Assessment Detail</h2>
        <p className="detail-empty__lead">
          Select a supplier from the risk register on the left or click any node in the network map above to inspect its cryptographic readiness, evidence gaps, and downstream blast radius.
        </p>
        <div className="detail-empty__guide">
          <div className="guide-item">
            <strong>Readiness is always a range [low–high]</strong>
            <p>
              Undisclosed documents count as 0.0 on the low end and take the best disclosed network score of the same document type on the high end.
            </p>
          </div>
          <div className="guide-item">
            <strong>Upgrade now vs. Go ask now</strong>
            <p>
              Confirmed exposure drives immediate upgrade demands; uncertainty-weighted exposure surfaces high-impact partners you need to question first.
            </p>
          </div>
          <div className="guide-item">
            <strong>Every number opens to its math</strong>
            <p>
              Click any score pill in the register or detail view to inspect the exact documents, signals, and arithmetic behind it.
            </p>
          </div>
        </div>
      </section>
    );
  }

  const { supplier } = assessment;
  const mosca = assessMoscaRisk(
    assessment,
    network.assessedYear,
    quantumHorizonYear,
  );

  function handleCopyAuditEmail() {
    if (!assessment) return;
    const emailText = buildAuditEmail(assessment, network);
    void copyTextToClipboard(emailText).then(() => {
      setCopied(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopied(false);
        copyTimerRef.current = null;
      }, 2000);
    });
  }

  const hasClassicalDoc = assessment.documents.some(
    (d) => d.disclosed && ((d.signature.score ?? 0) < 1 || (d.transport.score ?? 0) < 1),
  );
  const allPqcDisclosed =
    assessment.undisclosedDocuments.length === 0 && !hasClassicalDoc;

  return (
    <section
      className="card detail-card"
      aria-label={`Assessment detail for ${supplier.name}`}
    >
      <div className="detail-header">
        <div>
          <h2 className="detail-header__title">{supplier.name}</h2>
          <div className="detail-header__meta">
            <span>Tier {supplier.tier}</span>
            <span aria-hidden="true">·</span>
            <span>{supplier.role}</span>
            <span aria-hidden="true">·</span>
            <span>Migration: {supplier.migration_status}</span>
            {supplier.sole_source && (
              <>
                <span aria-hidden="true">·</span>
                <span className="sole-badge">Sole source</span>
              </>
            )}
          </div>
        </div>
        <button
          type="button"
          className="clear-btn"
          onClick={onClear}
        >
          Clear
        </button>
      </div>

      {/* Headline 4-KPI summary strip */}
      <div className="detail-kpi-strip">
        <div
          className={`kpi-tile kpi-tile--${assessment.upgradeNow >= 20 ? 'high' : assessment.upgradeNow >= 8 ? 'medium' : 'low'}`}
        >
          <span className="kpi-tile__label">Upgrade now</span>
          <div className="kpi-tile__main">
            <strong className="kpi-tile__value">{formatScore(assessment.upgradeNow)}</strong>
            <span className="kpi-tile__sub">#{assessment.upgradeNowRank}</span>
          </div>
        </div>

        <div
          className={`kpi-tile kpi-tile--${assessment.askNow >= 3 ? 'medium' : 'low'}`}
        >
          <span className="kpi-tile__label">Go ask now</span>
          <div className="kpi-tile__main">
            <strong className="kpi-tile__value">{formatScore(assessment.askNow)}</strong>
            <span className="kpi-tile__sub">#{assessment.askNowRank}</span>
          </div>
        </div>

        <div className="kpi-tile">
          <span className="kpi-tile__label">Readiness band</span>
          <div className="kpi-tile__main">
            <strong className="kpi-tile__value">
              {formatBand(assessment.readinessLow, assessment.readinessHigh)}
            </strong>
            <span className="kpi-tile__sub">/ 10</span>
          </div>
          <div className="kpi-tile__bar">
            <ReadinessBar
              low={assessment.readinessLow}
              high={assessment.readinessHigh}
            />
          </div>
        </div>

        <div className="kpi-tile">
          <span className="kpi-tile__label">Confidence</span>
          <div className="kpi-tile__main">
            <strong className="kpi-tile__value">
              {assessment.disclosedCount}/{assessment.totalDocuments}
            </strong>
            <span className="kpi-tile__sub">docs ({formatScore(assessment.confidence, 2)})</span>
          </div>
        </div>
      </div>

      {/* Section tabs */}
      <div className="detail-tabs" role="tablist" aria-label="Supplier inspection views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'overview'}
          className={`detail-tab${activeTab === 'overview' ? ' detail-tab--active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          Overview &amp; Actions
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'math'}
          className={`detail-tab${activeTab === 'math' ? ' detail-tab--active' : ''}`}
          onClick={() => setActiveTab('math')}
        >
          Documents &amp; Math ({assessment.totalDocuments})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'whatif'}
          className={`detail-tab${activeTab === 'whatif' ? ' detail-tab--active' : ''}`}
          onClick={() => setActiveTab('whatif')}
        >
          What-if{isWhatIfActive ? ' · Active' : ''}
        </button>
      </div>

      {activeTab === 'overview' && (
        <div className="detail-tab-panel">
          <div className="detail-section detail-section--first">
            <h3 className="detail-section__title">Procurement summary</h3>
            <p className="plain-sentence">{assessment.plainSentence}</p>
          </div>

          <div className="detail-section">
            <h3 className="detail-section__title">What we don&apos;t know</h3>
            {assessment.undisclosedDocuments.length === 0 &&
            supplier.migration_status !== 'not-disclosed' ? (
              <p className="detail-muted">
                All documents on file have disclosed signature and transport details ({assessment.disclosedCount} of {assessment.totalDocuments}).
              </p>
            ) : (
              <ul className="gap-list">
                {assessment.undisclosedDocuments.map((doc) => (
                  <li key={`gap-${doc.type}-${doc.index}`} className="gap-list__item">
                    <strong>{doc.type}</strong> — undisclosed signature &amp; transport (source: <code>{doc.source}</code>); must stay verifiable{' '}
                    <strong>{doc.must_stay_verifiable_years} years</strong>.
                  </li>
                ))}
                {supplier.migration_status === 'not-disclosed' && (
                  <li className="gap-list__item">
                    <strong>Migration timeline</strong> — post-quantum migration status is <code>not-disclosed</code>.
                  </li>
                )}
              </ul>
            )}
          </div>

          <div className="detail-section">
            <div className="detail-section__head-row">
              <h3 className="detail-section__title">Ask them this next</h3>
              <div className="list-card__actions">
                <button
                  type="button"
                  className="copy-email-btn"
                  disabled={creatingLink}
                  onClick={async () => {
                    setCreatingLink(true);
                    setLinkError(null);
                    try {
                      const headers: Record<string, string> = {
                        'Content-Type': 'application/json',
                      };
                      if (authToken) headers.Authorization = `Bearer ${authToken}`;
                      const res = await fetch('/api/questionnaires', {
                        method: 'POST',
                        headers,
                        body: JSON.stringify({
                          supplierId: supplier.id,
                          supplierName: supplier.name,
                          supplier,
                          expiresInDays: 7,
                        }),
                      });
                      const data = (await res.json()) as {
                        link?: { url: string; expiresAt: string };
                        error?: string;
                      };
                      if (!res.ok || !data.link) {
                        throw new Error(data.error ?? `HTTP ${res.status}`);
                      }
                      const fullUrl =
                        typeof window !== 'undefined'
                          ? `${window.location.origin}${data.link.url}`
                          : data.link.url;
                      setGeneratedLink({
                        url: fullUrl,
                        expiresAt: data.link.expiresAt,
                      });
                      await copyTextToClipboard(fullUrl);
                    } catch (err) {
                      setLinkError(
                        err instanceof Error ? err.message : 'Unable to create link.',
                      );
                    } finally {
                      setCreatingLink(false);
                    }
                  }}
                >
                  {creatingLink ? 'Creating…' : 'Create supplier link (7d)'}
                </button>
                <button
                  type="button"
                  className={`copy-email-btn${copied ? ' copy-email-btn--copied' : ''}`}
                  onClick={handleCopyAuditEmail}
                >
                  {copied ? 'Copied!' : 'Copy audit email'}
                </button>
              </div>
            </div>
            {linkError && (
              <div className="import-modal__error" role="alert" style={{ marginBottom: 10 }}>
                {linkError}
              </div>
            )}
            {generatedLink && (
              <div className="v2-db-status" role="status" style={{ marginBottom: 10 }}>
                Single-supplier link copied:{' '}
                <a href={generatedLink.url} target="_blank" rel="noreferrer">
                  {generatedLink.url}
                </a>{' '}
                (expires {generatedLink.expiresAt.slice(0, 10)})
              </div>
            )}
            {assessment.questions.length === 0 ? (
              <p className="detail-muted">
                No immediate discovery or classical-migration questions triggered by current records.
              </p>
            ) : (
              <ol className="question-list">
                {assessment.questions.map((q) => (
                  <li key={q.id} className="question-list__item">
                    <div className="question-list__prompt">{q.prompt}</div>
                    <ExpandableScore
                      label="Exposure impact"
                      value={formatScore(q.exposureMove, 2)}
                      arithmetic={q.arithmetic}
                      compact
                    />
                  </li>
                ))}
              </ol>
            )}
          </div>

          <div className="detail-section">
            <h3 className="detail-section__title">If nothing changes</h3>
            <div className="nothing-changes-box">
              <div className="nothing-changes-box__top">
                <p className="nothing-changes-box__text">
                  {allPqcDisclosed ? (
                    <>
                      All disclosed records signed on <code>{network.assessedOn}</code> use post-quantum standards and must remain verifiable through{' '}
                      <strong>{assessment.verifiableUntilYear}</strong> ({assessment.recordLifetime} years).
                    </>
                  ) : (
                    <>
                      Records signed on <code>{network.assessedOn}</code> must stay verifiable until{' '}
                      <strong>{assessment.verifiableUntilYear}</strong> ({assessment.recordLifetime} years). Without post-quantum migration, classical or unverified signatures remain exposed across that retention window.
                    </>
                  )}
                </p>
                <ExpandableScore
                  label="Verifiable until"
                  value={String(assessment.verifiableUntilYear)}
                  arithmetic={assessment.verifiableUntilArithmetic}
                  compact
                />
              </div>
              <div className="mosca-status-row">
                {mosca.atRiskBeforeHorizon ? (
                  <span className="mosca-tag">
                    Exposed past {quantumHorizonYear}
                  </span>
                ) : (
                  <span className="mosca-clear-tag">
                    Within {quantumHorizonYear} horizon
                  </span>
                )}
                <span className="mosca-note">{mosca.arithmetic}</span>
              </div>
              <div className="data-classes-row">
                <span className="data-classes-row__label">Data classes:</span>
                {supplier.data_classes.map((dc) => (
                  <span key={dc} className="data-class-tag">
                    {dc}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="detail-section">
            <h3 className="detail-section__title">Who is affected</h3>
            {assessment.downstreamSuppliers.length > 0 ? (
              <div className="affected-block">
                <p className="affected-block__lead">
                  <strong>{assessment.downstreamSuppliers.length} downstream partner{assessment.downstreamSuppliers.length === 1 ? '' : 's'}</strong> depend on {supplier.name}. Rotating or upgrading signing keys here requires re-verification across these flows:
                </p>
                <ul className="affected-list">
                  {assessment.downstreamSuppliers.map((dep) => {
                    const depAssess = network.byId[dep.id];
                    const flowSummary = dep.documents
                      .map((d) => `${d.type} (${d.must_stay_verifiable_years}y)`)
                      .join(', ');
                    return (
                      <li key={dep.id} className="affected-list__item">
                        <div className="affected-list__head">
                          <button
                            type="button"
                            className="partner-link-btn"
                            onClick={() => onSelect(dep.id)}
                          >
                            {dep.name}
                          </button>
                          <span className="tier-badge">Tier {dep.tier}</span>
                          {depAssess && (
                            <span className="affected-list__band">
                              Band {formatBand(depAssess.readinessLow, depAssess.readinessHigh)}
                            </span>
                          )}
                        </div>
                        <div className="affected-list__flows">
                          Flows: {flowSummary} · Data classes: {dep.data_classes.join(', ')}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ) : (
              <p className="detail-muted">
                No downstream suppliers list {supplier.name} in their dependency chain (0 downstream partners affected).
              </p>
            )}

            {assessment.upstreamSuppliers.length > 0 && (
              <div className="upstream-note">
                <span>Depends upstream on: </span>
                {assessment.upstreamSuppliers.map((up, i) => (
                  <span key={up.id}>
                    {i > 0 && ', '}
                    <button
                      type="button"
                      className="partner-link-btn"
                      onClick={() => onSelect(up.id)}
                    >
                      {up.name}
                    </button>
                  </span>
                ))}
                <span>
                  {' '}
                  — any key or certificate change at {assessment.upstreamSuppliers.map((u) => u.name).join(', ')} requires re-verifying {supplier.name}&apos;s flows ({assessment.documents.map((d) => `${d.type} ${d.must_stay_verifiable_years}y`).join(', ')}).
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'math' && (
        <div className="detail-tab-panel">
          <div className="detail-section detail-section--first">
            <h3 className="detail-section__title">Scorecard arithmetic</h3>
            <div className="detail-metrics-grid">
              <ExpandableScore
                label="Upgrade now"
                value={formatScore(assessment.upgradeNow)}
                arithmetic={assessment.upgradeNowArithmetic}
                details={[`Rank #${assessment.upgradeNowRank} of ${network.suppliers.length} on Upgrade now`]}
                tone={assessment.upgradeNow >= 20 ? 'high' : assessment.upgradeNow >= 8 ? 'medium' : 'low'}
              />
              <ExpandableScore
                label="Go ask now"
                value={formatScore(assessment.askNow)}
                arithmetic={assessment.askNowArithmetic}
                details={[`Rank #${assessment.askNowRank} of ${network.suppliers.length} on Go ask now`]}
                tone={assessment.askNow >= 3 ? 'medium' : 'low'}
              />
              <ExpandableScore
                label="Exposure"
                value={formatScore(assessment.exposure)}
                arithmetic={assessment.exposureArithmetic}
                details={[`Rank #${assessment.exposureRank} of ${network.suppliers.length} on Exposure`]}
                tone={assessment.exposure >= 20 ? 'high' : assessment.exposure >= 10 ? 'medium' : 'low'}
              />
              <ExpandableScore
                label="Criticality"
                value={formatScore(assessment.criticality)}
                arithmetic={assessment.criticalityArithmetic}
              />
              <ExpandableScore
                label="Confidence"
                value={`${assessment.disclosedCount} of ${assessment.totalDocuments} docs (${formatScore(assessment.confidence, 2)})`}
                arithmetic={assessment.confidenceArithmetic}
              />
              <ExpandableScore
                label="Lifetime factor"
                value={`${formatScore(assessment.lifetimeFactor)}× (${assessment.recordLifetime}y)`}
                arithmetic={assessment.lifetimeArithmetic}
              />
              <ExpandableScore
                label="Migration difficulty"
                value={`${assessment.migrationDifficulty}/5 (${formatScore(assessment.migrationFactor, 2)}×)`}
                arithmetic={assessment.migrationArithmetic}
                details={assessment.migrationDifficultyItems.map(
                  (i) => `${i.active ? '[+1]' : '[+0]'} ${i.label}: ${i.reason}`,
                )}
              />
            </div>
          </div>

          <div className="detail-section">
            <div className="detail-section__head-row">
              <h3 className="detail-section__title">
                Readiness band &amp; document signals
              </h3>
              <ExpandableScore
                label="Readiness rank"
                value={`#${assessment.readinessRank} of ${network.suppliers.length} (${formatBand(assessment.readinessLow, assessment.readinessHigh)})`}
                arithmetic={assessment.readinessArithmetic}
                compact
              />
            </div>

            <div className="readiness-panel">
              <div className="readiness-panel__bar-row">
                <div className="readiness-panel__bar">
                  <ReadinessBar
                    low={assessment.readinessLow}
                    high={assessment.readinessHigh}
                    showTicks
                  />
                </div>
                <div className="readiness-panel__range">
                  {formatBand(assessment.readinessLow, assessment.readinessHigh)}
                  <span className="readiness-panel__scale"> / 10</span>
                </div>
              </div>

              <p className="readiness-panel__summary">{assessment.readinessSummary}</p>
              <div className="readiness-panel__formula">
                {assessment.readinessArithmetic}
              </div>

              <div className="doc-table-wrap">
                <table className="doc-table">
                  <thead>
                    <tr>
                      <th>Document</th>
                      <th>Retention</th>
                      <th>Signature signal</th>
                      <th>Transport signal</th>
                      <th>Band contribution</th>
                      <th>Doc Upgrade now</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assessment.documents.map((doc) => (
                      <tr key={`${doc.type}-${doc.index}`}>
                        <td>
                          <div className="doc-table__type">{doc.type}</div>
                          <div className="doc-table__source">
                            Source: {doc.source}
                          </div>
                        </td>
                        <td>{doc.must_stay_verifiable_years} yrs</td>
                        <td>
                          {doc.signature.disclosed ? (
                            <div>
                              <div>{doc.signature.algorithm}</div>
                              <div className="doc-table__sig-score">
                                Signal: {doc.signature.score}
                              </div>
                            </div>
                          ) : (
                            <span className="undisclosed-tag">Undisclosed</span>
                          )}
                        </td>
                        <td>
                          {doc.transport.disclosed ? (
                            <div>
                              <div>
                                {doc.transport.version} ({doc.transport.group})
                              </div>
                              <div className="doc-table__sig-score">
                                Signal: {doc.transport.score}
                              </div>
                            </div>
                          ) : (
                            <span className="undisclosed-tag">Undisclosed</span>
                          )}
                        </td>
                        <td>
                          <ExpandableScore
                            label={doc.disclosed ? 'Disclosed' : 'Range'}
                            value={formatBand(doc.lowContribution, doc.highContribution)}
                            arithmetic={doc.arithmetic}
                            details={[
                              doc.signature.reason,
                              doc.transport.reason,
                            ]}
                            compact
                          />
                        </td>
                        <td>
                          <span className="doc-table__sig-score">
                            <strong>{formatScore(doc.docUpgradeNow)}</strong>
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'whatif' && (
        <div className="detail-tab-panel">
          <div className="detail-section detail-section--first whatif-panel" aria-label="What-if simulation panel">
            <div className="detail-section__head-row">
              <div>
                <h3 className="detail-section__title">What-if scenario</h3>
                <p className="whatif-panel__sub">
                  Test how disclosing or upgrading {supplier.name}&apos;s documents shifts bands, confidence, and network rankings in memory.
                </p>
              </div>
              <button
                type="button"
                className="whatif-reset-btn"
                disabled={!isWhatIfActive}
                onClick={onResetWhatIf}
              >
                Reset
              </button>
            </div>

            {baselineAssessment && (
              <div className="whatif-delta-line" aria-live="polite">
                <span className="whatif-delta-item">
                  <strong>Readiness band:</strong>{' '}
                  <code>{formatBand(baselineAssessment.readinessLow, baselineAssessment.readinessHigh)}</code>
                  {' → '}
                  <code>{formatBand(assessment.readinessLow, assessment.readinessHigh)}</code>
                </span>
                <span className="whatif-delta-item">
                  <strong>Confidence:</strong>{' '}
                  <code>{baselineAssessment.disclosedCount}/{baselineAssessment.totalDocuments}</code>
                  {' → '}
                  <code>{assessment.disclosedCount}/{assessment.totalDocuments}</code>
                </span>
                <span className="whatif-delta-item">
                  <strong>Upgrade now rank:</strong>{' '}
                  <code>#{baselineAssessment.upgradeNowRank}</code>
                  {' → '}
                  <code>#{assessment.upgradeNowRank}</code>
                </span>
                <span className="whatif-delta-item">
                  <strong>Go ask now rank:</strong>{' '}
                  <code>#{baselineAssessment.askNowRank}</code>
                  {' → '}
                  <code>#{assessment.askNowRank}</code>
                </span>
              </div>
            )}

            <div className="whatif-docs">
              {assessment.documents.map((doc) => {
                const choices = getDocumentChoices(doc);
                const sigSelectId = `whatif-sig-${supplier.id}-${doc.index}`;
                const transSelectId = `whatif-trans-${supplier.id}-${doc.index}`;
                return (
                  <div key={`whatif-${doc.type}-${doc.index}`} className="whatif-doc-row">
                    <div className="whatif-doc-row__meta">
                      <strong>{doc.type}</strong>
                      <span className="whatif-doc-row__years">
                        {doc.must_stay_verifiable_years} yrs
                      </span>
                    </div>
                    <div className="whatif-doc-row__controls">
                      <label className="whatif-field" htmlFor={sigSelectId}>
                        <span>Signature</span>
                        <select
                          id={sigSelectId}
                          className="whatif-select"
                          value={choices.signature}
                          onChange={(e) =>
                            onChangeWhatIf(supplier.id, doc.index, {
                              signature: e.target.value as SignatureChoice,
                            })
                          }
                        >
                          {SIGNATURE_OPTIONS.map((opt) => (
                            <option key={opt} value={opt}>
                              {opt}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="whatif-field" htmlFor={transSelectId}>
                        <span>Transport</span>
                        <select
                          id={transSelectId}
                          className="whatif-select"
                          value={choices.transport}
                          onChange={(e) =>
                            onChangeWhatIf(supplier.id, doc.index, {
                              transport: e.target.value as TransportChoice,
                            })
                          }
                        >
                          {TRANSPORT_OPTIONS.map((opt) => (
                            <option key={opt} value={opt}>
                              {opt}
                            </option>
                          ))}
                        </select>
                      </label>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
