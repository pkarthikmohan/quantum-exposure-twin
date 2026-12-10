import type { AssessedNetwork, SupplierAssessment } from '../score';
import { formatBand, formatScore } from '../score';
import { ExpandableScore } from './ExpandableScore';
import { ReadinessBar } from './ReadinessBar';

interface SupplierDetailProps {
  assessment: SupplierAssessment | null;
  network: AssessedNetwork;
  onSelect: (id: string) => void;
  onClear: () => void;
}

export function SupplierDetail({
  assessment,
  network,
  onSelect,
  onClear,
}: SupplierDetailProps) {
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
          <div className="detail-header__badges">
            <span className="tier-badge">Tier {supplier.tier}</span>
            <span className="role-text">{supplier.role}</span>
            {supplier.sole_source && (
              <span className="sole-badge">Sole source</span>
            )}
            <span className="status-badge">
              Migration: {supplier.migration_status}
            </span>
          </div>
          <h2 className="detail-header__title">{supplier.name}</h2>
        </div>
        <button
          type="button"
          className="clear-btn"
          onClick={onClear}
        >
          Clear selection
        </button>
      </div>

      {/* Expandable scorecard metrics */}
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
          tone={assessment.askNow >= 10 ? 'high' : assessment.askNow >= 3 ? 'medium' : 'low'}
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
          value={`${assessment.disclosedCount} of ${assessment.totalDocuments} documents (${formatScore(assessment.confidence, 2)})`}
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

      {/* 1. One plain sentence */}
      <div className="detail-section">
        <h3 className="detail-section__title">1. Procurement summary</h3>
        <p className="plain-sentence">{assessment.plainSentence}</p>
      </div>

      {/* 2. Readiness band with arithmetic and document attribution */}
      <div className="detail-section">
        <div className="detail-section__head-row">
          <h3 className="detail-section__title">
            2. Readiness band &amp; arithmetic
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
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* 3. What we don't know */}
      <div className="detail-section">
        <h3 className="detail-section__title">3. What we don&apos;t know</h3>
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

      {/* 4. Ask them this next */}
      <div className="detail-section">
        <h3 className="detail-section__title">4. Ask them this next</h3>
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

      {/* 5. If nothing changes */}
      <div className="detail-section">
        <h3 className="detail-section__title">5. If nothing changes</h3>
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
          <div className="data-classes-row">
            <span className="data-classes-row__label">Data classes exposed:</span>
            {supplier.data_classes.map((dc) => (
              <span key={dc} className="data-class-tag">
                {dc}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* 6. Who is affected */}
      <div className="detail-section">
        <h3 className="detail-section__title">6. Who is affected</h3>
        {assessment.downstreamSuppliers.length > 0 ? (
          <div className="affected-block">
            <p className="affected-block__lead">
              <strong>{assessment.downstreamSuppliers.length} downstream partner{assessment.downstreamSuppliers.length === 1 ? '' : 's'}</strong> depend on {supplier.name}. Rotating or upgrading signing keys here requires re-verification across these flows:
            </p>
            <ul className="affected-list">
              {assessment.downstreamSuppliers.map((dep) => {
                const depAssess = network.byId[dep.id];
                const flowSummary = dep.documents
                  .map(
                    (d) =>
                      `${d.type} (${d.must_stay_verifiable_years}y)`,
                  )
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
                      Flows to re-verify: {flowSummary} · Data classes: {dep.data_classes.join(', ')}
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
    </section>
  );
}
