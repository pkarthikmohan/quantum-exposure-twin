import type { SupplierAssessment } from '../score';
import { assessMoscaRisk, formatBand, formatScore } from '../score';
import { ExpandableScore } from './ExpandableScore';
import { ReadinessBar } from './ReadinessBar';

export type SortMode = 'upgrade' | 'ask' | 'exposure' | 'readiness';

interface SupplierListProps {
  suppliers: SupplierAssessment[];
  assessedYear: number;
  quantumHorizonYear: number;
  sortMode: SortMode;
  onSortModeChange: (mode: SortMode) => void;
  selectedId: string | null;
  onSelect: (id: string) => void;
}

export function sortAssessments(
  suppliers: SupplierAssessment[],
  mode: SortMode,
): SupplierAssessment[] {
  const copy = [...suppliers];
  switch (mode) {
    case 'upgrade':
      return copy.sort((a, b) => a.upgradeNowRank - b.upgradeNowRank);
    case 'ask':
      return copy.sort((a, b) => a.askNowRank - b.askNowRank);
    case 'exposure':
      return copy.sort((a, b) => a.exposureRank - b.exposureRank);
    case 'readiness':
      return copy.sort((a, b) => a.readinessRank - b.readinessRank);
  }
}

export function SupplierList({
  suppliers,
  assessedYear,
  quantumHorizonYear,
  sortMode,
  onSortModeChange,
  selectedId,
  onSelect,
}: SupplierListProps) {
  const ordered = sortAssessments(suppliers, sortMode);

  function triggerDownload(filename: string, content: string, mime: string) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function handleExportCsv() {
    const escapeCell = (val: string | number | boolean) => {
      const s = String(val);
      return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const header = [
      'Rank',
      'ID',
      'Partner',
      'Tier',
      'SoleSource',
      'ReadinessLow',
      'ReadinessHigh',
      'Confidence',
      'Exposure',
      'UpgradeNow',
      'GoAskNow',
      'VerifiableUntil',
      'ExposedPastHorizon',
    ];
    const rows = ordered.map((item, idx) => {
      const mosca = assessMoscaRisk(item, assessedYear, quantumHorizonYear);
      return [
        idx + 1,
        item.supplier.id,
        item.supplier.name,
        item.supplier.tier,
        item.supplier.sole_source,
        formatScore(item.readinessLow),
        formatScore(item.readinessHigh),
        formatScore(item.confidence, 2),
        formatScore(item.exposure),
        formatScore(item.upgradeNow),
        formatScore(item.askNow),
        item.verifiableUntilYear,
        mosca.atRiskBeforeHorizon,
      ]
        .map(escapeCell)
        .join(',');
    });
    triggerDownload(
      `quantum-exposure-twin-${assessedYear}.csv`,
      [header.join(','), ...rows].join('\n'),
      'text/csv;charset=utf-8',
    );
  }

  function handleExportJson() {
    const payload = {
      assessedYear,
      quantumHorizonYear,
      sortMode,
      partners: ordered.map((item, idx) => ({
        rank: idx + 1,
        id: item.supplier.id,
        name: item.supplier.name,
        tier: item.supplier.tier,
        soleSource: item.supplier.sole_source,
        readinessBand: formatBand(item.readinessLow, item.readinessHigh),
        confidence: Number(item.confidence.toFixed(2)),
        exposure: Number(item.exposure.toFixed(2)),
        upgradeNow: Number(item.upgradeNow.toFixed(2)),
        goAskNow: Number(item.askNow.toFixed(2)),
        verifiableUntilYear: item.verifiableUntilYear,
        mosca: assessMoscaRisk(item, assessedYear, quantumHorizonYear),
      })),
    };
    triggerDownload(
      `quantum-exposure-twin-${assessedYear}.json`,
      JSON.stringify(payload, null, 2),
      'application/json;charset=utf-8',
    );
  }

  const modeDescription: Record<SortMode, string> = {
    upgrade:
      'Upgrade now = exposure × confidence × (1 − readinessLow / 10). Confirmed classical risk ranks first.',
    ask: 'Go ask now = exposure × (1 − confidence). High-exposure unknowns rank first.',
    exposure:
      'Total exposure = criticality × lifetime factor × migration factor.',
    readiness:
      'Readiness ranking by worst-case band low, confidence, and upper bound.',
  };

  return (
    <section className="card list-card" aria-label="Ranked supplier risk register">
      <div className="list-card__header">
        <div className="list-card__title-row">
          <h2 className="section-heading">Supplier Risk Register</h2>
          <div className="list-card__actions">
            <button
              type="button"
              className="clear-btn"
              disabled={ordered.length === 0}
              onClick={handleExportCsv}
            >
              Export CSV
            </button>
            <button
              type="button"
              className="clear-btn"
              disabled={ordered.length === 0}
              onClick={handleExportJson}
            >
              Export JSON
            </button>
            <span className="count-pill">{ordered.length} partners</span>
          </div>
        </div>

        <div className="sort-controls" role="group" aria-label="Ranking mode">
          <div className="sort-toggle-primary">
            <button
              type="button"
              className={`sort-btn${sortMode === 'upgrade' ? ' sort-btn--active' : ''}`}
              aria-pressed={sortMode === 'upgrade'}
              onClick={() => onSortModeChange('upgrade')}
            >
              Upgrade now
            </button>
            <button
              type="button"
              className={`sort-btn${sortMode === 'ask' ? ' sort-btn--active' : ''}`}
              aria-pressed={sortMode === 'ask'}
              onClick={() => onSortModeChange('ask')}
            >
              Go ask now
            </button>
          </div>

          <div className="sort-toggle-secondary">
            <button
              type="button"
              className={`sort-btn sort-btn--subtle${sortMode === 'exposure' ? ' sort-btn--active' : ''}`}
              aria-pressed={sortMode === 'exposure'}
              onClick={() => onSortModeChange('exposure')}
            >
              Exposure
            </button>
            <button
              type="button"
              className={`sort-btn sort-btn--subtle${sortMode === 'readiness' ? ' sort-btn--active' : ''}`}
              aria-pressed={sortMode === 'readiness'}
              onClick={() => onSortModeChange('readiness')}
            >
              Readiness
            </button>
          </div>
        </div>

        <p className="list-card__formula-note">{modeDescription[sortMode]}</p>
      </div>

      <ul className="supplier-list">
        {ordered.length === 0 && (
          <li className="empty-stack-note">
            No providers in the twin yet. Scan domains or load a D1 workspace above to rank real endpoints.
          </li>
        )}
        {ordered.map((item, idx) => {
          const { supplier } = item;
          const isSelected = selectedId === supplier.id;
          const rankNum = idx + 1;
          const mosca = assessMoscaRisk(item, assessedYear, quantumHorizonYear);

          const primaryScore = (() => {
            switch (sortMode) {
              case 'upgrade':
                return {
                  label: 'Upgrade now',
                  value: formatScore(item.upgradeNow),
                  arithmetic: item.upgradeNowArithmetic,
                  tone:
                    item.upgradeNow >= 20
                      ? ('high' as const)
                      : item.upgradeNow >= 8
                        ? ('medium' as const)
                        : ('low' as const),
                };
              case 'ask':
                return {
                  label: 'Go ask now',
                  value: formatScore(item.askNow),
                  arithmetic: item.askNowArithmetic,
                  tone:
                    item.askNow >= 3
                      ? ('medium' as const)
                      : ('low' as const),
                };
              case 'exposure':
                return {
                  label: 'Exposure',
                  value: formatScore(item.exposure),
                  arithmetic: item.exposureArithmetic,
                  tone:
                    item.exposure >= 20
                      ? ('high' as const)
                      : item.exposure >= 10
                        ? ('medium' as const)
                        : ('low' as const),
                };
              case 'readiness':
                return {
                  label: 'Readiness',
                  value: formatBand(item.readinessLow, item.readinessHigh),
                  arithmetic: item.readinessArithmetic,
                  tone:
                    item.readinessLow >= 5
                      ? ('low' as const)
                      : item.readinessLow >= 1
                        ? ('medium' as const)
                        : ('high' as const),
                };
            }
          })();

          return (
            <li
              key={supplier.id}
              className={`supplier-row${isSelected ? ' supplier-row--selected' : ''}`}
              onClick={() => onSelect(supplier.id)}
            >
              <div className="supplier-row__top">
                <button
                  type="button"
                  className="supplier-row__select-btn"
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelect(supplier.id);
                  }}
                >
                  <span className="supplier-row__rank">#{rankNum}</span>
                  <span className="supplier-row__name">{supplier.name}</span>
                  {supplier.tier === 2 && (
                    <span className="tier-badge">Tier 2</span>
                  )}
                  {supplier.sole_source && (
                    <span className="sole-badge">Sole source</span>
                  )}
                  {mosca.atRiskBeforeHorizon && (
                    <span className="mosca-tag" title={mosca.arithmetic}>
                      Exposed past {quantumHorizonYear}
                    </span>
                  )}
                </button>

                <ExpandableScore
                  label={primaryScore.label}
                  value={primaryScore.value}
                  arithmetic={primaryScore.arithmetic}
                  tone={primaryScore.tone}
                  compact
                />
              </div>

              <div className="supplier-row__band-line">
                <div className="supplier-row__bar-wrap">
                  <ReadinessBar
                    low={item.readinessLow}
                    high={item.readinessHigh}
                  />
                </div>
                <div className="supplier-row__meta-inline">
                  <span className="supplier-row__meta-band">
                    Band {formatBand(item.readinessLow, item.readinessHigh)}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {item.disclosedCount}/{item.totalDocuments} docs
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{item.recordLifetime}y</span>
                </div>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
