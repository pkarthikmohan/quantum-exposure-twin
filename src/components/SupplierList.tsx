import type { SupplierAssessment } from '../score';
import { formatBand, formatScore } from '../score';
import { ExpandableScore } from './ExpandableScore';
import { ReadinessBar } from './ReadinessBar';

export type SortMode = 'upgrade' | 'ask' | 'exposure' | 'readiness';

interface SupplierListProps {
  suppliers: SupplierAssessment[];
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
  sortMode,
  onSortModeChange,
  selectedId,
  onSelect,
}: SupplierListProps) {
  const ordered = sortAssessments(suppliers, sortMode);

  const modeDescription: Record<SortMode, string> = {
    upgrade:
      'Upgrade now = exposure × confidence. Confirmed classical risk ranks first.',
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
          <span className="count-pill">{ordered.length} partners</span>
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
        {ordered.map((item, idx) => {
          const { supplier } = item;
          const isSelected = selectedId === supplier.id;
          const rankNum = idx + 1;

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
                    item.askNow >= 10
                      ? ('high' as const)
                      : item.askNow >= 3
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
                <ExpandableScore
                  label="Readiness"
                  value={formatBand(item.readinessLow, item.readinessHigh)}
                  arithmetic={item.readinessArithmetic}
                  details={item.documents.map(
                    (d) => `${d.type}: ${d.arithmetic}`,
                  )}
                  compact
                />
              </div>

              <div className="supplier-row__metrics">
                <ExpandableScore
                  label="Confidence"
                  value={`${item.disclosedCount} of ${item.totalDocuments} documents`}
                  arithmetic={item.confidenceArithmetic}
                  details={item.documents.map(
                    (d) =>
                      `${d.type}: ${d.disclosed ? `disclosed (${d.source})` : 'undisclosed (source: none)'}`,
                  )}
                  compact
                />
                <ExpandableScore
                  label="Criticality"
                  value={formatScore(item.criticality)}
                  arithmetic={item.criticalityArithmetic}
                  compact
                />
                {sortMode !== 'exposure' && (
                  <ExpandableScore
                    label="Exposure"
                    value={formatScore(item.exposure)}
                    arithmetic={item.exposureArithmetic}
                    compact
                  />
                )}
              </div>

              <div className="supplier-row__reason">{item.oneLineReason}</div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
