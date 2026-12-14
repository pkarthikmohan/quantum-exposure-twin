import { useState } from 'react';
import type { AssessedNetwork, SupplierAssessment } from '../score';
import { assessMoscaRisk, formatBand, formatScore } from '../score';

interface NetworkMapProps {
  network: AssessedNetwork;
  selectedId: string | null;
  onSelect: (id: string) => void;
  variant?: 'v1' | 'v2';
  quantumHorizonYear?: number;
  isQDaySimulating?: boolean;
  onToggleQDaySim?: () => void;
}

interface NodePosition {
  x: number;
  y: number;
  labelAlign: 'below' | 'right';
}

const KNOWN_POSITIONS: Record<string, NodePosition> = {
  zephyr: { x: 112, y: 218, labelAlign: 'below' },
  'northwind-alloys': { x: 285, y: 74, labelAlign: 'right' },
  'kestrel-components': { x: 285, y: 196, labelAlign: 'right' },
  'meridian-devices': { x: 285, y: 318, labelAlign: 'right' },
  'aurelia-pharma': { x: 530, y: 68, labelAlign: 'right' },
  'harbour-api': { x: 530, y: 154, labelAlign: 'right' },
  'transocean-freight': { x: 530, y: 240, labelAlign: 'right' },
  'baltic-customs': { x: 530, y: 326, labelAlign: 'right' },
};

function getExposureStyle(exposure: number): {
  fill: string;
  stroke: string;
} {
  if (exposure >= 25) return { fill: '#CC0000', stroke: '#7F0000' };
  if (exposure >= 15) return { fill: '#B45309', stroke: '#78350F' };
  if (exposure >= 8) return { fill: '#D97706', stroke: '#92400E' };
  if (exposure >= 4) return { fill: '#57534E', stroke: '#181512' };
  return { fill: '#15803D', stroke: '#14532D' };
}

function getNodeRadius(criticality: number): number {
  return 12 + criticality * 1.9;
}

function countWord(n: number): string {
  const words = ['Zero', 'One', 'Two', 'Three', 'Four', 'Five'];
  return n < words.length ? words[n] : String(n);
}

export function NetworkMap({
  network,
  selectedId,
  onSelect,
  variant = 'v2',
  quantumHorizonYear = 2032,
  isQDaySimulating = false,
  onToggleQDaySim,
}: NetworkMapProps) {
  const [collapsed, setCollapsed] = useState(false);
  const isV2 = variant === 'v2';
  const positions: Record<string, NodePosition> = {};
  const unknown = network.suppliers.filter((s) => !KNOWN_POSITIONS[s.supplier.id]);

  for (const s of network.suppliers) {
    if (KNOWN_POSITIONS[s.supplier.id]) {
      positions[s.supplier.id] = KNOWN_POSITIONS[s.supplier.id];
    }
  }

  const hub =
    network.byId['zephyr'] ??
    network.suppliers.find(
      (s) => s.supplier.tier >= 2 && s.downstreamTier1Count > 0,
    );

  if (unknown.length > 0) {
    const col0 = unknown.filter((s) => s.supplier.tier >= 2);
    const col1 = unknown.filter(
      (s) => s.supplier.tier < 2 && s.supplier.depends_on.length > 0,
    );
    const col2 = unknown.filter(
      (s) => s.supplier.tier < 2 && s.supplier.depends_on.length === 0,
    );

    const placeCol = (
      items: SupplierAssessment[],
      x: number,
      align: 'below' | 'right',
    ) => {
      if (items.length === 0) return;

      const occupiedYs = Object.values(positions)
        .filter((p) => Math.abs(p.x - x) < 20)
        .map((p) => p.y);

      if (occupiedYs.length > 0) {
        const maxOccupiedY = Math.max(...occupiedYs);
        items.forEach((item, idx) => {
          positions[item.supplier.id] = {
            x,
            y: maxOccupiedY + 86 * (idx + 1),
            labelAlign: align,
          };
        });
        return;
      }

      const step = items.length <= 2 ? 124 : items.length === 3 ? 104 : 86;
      const minY = align === 'below' && hub ? 156 : 74;
      const startY =
        items.length === 1
          ? 218
          : Math.max(minY, 210 - ((items.length - 1) * step) / 2);
      items.forEach((item, idx) => {
        positions[item.supplier.id] = {
          x,
          y: startY + idx * step,
          labelAlign: align,
        };
      });
    };

    placeCol(col0, 112, 'below');
    placeCol(col1, 285, 'right');
    placeCol(col2, 530, 'right');
  }

  const maxNodeY = Math.max(
    326,
    ...Object.values(positions).map((p) => p.y + (p.labelAlign === 'below' ? 60 : 35)),
  );
  const viewBoxHeight = Math.max(385, Math.ceil(maxNodeY + 24));

  const edges: Array<{ from: SupplierAssessment; to: SupplierAssessment }> = [];
  for (const s of network.suppliers) {
    for (const depId of s.supplier.depends_on) {
      const target = network.byId[depId];
      if (target) {
        edges.push({ from: s, to: target });
      }
    }
  }

  const hubPos = hub ? positions[hub.supplier.id] : undefined;

  return (
    <section className="card network-card" aria-label="Supplier network dependency map">
      <div className="network-card__header">
        <div>
          <h2 className="section-heading">Supply-Chain Dependency Network</h2>
          <p className="network-card__sub">
            Node size encodes criticality; fill encodes exposure. Click any partner node to inspect its records.
          </p>
        </div>
        <div className="network-card__right">
          {!collapsed && network.suppliers.length === 0 && (
        <div className="empty-stack-note">
          Blank live stack active — scan endpoints (e.g. <code>incog.us.ci, crw.us.ci, google.com, gmail.com, github.com</code>) and click <strong>+ Add to Twin</strong> to build your live dependency topology.
        </div>
      )}

      {!collapsed && network.suppliers.length > 0 && (
            <div className="network-legend" aria-label="Exposure color scale">
              <span className="legend-item">
                <span className="legend-swatch" style={{ backgroundColor: '#CC0000' }} />
                25+
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ backgroundColor: '#B45309' }} />
                15–24
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ backgroundColor: '#D97706' }} />
                8–14
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ backgroundColor: '#57534E' }} />
                4–7
              </span>
              <span className="legend-item">
                <span className="legend-swatch" style={{ backgroundColor: '#15803D' }} />
                &lt;4
              </span>
            </div>
          )}
          {isV2 && onToggleQDaySim && (
            <button
              type="button"
              className={`qday-btn${isQDaySimulating ? ' qday-btn--active' : ''}`}
              onClick={onToggleQDaySim}
            >
              {isQDaySimulating
                ? `■ Stop Q-Day (${quantumHorizonYear})`
                : '⚡ Simulate Q-Day'}
            </button>
          )}
          <button
            type="button"
            className="clear-btn"
            aria-expanded={!collapsed}
            onClick={() => setCollapsed((prev) => !prev)}
          >
            {collapsed ? 'Show map' : 'Hide map'}
          </button>
        </div>
      </div>

      {!collapsed && network.suppliers.length === 0 && (
        <div className="empty-stack-note">
          Blank live stack active — scan endpoints (e.g. <code>incog.us.ci, crw.us.ci, google.com, gmail.com, github.com</code>) and click <strong>+ Add to Twin</strong> to build your live dependency topology.
        </div>
      )}

      {!collapsed && network.suppliers.length > 0 && (
        <div className="network-svg-wrap">
        <svg
          viewBox={`0 0 775 ${viewBoxHeight}`}
          className="network-svg"
          role="img"
          aria-label={`Network graph of ${network.suppliers.length} suppliers showing dependency edges`}
        >
          <defs>
            <pattern
              id={isV2 ? 'svg-grid-v2' : 'svg-grid-v1'}
              width="24"
              height="24"
              patternUnits="userSpaceOnUse"
            >
              <circle
                cx="1.5"
                cy="1.5"
                r="0.9"
                fill="rgba(24, 21, 18, 0.14)"
              />
            </pattern>
            <marker
              id="dep-arrow"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#787066" />
            </marker>
            <marker
              id="dep-arrow-active"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#181512" />
            </marker>
          </defs>

          <rect
            x="0"
            y="0"
            width="775"
            height={viewBoxHeight}
            fill={isV2 ? 'url(#svg-grid-v2)' : 'url(#svg-grid-v1)'}
          />

          {/* Column guide labels */}
          <text x="112" y="26" textAnchor="middle" className="svg-col-label">
            Shared Tier-2
          </text>
          <text x="355" y="26" textAnchor="middle" className="svg-col-label">
            Tier-1 via Tier-2
          </text>
          <text x="615" y="26" textAnchor="middle" className="svg-col-label">
            Direct Tier-1
          </text>

          {/* Dependency edges from depends_on */}
          {edges.map(({ from, to }, idx) => {
            const pFrom = positions[from.supplier.id];
            const pTo = positions[to.supplier.id];
            const rFrom = getNodeRadius(from.criticality);
            const rTo = getNodeRadius(to.criticality);

            const dx = pTo.x - pFrom.x;
            const dy = pTo.y - pFrom.y;
            const dist = Math.hypot(dx, dy) || 1;
            const ux = dx / dist;
            const uy = dy / dist;

            const startX = pFrom.x + ux * (rFrom + 4);
            const startY = pFrom.y + uy * (rFrom + 4);
            const endX = pTo.x - ux * (rTo + 8);
            const endY = pTo.y - uy * (rTo + 8);

            const isHighlighted =
              selectedId === from.supplier.id || selectedId === to.supplier.id;
            const fromRisk =
              isV2 &&
              assessMoscaRisk(from, network.assessedYear, quantumHorizonYear)
                .atRiskBeforeHorizon;
            const toRisk =
              isV2 &&
              assessMoscaRisk(to, network.assessedYear, quantumHorizonYear)
                .atRiskBeforeHorizon;
            const shockEdge = isV2 && (fromRisk || toRisk);
            const edgeStroke = isHighlighted
              ? '#181512'
              : shockEdge && isQDaySimulating
                ? '#CC0000'
                : '#8C8378';

            return (
              <g key={`${from.supplier.id}->${to.supplier.id}`}>
                <line
                  x1={startX}
                  y1={startY}
                  x2={endX}
                  y2={endY}
                  stroke={edgeStroke}
                  strokeWidth={isHighlighted ? 2.5 : shockEdge && isQDaySimulating ? 2.2 : 1.65}
                  strokeDasharray={isHighlighted ? undefined : '5 3'}
                  markerEnd={
                    isHighlighted ? 'url(#dep-arrow-active)' : 'url(#dep-arrow)'
                  }
                />
                {isV2 && (
                  <circle
                    r={isQDaySimulating || isHighlighted ? 4 : 3}
                    fill={shockEdge ? '#CC0000' : '#15803D'}
                    opacity={isQDaySimulating || isHighlighted ? 0.95 : 0.78}
                  >
                    <animateMotion
                      path={`M ${startX} ${startY} L ${endX} ${endY}`}
                      dur={isQDaySimulating ? '1.2s' : '2.6s'}
                      begin={`${(idx * 0.45) % 2}s`}
                      repeatCount="indefinite"
                    />
                  </circle>
                )}
                {idx === Math.floor(edges.length / 2) && (
                  <text
                    x={(startX + endX) / 2}
                    y={(startY + endY) / 2 - 9}
                    textAnchor="middle"
                    className="svg-edge-label"
                  >
                    depends on
                  </text>
                )}
              </g>
            );
          })}

          {/* Callout for shared Tier-2 fan-in */}
          {hub && hubPos && hub.downstreamTier1Count > 0 && (
            <g className="svg-callout">
              <rect
                x="12"
                y="48"
                width="222"
                height="56"
                rx="6"
                fill="#FFFFFF"
                stroke="#181512"
                strokeWidth="1.25"
              />
              <text x="24" y="72" className="svg-callout__title">
                {countWord(hub.downstreamTier1Count)} Tier-1 supplier{hub.downstreamTier1Count === 1 ? '' : 's'}
              </text>
              <text x="24" y="92" className="svg-callout__title">
                route through this partner
              </text>
              <line
                x1="112"
                y1="104"
                x2={hubPos.x}
                y2={hubPos.y - getNodeRadius(hub.criticality) - 5}
                stroke="#787066"
                strokeWidth="1.5"
                strokeDasharray="3 3"
              />
            </g>
          )}

          {/* Supplier nodes */}
          {network.suppliers.map((assessment) => {
            const { supplier } = assessment;
            const pos = positions[supplier.id];
            const radius = getNodeRadius(assessment.criticality);
            const colors = getExposureStyle(assessment.exposure);
            const isSelected = selectedId === supplier.id;
            const isConnected =
              selectedId !== null &&
              (supplier.depends_on.includes(selectedId) ||
                network.byId[selectedId]?.supplier.depends_on.includes(
                  supplier.id,
                ));
            const mosca = isV2
              ? assessMoscaRisk(assessment, network.assessedYear, quantumHorizonYear)
              : null;

            return (
              <g
                key={supplier.id}
                className={`svg-node${isSelected ? ' svg-node--selected' : ''}`}
                role="button"
                tabIndex={0}
                aria-label={`Select ${supplier.name}, readiness ${formatBand(assessment.readinessLow, assessment.readinessHigh)}, exposure ${formatScore(assessment.exposure)}`}
                onClick={() => onSelect(supplier.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelect(supplier.id);
                  }
                }}
              >
                {mosca && (
                  <circle
                    cx={pos.x}
                    cy={pos.y}
                    r={radius + (isQDaySimulating ? 9 : 7)}
                    fill="none"
                    className={
                      mosca.atRiskBeforeHorizon
                        ? `svg-qday-ring svg-qday-ring--exposed${isQDaySimulating ? ' svg-qday-ring--pulse' : ''}`
                        : 'svg-qday-ring svg-qday-ring--safe'
                    }
                  />
                )}
                {isSelected && (
                  <circle
                    cx={pos.x}
                    cy={pos.y}
                    r={radius + 6}
                    fill="none"
                    stroke="#181512"
                    strokeWidth="2.5"
                  />
                )}
                {!isSelected && isConnected && (
                  <circle
                    cx={pos.x}
                    cy={pos.y}
                    r={radius + 5}
                    fill="none"
                    stroke="#6B635B"
                    strokeWidth="1.75"
                    strokeDasharray="3 2"
                  />
                )}
                <circle
                  cx={pos.x}
                  cy={pos.y}
                  r={radius}
                  fill={colors.fill}
                  stroke={isSelected ? '#181512' : colors.stroke}
                  strokeWidth={isSelected ? 2.5 : 1.75}
                />
                <text
                  x={pos.x}
                  y={pos.y + 4}
                  textAnchor="middle"
                  className="svg-node__tier"
                >
                  T{supplier.tier}
                </text>

                {pos.labelAlign === 'below' ? (
                  <>
                    <text
                      x={pos.x}
                      y={pos.y + radius + 20}
                      textAnchor="middle"
                      className="svg-node__name"
                    >
                      {supplier.name}
                    </text>
                    <text
                      x={pos.x}
                      y={pos.y + radius + 39}
                      textAnchor="middle"
                      className="svg-node__meta"
                    >
                      Band {formatBand(assessment.readinessLow, assessment.readinessHigh)} · Exp {formatScore(assessment.exposure)}
                    </text>
                  </>
                ) : (
                  <>
                    <text
                      x={pos.x + radius + 10}
                      y={pos.y - 3}
                      textAnchor="start"
                      className="svg-node__name"
                    >
                      {supplier.name}
                    </text>
                    <text
                      x={pos.x + radius + 10}
                      y={pos.y + 16}
                      textAnchor="start"
                      className="svg-node__meta"
                    >
                      Band {formatBand(assessment.readinessLow, assessment.readinessHigh)} · Exp {formatScore(assessment.exposure)}
                    </text>
                  </>
                )}
              </g>
            );
          })}
        </svg>
        </div>
      )}
    </section>
  );
}
