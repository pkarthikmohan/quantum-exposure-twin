import type { AssessedNetwork, SupplierAssessment } from '../score';
import { formatBand, formatScore } from '../score';

interface NetworkMapProps {
  network: AssessedNetwork;
  selectedId: string | null;
  onSelect: (id: string) => void;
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
  if (exposure >= 25) return { fill: '#b91c1c', stroke: '#7f1d1d' };
  if (exposure >= 15) return { fill: '#ea580c', stroke: '#9a3412' };
  if (exposure >= 8) return { fill: '#d97706', stroke: '#92400e' };
  if (exposure >= 4) return { fill: '#0284c7', stroke: '#075985' };
  return { fill: '#0f766e', stroke: '#115e59' };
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
}: NetworkMapProps) {
  const positions: Record<string, NodePosition> = {};
  let fallbackIndex = 0;

  for (const s of network.suppliers) {
    if (KNOWN_POSITIONS[s.supplier.id]) {
      positions[s.supplier.id] = KNOWN_POSITIONS[s.supplier.id];
    } else {
      const col = fallbackIndex % 2 === 0 ? 285 : 530;
      const row = 72 + Math.floor(fallbackIndex / 2) * 86;
      positions[s.supplier.id] = { x: col, y: row, labelAlign: 'right' };
      fallbackIndex += 1;
    }
  }

  const edges: Array<{ from: SupplierAssessment; to: SupplierAssessment }> = [];
  for (const s of network.suppliers) {
    for (const depId of s.supplier.depends_on) {
      const target = network.byId[depId];
      if (target) {
        edges.push({ from: s, to: target });
      }
    }
  }

  const zephyr = network.byId['zephyr'];
  const zephyrPos = zephyr ? positions['zephyr'] : undefined;

  return (
    <section className="card network-card" aria-label="Supplier network dependency map">
      <div className="network-card__header">
        <div>
          <h2 className="section-heading">Supply-Chain Dependency Network</h2>
          <p className="network-card__sub">
            Node size encodes criticality; fill encodes exposure. Click any partner node to inspect its records.
          </p>
        </div>
        <div className="network-legend" aria-label="Exposure color scale">
          <span className="legend-item">
            <span className="legend-swatch" style={{ backgroundColor: '#b91c1c' }} />
            25+
          </span>
          <span className="legend-item">
            <span className="legend-swatch" style={{ backgroundColor: '#ea580c' }} />
            15–24
          </span>
          <span className="legend-item">
            <span className="legend-swatch" style={{ backgroundColor: '#d97706' }} />
            8–14
          </span>
          <span className="legend-item">
            <span className="legend-swatch" style={{ backgroundColor: '#0284c7' }} />
            4–7
          </span>
          <span className="legend-item">
            <span className="legend-swatch" style={{ backgroundColor: '#0f766e' }} />
            &lt;4
          </span>
        </div>
      </div>

      <div className="network-svg-wrap">
        <svg
          viewBox="0 0 775 385"
          className="network-svg"
          role="img"
          aria-label="Network graph of eight suppliers showing dependency edges"
        >
          <defs>
            <marker
              id="dep-arrow"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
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
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#0f172a" />
            </marker>
          </defs>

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

            return (
              <g key={`${from.supplier.id}->${to.supplier.id}`}>
                <line
                  x1={startX}
                  y1={startY}
                  x2={endX}
                  y2={endY}
                  stroke={isHighlighted ? '#0f172a' : '#94a3b8'}
                  strokeWidth={isHighlighted ? 2.5 : 1.75}
                  strokeDasharray={isHighlighted ? undefined : '5 3'}
                  markerEnd={
                    isHighlighted ? 'url(#dep-arrow-active)' : 'url(#dep-arrow)'
                  }
                />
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

          {/* Callout for Zephyr Tier-1 fan-in */}
          {zephyr && zephyrPos && zephyr.downstreamTier1Count > 0 && (
            <g className="svg-callout">
              <rect
                x="12"
                y="48"
                width="222"
                height="56"
                rx="8"
                fill="#fff7ed"
                stroke="#ea580c"
                strokeWidth="1.5"
              />
              <text x="24" y="72" className="svg-callout__title">
                {countWord(zephyr.downstreamTier1Count)} Tier-1 suppliers
              </text>
              <text x="24" y="92" className="svg-callout__title">
                route through this partner
              </text>
              <line
                x1="112"
                y1="104"
                x2={zephyrPos.x}
                y2={zephyrPos.y - getNodeRadius(zephyr.criticality) - 5}
                stroke="#ea580c"
                strokeWidth="1.5"
                strokeDasharray="3 3"
              />
            </g>
          )}

          {/* Eight supplier nodes */}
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
                {isSelected && (
                  <circle
                    cx={pos.x}
                    cy={pos.y}
                    r={radius + 6}
                    fill="none"
                    stroke="#0f172a"
                    strokeWidth="2.5"
                  />
                )}
                {!isSelected && isConnected && (
                  <circle
                    cx={pos.x}
                    cy={pos.y}
                    r={radius + 5}
                    fill="none"
                    stroke="#475569"
                    strokeWidth="1.75"
                    strokeDasharray="3 2"
                  />
                )}
                <circle
                  cx={pos.x}
                  cy={pos.y}
                  r={radius}
                  fill={colors.fill}
                  stroke={isSelected ? '#0f172a' : colors.stroke}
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
    </section>
  );
}
