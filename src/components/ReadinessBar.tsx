import { formatBand } from '../score';

interface ReadinessBarProps {
  low: number;
  high: number;
  showTicks?: boolean;
}

export function ReadinessBar({
  low,
  high,
  showTicks = false,
}: ReadinessBarProps) {
  const leftPct = Math.max(0, Math.min(100, (low / 10) * 100));
  const rightPct = Math.max(leftPct, Math.min(100, (high / 10) * 100));
  const rawWidthPct = rightPct - leftPct;
  const isPoint = Math.abs(high - low) < 0.05;

  // Keep collapsed zero-uncertainty bands visible at the exact position without shifting off 0 or 10.
  const barStyle = isPoint
    ? {
        left: `calc(${leftPct}% - ${leftPct > 92 ? 10 : leftPct < 8 ? 0 : 5}px)`,
        width: '10px',
      }
    : {
        left: `${leftPct}%`,
        width: `${Math.max(rawWidthPct, 2)}%`,
      };

  const toneClass =
    high >= 7
      ? 'readiness-bar__fill--strong'
      : low === 0 && high <= 2
        ? 'readiness-bar__fill--critical'
        : 'readiness-bar__fill--mixed';

  return (
    <div
      className="readiness-bar"
      role="img"
      aria-label={`Readiness band ${formatBand(low, high)} out of 10`}
    >
      <div className="readiness-bar__track">
        <div
          className={`readiness-bar__fill ${toneClass}${isPoint ? ' readiness-bar__fill--collapsed' : ''}`}
          style={barStyle}
        />
      </div>
      {showTicks && (
        <div className="readiness-bar__ticks" aria-hidden="true">
          <span>0.0</span>
          <span>5.0</span>
          <span>10.0</span>
        </div>
      )}
    </div>
  );
}
