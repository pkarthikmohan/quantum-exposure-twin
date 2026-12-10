import { useState } from 'react';

interface ExpandableScoreProps {
  label: string;
  value: string;
  arithmetic: string;
  details?: string[];
  tone?: 'neutral' | 'high' | 'medium' | 'low' | 'accent';
  compact?: boolean;
}

export function ExpandableScore({
  label,
  value,
  arithmetic,
  details,
  tone = 'neutral',
  compact = false,
}: ExpandableScoreProps) {
  const [open, setOpen] = useState(false);

  return (
    <div className={`exp-score exp-score--${tone}${compact ? ' exp-score--compact' : ''}`}>
      <button
        type="button"
        className="exp-score__trigger"
        aria-expanded={open}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        title="Click to inspect inputs and arithmetic"
      >
        <span className="exp-score__label">{label}</span>
        <span className="exp-score__value">{value}</span>
        <span className="exp-score__caret" aria-hidden="true">
          {open ? '−' : '+'}
        </span>
      </button>
      {open && (
        <div
          className="exp-score__panel"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="exp-score__formula">{arithmetic}</div>
          {details && details.length > 0 && (
            <ul className="exp-score__details">
              {details.map((line, i) => (
                <li key={i}>{line}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
