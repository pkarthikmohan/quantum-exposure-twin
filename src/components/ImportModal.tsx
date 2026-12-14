import { useEffect, useState } from 'react';
import type { NetworkDataset } from '../score';
import { HEALTHCARE_PRESET, parseImportedJsonOrCbom } from '../importCbom';

interface ImportModalProps {
  isOpen: boolean;
  initialJson: string;
  defaultJson: string;
  assessedOn: string;
  onApply: (dataset: NetworkDataset) => void;
  onClose: () => void;
}

export function ImportModal({
  isOpen,
  initialJson,
  defaultJson,
  assessedOn,
  onApply,
  onClose,
}: ImportModalProps) {
  const [text, setText] = useState(initialJson);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (isOpen) {
      setText(initialJson);
      setError(null);
    }
  }, [isOpen, initialJson]);

  useEffect(() => {
    if (!isOpen) return;
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        onClose();
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) {
    return null;
  }

  function handleLoadHealthcarePreset() {
    setText(JSON.stringify(HEALTHCARE_PRESET, null, 2));
    setError(null);
  }

  function handleResetDefault() {
    setText(defaultJson);
    setError(null);
  }

  function handleApply() {
    try {
      const parsed = parseImportedJsonOrCbom(text, assessedOn);
      setError(null);
      onApply(parsed);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to parse JSON / CBOM input.');
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className="import-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="import-modal-title"
      >
        <div className="import-modal__header">
          <div>
            <h2 id="import-modal-title" className="section-heading">
              Import JSON / CBOM
            </h2>
            <p className="import-modal__sub">
              Paste native <code>suppliers.json</code> data or a CycloneDX CBOM snippet (mapping <code>algorithmProperties</code>, OIDs, <code>ML-DSA</code>, <code>SLH-DSA</code>, <code>RSA-2048</code>, and <code>TLS 1.3 + ML-KEM</code>) to recompute the twin in memory.
            </p>
          </div>
          <button
            type="button"
            className="clear-btn"
            onClick={onClose}
            aria-label="Close import modal"
          >
            Close
          </button>
        </div>

        <div className="import-modal__toolbar">
          <button
            type="button"
            className="import-preset-btn"
            onClick={handleLoadHealthcarePreset}
          >
            Load Sample Healthcare Preset
          </button>
          <button
            type="button"
            className="clear-btn"
            onClick={handleResetDefault}
          >
            Reset to Default
          </button>
        </div>

        <textarea
          className="import-modal__editor"
          aria-label="JSON or CycloneDX CBOM input"
          spellCheck={false}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            if (error) setError(null);
          }}
        />

        {error && (
          <div className="import-modal__error" role="alert">
            {error}
          </div>
        )}

        <div className="import-modal__footer">
          <button type="button" className="clear-btn" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className="import-apply-btn"
            onClick={handleApply}
          >
            Apply to Twin
          </button>
        </div>
      </div>
    </div>
  );
}
