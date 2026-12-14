import { useEffect, useState } from 'react';
import type { SupplierInput } from '../score';
import {
  SIGNATURE_OPTIONS,
  TRANSPORT_OPTIONS,
  getDocumentChoices,
  type SignatureChoice,
  type TransportChoice,
} from './SupplierDetail';

interface PortalPayload {
  token: string;
  supplierId: string;
  supplierName: string;
  supplier: SupplierInput;
  expiresAt: string;
  submittedAt: string | null;
  proofName: string | null;
}

export function SupplierPortal({ token }: { token: string }) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<PortalPayload | null>(null);
  const [answers, setAnswers] = useState<
    Array<{ signature: SignatureChoice; transport: TransportChoice }>
  >([]);
  const [proofName, setProofName] = useState('');
  const [proofContent, setProofContent] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submittedAt, setSubmittedAt] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch(`/api/questionnaires/${encodeURIComponent(token)}`)
      .then(async (res) => {
        const json = (await res.json()) as {
          questionnaire?: PortalPayload;
          error?: string;
        };
        if (!res.ok || !json.questionnaire) {
          throw new Error(json.error ?? `HTTP ${res.status}`);
        }
        if (!active) return;
        setData(json.questionnaire);
        setSubmittedAt(json.questionnaire.submittedAt);
        setAnswers(
          json.questionnaire.supplier.documents.map((doc) =>
            getDocumentChoices(doc),
          ),
        );
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Unable to load link.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token]);

  async function handleProofFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 120 * 1024) {
      setError('Proof attachment must be 120 KB or smaller.');
      return;
    }
    setError(null);
    setProofName(file.name);
    setProofContent(await file.text());
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!data) return;
    setSubmitting(true);
    setError(null);
    try {
      const disclosures = data.supplier.documents.map((doc, idx) => ({
        type: doc.type,
        must_stay_verifiable_years: doc.must_stay_verifiable_years,
        signature: answers[idx]?.signature ?? 'Undisclosed',
        transport: answers[idx]?.transport ?? 'Undisclosed',
      }));
      const res = await fetch(`/api/questionnaires/${encodeURIComponent(token)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          disclosures,
          proofName: proofName || undefined,
          proofContent: proofContent || undefined,
        }),
      });
      const json = (await res.json()) as { submittedAt?: string; error?: string };
      if (!res.ok) {
        throw new Error(json.error ?? `Submit failed (HTTP ${res.status}).`);
      }
      setSubmittedAt(json.submittedAt ?? new Date().toISOString());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Submission failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="app-header__top">
          <div className="app-brand">
            <div className="app-title-row">
              <h1 className="app-title">Supplier PQC Disclosure Portal</h1>
              <span className="assessed-pill">Single-Supplier Access</span>
            </div>
            <p className="app-notice">
              Scoped cryptographic disclosure form — only records for this vendor are accessible via this expiring link.
            </p>
          </div>
          <a href="/" className="import-btn" style={{ textDecoration: 'none' }}>
            Open Twin Console
          </a>
        </div>
      </header>

      <section className="card">
        {loading && <p className="detail-muted">Loading questionnaire…</p>}
        {error && (
          <div className="import-modal__error" role="alert">
            {error}
          </div>
        )}
        {data && (
          <form onSubmit={(e) => void handleSubmit(e)} className="v2-panel">
            <div className="detail-header">
              <div>
                <h2 className="detail-header__title">{data.supplierName}</h2>
                <div className="detail-header__meta">
                  <span>
                    Expires {data.expiresAt.slice(0, 16).replace('T', ' ')} UTC
                  </span>
                  {submittedAt && (
                    <span className="mosca-clear-tag">
                      Submitted {submittedAt.slice(0, 16).replace('T', ' ')}
                    </span>
                  )}
                </div>
              </div>
            </div>

            <div className="whatif-docs">
              {data.supplier.documents.map((doc, idx) => (
                <div key={`${doc.type}-${idx}`} className="whatif-doc-row">
                  <div className="whatif-doc-row__meta">
                    <strong>{doc.type}</strong>
                    <span className="whatif-doc-row__years">
                      {doc.must_stay_verifiable_years}y retention
                    </span>
                  </div>
                  <div className="whatif-doc-row__controls">
                    <label className="whatif-field">
                      <span>Signature algorithm</span>
                      <select
                        className="whatif-select"
                        value={answers[idx]?.signature ?? 'Undisclosed'}
                        onChange={(e) => {
                          const val = e.target.value as SignatureChoice;
                          setAnswers((prev) =>
                            prev.map((a, i) =>
                              i === idx ? { ...a, signature: val } : a,
                            ),
                          );
                        }}
                      >
                        {SIGNATURE_OPTIONS.map((opt) => (
                          <option key={opt} value={opt}>
                            {opt}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="whatif-field">
                      <span>Transport protocol</span>
                      <select
                        className="whatif-select"
                        value={answers[idx]?.transport ?? 'Undisclosed'}
                        onChange={(e) => {
                          const val = e.target.value as TransportChoice;
                          setAnswers((prev) =>
                            prev.map((a, i) =>
                              i === idx ? { ...a, transport: val } : a,
                            ),
                          );
                        }}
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
              ))}
            </div>

            <div className="whatif-doc-row">
              <label className="whatif-field">
                <span>Attach supporting proof (CBOM JSON, certificate, or attestation ≤ 120 KB)</span>
                <input
                  type="file"
                  accept=".json,.txt,.pem,.crt,.md"
                  onChange={(e) => void handleProofFile(e)}
                />
              </label>
              {proofName && (
                <span className="v2-result-detail">Attached: {proofName}</span>
              )}
            </div>

            <div>
              <button
                type="submit"
                className="v2-primary-btn"
                disabled={submitting}
              >
                {submitting ? 'Submitting…' : 'Submit Disclosure & Proof'}
              </button>
            </div>
          </form>
        )}
      </section>
    </div>
  );
}
