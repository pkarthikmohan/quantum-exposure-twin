import { useState } from 'react';

export interface OrgProfile {
  id: string;
  name: string;
  email: string;
  hasGithubToken: boolean;
}

interface OrgAuthModalProps {
  isOpen: boolean;
  org: OrgProfile | null;
  authToken: string | null;
  onAuthenticated: (token: string, org: OrgProfile) => void;
  onUpdateOrg: (org: OrgProfile) => void;
  onLogout: () => void;
  onClose: () => void;
}

export function OrgAuthModal({
  isOpen,
  org,
  authToken,
  onAuthenticated,
  onUpdateOrg,
  onLogout,
  onClose,
}: OrgAuthModalProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [orgName, setOrgName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [ghToken, setGhToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  if (!isOpen) return null;

  async function handleSubmitAuth(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setStatus(null);
    try {
      const endpoint =
        mode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const body =
        mode === 'register'
          ? { orgName, email, password }
          : { email, password };
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = (await res.json()) as {
        token?: string;
        org?: OrgProfile;
        error?: string;
      };
      if (!res.ok || !data.token || !data.org) {
        throw new Error(data.error ?? `Auth failed (HTTP ${res.status}).`);
      }
      onAuthenticated(data.token, data.org);
      setPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveGithubToken(e: React.FormEvent) {
    e.preventDefault();
    if (!authToken || !org) return;
    setBusy(true);
    setError(null);
    setStatus(null);
    try {
      const res = await fetch('/api/auth/github-token', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ token: ghToken }),
      });
      const data = (await res.json()) as {
        hasGithubToken?: boolean;
        error?: string;
      };
      if (!res.ok) {
        throw new Error(data.error ?? `Save failed (HTTP ${res.status}).`);
      }
      onUpdateOrg({ ...org, hasGithubToken: Boolean(data.hasGithubToken) });
      setGhToken('');
      setStatus(
        data.hasGithubToken
          ? 'Private GitHub token saved for your organisation.'
          : 'Private GitHub token cleared.',
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update token.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Organisation account"
      onClick={onClose}
    >
      <div className="import-modal" onClick={(e) => e.stopPropagation()}>
        <div className="import-modal__header">
          <div>
            <h2 className="section-heading">
              {org ? `Organisation: ${org.name}` : 'Organisation Login'}
            </h2>
            <p className="import-modal__sub">
              {org
                ? `Signed in as ${org.email}. Workspaces and private GitHub tokens are scoped to your organisation.`
                : 'Sign in or create an organisation before saving private company data or storing private GitHub tokens.'}
            </p>
          </div>
          <button type="button" className="clear-btn" onClick={onClose}>
            Close
          </button>
        </div>

        {error && (
          <div className="import-modal__error" role="alert">
            {error}
          </div>
        )}
        {status && (
          <div className="v2-db-status" role="status">
            {status}
          </div>
        )}

        {org ? (
          <form onSubmit={(e) => void handleSaveGithubToken(e)} className="v2-panel">
            <div className="v2-result-detail">
              Private GitHub token status:{' '}
              <strong>{org.hasGithubToken ? 'Configured' : 'Not set'}</strong>
            </div>
            <div className="v2-form-row">
              <input
                type="password"
                className="v2-input"
                placeholder="ghp_... (leave blank & save to clear)"
                value={ghToken}
                onChange={(e) => setGhToken(e.target.value)}
              />
              <button type="submit" className="v2-primary-btn" disabled={busy}>
                Save GitHub Token
              </button>
            </div>
            <div>
              <button
                type="button"
                className="clear-btn"
                onClick={() => {
                  onLogout();
                  onClose();
                }}
              >
                Sign out
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={(e) => void handleSubmitAuth(e)} className="v2-panel">
            <div className="detail-tabs v2-tabs">
              <button
                type="button"
                className={`detail-tab${mode === 'login' ? ' detail-tab--active' : ''}`}
                onClick={() => setMode('login')}
              >
                Sign in
              </button>
              <button
                type="button"
                className={`detail-tab${mode === 'register' ? ' detail-tab--active' : ''}`}
                onClick={() => setMode('register')}
              >
                Create Organisation
              </button>
            </div>

            {mode === 'register' && (
              <input
                type="text"
                className="v2-input"
                placeholder="Organisation name (e.g. Acme Security)"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                required
              />
            )}
            <input
              type="email"
              className="v2-input"
              placeholder="Work email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <input
              type="password"
              className="v2-input"
              placeholder="Password (min 8 chars)"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <div className="import-modal__footer">
              <button type="submit" className="import-apply-btn" disabled={busy}>
                {busy
                  ? 'Working…'
                  : mode === 'register'
                    ? 'Create Organisation'
                    : 'Sign in'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
