import { useEffect, useMemo, useState } from 'react';
import rawData from './data/suppliers.json';
import { assessNetwork, type NetworkDataset, type SupplierInput } from './score';
import { ImportModal } from './components/ImportModal';
import { NetworkMap } from './components/NetworkMap';
import { OrgAuthModal, type OrgProfile } from './components/OrgAuthModal';
import { SupplierList, type SortMode } from './components/SupplierList';
import { SupplierPortal } from './components/SupplierPortal';
import { V2Workbench } from './components/V2Workbench';
import {
  SupplierDetail,
  applyWhatIfOverrides,
  getDocumentChoices,
  type SignatureChoice,
  type TransportChoice,
  type WhatIfOverrides,
} from './components/SupplierDetail';

export function App() {
  const portalMatch =
    typeof window !== 'undefined'
      ? window.location.pathname.match(/^\/q\/([a-zA-Z0-9_-]+)\/?$/)
      : null;

  if (portalMatch) {
    return <SupplierPortal token={portalMatch[1]} />;
  }

  const defaultDataset = rawData as NetworkDataset;
  const [dataset, setDataset] = useState<NetworkDataset>(defaultDataset);
  const [datasetLabel, setDatasetLabel] = useState<string | null>(null);
  const [isImportOpen, setIsImportOpen] = useState(false);
  const [isOrgOpen, setIsOrgOpen] = useState(false);
  const [orgToken, setOrgToken] = useState<string | null>(() =>
    typeof window !== 'undefined' ? window.localStorage.getItem('qet_org_session') : null,
  );
  const [orgProfile, setOrgProfile] = useState<OrgProfile | null>(null);
  const [quantumHorizonYear, setQuantumHorizonYear] = useState<number>(2032);
  const [isQDaySimulating, setIsQDaySimulating] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (window.location.pathname.replace(/\/+$/, '') === '/v2') {
      window.history.replaceState({}, '', '/');
    }
  }, []);

  useEffect(() => {
    if (!orgToken) {
      setOrgProfile(null);
      return;
    }
    fetch('/api/auth/me', {
      headers: { Authorization: `Bearer ${orgToken}` },
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((data: { org?: OrgProfile | null } | null) => {
        if (data?.org) {
          setOrgProfile(data.org);
        } else {
          setOrgToken(null);
          window.localStorage.removeItem('qet_org_session');
        }
      })
      .catch(() => {
        // Ignore offline Vite dev check cleanly.
      });
  }, [orgToken]);

  useEffect(() => {
    if (!isQDaySimulating) return;
    const timer = window.setInterval(() => {
      setQuantumHorizonYear((prev) => (prev >= 2038 ? 2028 : prev + 1));
    }, 650);
    return () => window.clearInterval(timer);
  }, [isQDaySimulating]);

  const baselineNetwork = useMemo(
    () => assessNetwork(dataset),
    [dataset],
  );

  const [overrides, setOverrides] = useState<WhatIfOverrides>({});
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [sortMode, setSortMode] = useState<SortMode>('upgrade');

  const isWhatIfActive = Object.keys(overrides).length > 0;

  const activeDataset = useMemo(
    () => (isWhatIfActive ? applyWhatIfOverrides(dataset, overrides) : dataset),
    [dataset, overrides, isWhatIfActive],
  );

  const network = useMemo(
    () => (isWhatIfActive ? assessNetwork(activeDataset) : baselineNetwork),
    [activeDataset, baselineNetwork, isWhatIfActive],
  );

  const activeDatasetJson = useMemo(
    () => JSON.stringify(activeDataset, null, 2),
    [activeDataset],
  );
  const defaultDatasetJson = useMemo(
    () => JSON.stringify(defaultDataset, null, 2),
    [defaultDataset],
  );

  const selectedAssessment =
    selectedId !== null ? (network.byId[selectedId] ?? null) : null;
  const baselineAssessment =
    selectedId !== null ? (baselineNetwork.byId[selectedId] ?? null) : null;

  function handleDocOverrideChange(
    supplierId: string,
    docIndex: number,
    patch: { signature?: SignatureChoice; transport?: TransportChoice },
  ) {
    const baseSupplier = dataset.suppliers.find((s) => s.id === supplierId);
    const baseDoc = baseSupplier?.documents[docIndex];
    if (!baseDoc) return;

    const baseChoices = getDocumentChoices(baseDoc);

    setOverrides((prev) => {
      const prevSupplier = prev[supplierId] ?? {};
      const prevDoc = prevSupplier[docIndex] ?? {};
      const nextSig = patch.signature ?? prevDoc.signature ?? baseChoices.signature;
      const nextTrans = patch.transport ?? prevDoc.transport ?? baseChoices.transport;

      const nextSupplier = { ...prevSupplier };
      if (nextSig === baseChoices.signature && nextTrans === baseChoices.transport) {
        delete nextSupplier[docIndex];
      } else {
        nextSupplier[docIndex] = { signature: nextSig, transport: nextTrans };
      }

      const nextAll = { ...prev };
      if (Object.keys(nextSupplier).length === 0) {
        delete nextAll[supplierId];
      } else {
        nextAll[supplierId] = nextSupplier;
      }
      return nextAll;
    });
  }

  function handleResetWhatIf() {
    setOverrides({});
  }

  function handleApplyImport(imported: NetworkDataset) {
    setDataset(imported);
    setDatasetLabel('Imported dataset');
    setOverrides({});
    setSelectedId(null);
  }

  function handleResetDefaultDataset() {
    setDataset(defaultDataset);
    setDatasetLabel(null);
    setOverrides({});
    setSelectedId(null);
  }

  function handleStartBlankDataset() {
    setDataset({
      assessed_on: defaultDataset.assessed_on,
      suppliers: [],
    });
    setDatasetLabel('Custom blank stack');
    setOverrides({});
    setSelectedId(null);
  }

  function handleAddOrUpdateSupplier(incoming: SupplierInput) {
    setDataset((prev) => {
      const idx = prev.suppliers.findIndex((s) => s.id === incoming.id);
      const nextSuppliers =
        idx >= 0
          ? prev.suppliers.map((s, i) => (i === idx ? incoming : s))
          : [incoming, ...prev.suppliers];
      return {
        assessed_on: prev.assessed_on,
        suppliers: nextSuppliers,
      };
    });
    setDatasetLabel('Includes live scanned partner');
    setOverrides({});
    setSelectedId(incoming.id);
  }

  function handleLoadWorkspaceDataset(loaded: NetworkDataset, label: string) {
    setDataset(loaded);
    setDatasetLabel(`D1 workspace: ${label}`);
    setOverrides({});
    setSelectedId(null);
  }

  return (
    <div className="app-shell app-shell--v2">
      <header className="app-header">
        <div className="app-header__top">
          <div className="app-brand">
            <div className="app-title-row">
              <span className="app-logo-mark" aria-hidden="true">
                <svg viewBox="0 0 28 28" width="22" height="22" fill="none">
                  <path
                    d="M14 2.5L24.5 8.5V19.5L14 25.5L3.5 19.5V8.5L14 2.5Z"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinejoin="round"
                  />
                  <path
                    d="M14 2.5V14M14 14L24.5 19.5M14 14L3.5 19.5"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeOpacity="0.55"
                  />
                  <circle cx="14" cy="14" r="3" fill="currentColor" />
                </svg>
              </span>
              <h1 className="app-title">Quantum Exposure Twin</h1>
              <span className="v2-badge">Live · Edge TLS + D1</span>
              <span className="assessed-pill">
                Assessed on <strong>{network.assessedOn}</strong> · NIST FIPS 203 / 204 / 205 baseline
              </span>
            </div>
            <p className="app-notice">
              Combines live Cloudflare Workers TLS 1.3 ML-KEM probing, GitHub repo CBOM extraction, CycloneDX intake, and D1 persistence alongside deterministic supply-chain scoring.
            </p>
          </div>
          <div className="app-header__controls">
            <label className="horizon-control" htmlFor="quantum-horizon-slider">
              <span className="horizon-control__label">
                Quantum Horizon <strong>{quantumHorizonYear}</strong>
              </span>
              <input
                id="quantum-horizon-slider"
                type="range"
                className="horizon-slider"
                min={2028}
                max={2038}
                step={1}
                value={quantumHorizonYear}
                onChange={(e) => setQuantumHorizonYear(Number(e.target.value))}
              />
            </label>
            <button
              type="button"
              className="import-btn"
              onClick={() => setIsImportOpen(true)}
            >
              Import JSON / CBOM
            </button>
            <button
              type="button"
              className="import-btn"
              onClick={() => setIsOrgOpen(true)}
            >
              {orgProfile ? `Org: ${orgProfile.name}` : 'Org Login'}
            </button>
          </div>
        </div>
      </header>

      <V2Workbench
        network={network}
        activeDataset={activeDataset}
        quantumHorizonYear={quantumHorizonYear}
        v2Label={datasetLabel}
        authToken={orgToken}
        orgProfile={orgProfile}
        onAddOrUpdateSupplier={handleAddOrUpdateSupplier}
        onLoadWorkspaceDataset={handleLoadWorkspaceDataset}
        onResetDefaultDataset={handleResetDefaultDataset}
        onStartBlankDataset={handleStartBlankDataset}
      />

      {datasetLabel === 'Imported dataset' && (
        <div className="custom-dataset-banner" role="status">
          <span>
            Imported JSON / CBOM dataset active in memory ({network.suppliers.length}{' '}
            partner{network.suppliers.length === 1 ? '' : 's'}).
          </span>
          <button
            type="button"
            className="custom-dataset-banner__reset"
            onClick={handleResetDefaultDataset}
          >
            Reset to Default
          </button>
        </div>
      )}

      {isWhatIfActive && (
        <div className="whatif-banner" role="status">
          <span>What-if mode: edited evidence, not real data.</span>
          <button
            type="button"
            className="whatif-banner__reset"
            onClick={handleResetWhatIf}
          >
            Reset
          </button>
        </div>
      )}

      <main className="workspace-grid">
        <div className="col-left">
          <SupplierList
            suppliers={network.suppliers}
            assessedYear={network.assessedYear}
            quantumHorizonYear={quantumHorizonYear}
            sortMode={sortMode}
            onSortModeChange={setSortMode}
            selectedId={selectedId}
            onSelect={setSelectedId}
          />
        </div>

        <div className="col-right">
          <NetworkMap
            network={network}
            selectedId={selectedId}
            onSelect={setSelectedId}
            variant="v2"
            quantumHorizonYear={quantumHorizonYear}
            isQDaySimulating={isQDaySimulating}
            onToggleQDaySim={() => setIsQDaySimulating((prev) => !prev)}
          />
          <SupplierDetail
            assessment={selectedAssessment}
            baselineAssessment={baselineAssessment}
            network={network}
            quantumHorizonYear={quantumHorizonYear}
            isWhatIfActive={isWhatIfActive}
            onChangeWhatIf={handleDocOverrideChange}
            onResetWhatIf={handleResetWhatIf}
            onSelect={setSelectedId}
            onClear={() => setSelectedId(null)}
            authToken={orgToken}
          />
        </div>
      </main>

      <ImportModal
        isOpen={isImportOpen}
        initialJson={activeDatasetJson}
        defaultJson={defaultDatasetJson}
        assessedOn={defaultDataset.assessed_on}
        onApply={handleApplyImport}
        onClose={() => setIsImportOpen(false)}
      />

      <OrgAuthModal
        isOpen={isOrgOpen}
        org={orgProfile}
        authToken={orgToken}
        onAuthenticated={(token, org) => {
          setOrgToken(token);
          setOrgProfile(org);
          window.localStorage.setItem('qet_org_session', token);
          setIsOrgOpen(false);
        }}
        onUpdateOrg={(org) => setOrgProfile(org)}
        onLogout={() => {
          if (orgToken) {
            void fetch('/api/auth/logout', {
              method: 'POST',
              headers: { Authorization: `Bearer ${orgToken}` },
            });
          }
          setOrgToken(null);
          setOrgProfile(null);
          window.localStorage.removeItem('qet_org_session');
        }}
        onClose={() => setIsOrgOpen(false)}
      />
    </div>
  );
}

export default App;
