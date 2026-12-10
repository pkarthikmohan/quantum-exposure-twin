import { useMemo, useState } from 'react';
import rawData from './data/suppliers.json';
import { assessNetwork, type NetworkDataset } from './score';
import { NetworkMap } from './components/NetworkMap';
import { SupplierList, type SortMode } from './components/SupplierList';
import { SupplierDetail } from './components/SupplierDetail';

export function App() {
  const network = useMemo(
    () => assessNetwork(rawData as NetworkDataset),
    [],
  );

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [sortMode, setSortMode] = useState<SortMode>('upgrade');

  const selectedAssessment =
    selectedId !== null ? (network.byId[selectedId] ?? null) : null;

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="app-header__top">
          <div>
            <h1 className="app-title">Quantum-Readiness Network Map</h1>
            <p className="app-notice">
              All partner records and data classes below are synthetic and hand-written; every readiness band, confidence, and rank is computed live from the documents in <code>src/data/suppliers.json</code>.
            </p>
          </div>
          <div className="assessed-pill">
            Assessed on <strong>{network.assessedOn}</strong> · NIST FIPS 203 / 204 / 205 baseline
          </div>
        </div>
      </header>

      <main className="workspace-grid">
        <div className="col-left">
          <SupplierList
            suppliers={network.suppliers}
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
          />
          <SupplierDetail
            assessment={selectedAssessment}
            network={network}
            onSelect={setSelectedId}
            onClear={() => setSelectedId(null)}
          />
        </div>
      </main>
    </div>
  );
}

export default App;
