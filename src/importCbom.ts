import type {
  DocumentInput,
  DocumentSource,
  MigrationStatus,
  NetworkDataset,
  SignatureInput,
  SupplierInput,
  TransportInput,
} from './score';

export const HEALTHCARE_PRESET: NetworkDataset = {
  assessed_on: '2026-12-10',
  suppliers: [
    {
      id: 'auroracare-ehr',
      name: 'AuroraCare EHR',
      role: 'Hospital EHR vendor',
      tier: 1,
      business_weight: 5,
      sole_source: true,
      migration_status: 'none',
      data_classes: ['patient-safety', 'clinical-records', 'prescriptions'],
      depends_on: ['medtrust-idp'],
      documents: [
        {
          type: 'Patient Health Record',
          must_stay_verifiable_years: 25,
          signature: { algorithm: 'RSA-3072', disclosed: true },
          transport: { version: 'TLS 1.2', group: 'ECDHE-P256', disclosed: true },
          disclosed: true,
          source: 'supplier questionnaire',
        },
        {
          type: 'Prescription Audit Log',
          must_stay_verifiable_years: 15,
          signature: { algorithm: 'ECDSA P-256', disclosed: true },
          transport: { version: 'TLS 1.3', group: 'X25519', disclosed: true },
          disclosed: true,
          source: 'supplier questionnaire',
        },
      ],
    },
    {
      id: 'helixlab-api',
      name: 'HelixLab Cloud API',
      role: 'Cloud diagnostic lab API',
      tier: 1,
      business_weight: 4,
      sole_source: false,
      migration_status: 'not-disclosed',
      data_classes: ['lab-results', 'genomic-data'],
      depends_on: ['medtrust-idp'],
      documents: [
        {
          type: 'Lab Assay Certificate',
          must_stay_verifiable_years: 15,
          signature: { disclosed: false },
          transport: { disclosed: false },
          disclosed: false,
          source: 'none',
        },
        {
          type: 'Partner API',
          must_stay_verifiable_years: 7,
          signature: { algorithm: 'ML-DSA-65', disclosed: true },
          transport: { version: 'TLS 1.3', group: 'ML-KEM hybrid', disclosed: true },
          disclosed: true,
          source: 'public certificate',
        },
      ],
    },
    {
      id: 'medtrust-idp',
      name: 'MedTrust Identity',
      role: 'Shared Tier-2 Identity Provider',
      tier: 2,
      business_weight: 3,
      sole_source: true,
      migration_status: 'planned',
      data_classes: ['clinician-identity', 'device-identity'],
      depends_on: [],
      documents: [
        {
          type: 'Federated SSO Assertion',
          must_stay_verifiable_years: 10,
          signature: { algorithm: 'RSA-2048', disclosed: true },
          transport: { version: 'TLS 1.3', group: 'X25519', disclosed: true },
          disclosed: true,
          source: 'public certificate',
        },
        {
          type: 'Device Identity',
          must_stay_verifiable_years: 12,
          signature: { disclosed: false },
          transport: { disclosed: false },
          disclosed: false,
          source: 'none',
        },
      ],
    },
  ],
};

const VALID_MIGRATION_STATUSES: MigrationStatus[] = [
  'none',
  'planned',
  'in-progress',
  'complete',
  'not-disclosed',
];

const VALID_SOURCES: DocumentSource[] = [
  'supplier questionnaire',
  'public certificate',
  'none',
];

const OID_ALGORITHM_MAP: Array<{ prefix: string; label: string; kind: 'sig' | 'transport' }> = [
  { prefix: '2.16.840.1.101.3.4.3.17', label: 'ML-DSA-44', kind: 'sig' },
  { prefix: '2.16.840.1.101.3.4.3.18', label: 'ML-DSA-65', kind: 'sig' },
  { prefix: '2.16.840.1.101.3.4.3.19', label: 'ML-DSA-87', kind: 'sig' },
  { prefix: '2.16.840.1.101.3.4.3.2', label: 'SLH-DSA', kind: 'sig' },
  { prefix: '2.16.840.1.101.3.4.3.3', label: 'SLH-DSA', kind: 'sig' },
  { prefix: '2.16.840.1.101.3.4.4.1', label: 'ML-KEM-512', kind: 'transport' },
  { prefix: '2.16.840.1.101.3.4.4.2', label: 'ML-KEM-768', kind: 'transport' },
  { prefix: '2.16.840.1.101.3.4.4.3', label: 'ML-KEM-1024', kind: 'transport' },
  { prefix: '1.2.840.113549.1.1.', label: 'RSA-2048', kind: 'sig' },
  { prefix: '1.2.840.10045.', label: 'ECDSA P-256', kind: 'sig' },
  { prefix: '1.3.101.112', label: 'Ed25519', kind: 'sig' },
];

function slugifyId(name: string, index: number): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
  return base || `supplier-${index + 1}`;
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return typeof val === 'object' && val !== null && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function validateNativeDataset(
  root: Record<string, unknown>,
  defaultAssessedOn: string,
): NetworkDataset {
  const rawSuppliers = root.suppliers;
  if (!Array.isArray(rawSuppliers) || rawSuppliers.length === 0) {
    throw new Error('Native JSON must contain a non-empty "suppliers" array.');
  }

  const assessedOn =
    typeof root.assessed_on === 'string' && /^\d{4}-\d{2}-\d{2}/.test(root.assessed_on)
      ? root.assessed_on.slice(0, 10)
      : defaultAssessedOn;

  const suppliers: SupplierInput[] = rawSuppliers.map((raw, sIdx) => {
    const rec = asRecord(raw);
    if (!rec) {
      throw new Error(`Supplier at index ${sIdx} must be an object.`);
    }
    const name =
      typeof rec.name === 'string' && rec.name.trim()
        ? rec.name.trim()
        : typeof rec.id === 'string' && rec.id.trim()
          ? rec.id.trim()
          : '';
    if (!name) {
      throw new Error(`Supplier at index ${sIdx} is missing a "name" field.`);
    }

    const id =
      typeof rec.id === 'string' && rec.id.trim()
        ? rec.id.trim()
        : slugifyId(name, sIdx);

    if (!Array.isArray(rec.documents) || rec.documents.length === 0) {
      throw new Error(`Supplier "${name}" must have a non-empty "documents" array.`);
    }

    const migrationStatus: MigrationStatus = VALID_MIGRATION_STATUSES.includes(
      rec.migration_status as MigrationStatus,
    )
      ? (rec.migration_status as MigrationStatus)
      : 'not-disclosed';

    const documents: DocumentInput[] = rec.documents.map((rawDoc, dIdx) => {
      const dRec = asRecord(rawDoc);
      if (!dRec) {
        throw new Error(`Document #${dIdx + 1} on "${name}" must be an object.`);
      }
      const docType =
        typeof dRec.type === 'string' && dRec.type.trim()
          ? dRec.type.trim()
          : `Document ${dIdx + 1}`;
      const yearsRaw = Number(dRec.must_stay_verifiable_years);
      if (!Number.isFinite(yearsRaw) || yearsRaw < 0) {
        throw new Error(
          `Document "${docType}" on "${name}" has invalid "must_stay_verifiable_years".`,
        );
      }

      const sigRec = asRecord(dRec.signature);
      const transRec = asRecord(dRec.transport);

      const sigDisclosed = Boolean(sigRec?.disclosed);
      const transDisclosed = Boolean(transRec?.disclosed);

      const signature: SignatureInput = sigDisclosed
        ? {
            disclosed: true,
            algorithm:
              typeof sigRec?.algorithm === 'string' && sigRec.algorithm.trim()
                ? sigRec.algorithm.trim()
                : 'Undisclosed',
          }
        : { disclosed: false };

      const transport: TransportInput = transDisclosed
        ? {
            disclosed: true,
            version:
              typeof transRec?.version === 'string' && transRec.version.trim()
                ? transRec.version.trim()
                : 'TLS 1.2',
            group:
              typeof transRec?.group === 'string' && transRec.group.trim()
                ? transRec.group.trim()
                : 'classical',
          }
        : { disclosed: false };

      const disclosed =
        typeof dRec.disclosed === 'boolean'
          ? dRec.disclosed && (signature.disclosed || transport.disclosed)
          : signature.disclosed || transport.disclosed;

      const source: DocumentSource = VALID_SOURCES.includes(
        dRec.source as DocumentSource,
      )
        ? (dRec.source as DocumentSource)
        : disclosed
          ? 'supplier questionnaire'
          : 'none';

      return {
        type: docType,
        must_stay_verifiable_years: yearsRaw,
        signature,
        transport,
        disclosed,
        source,
      };
    });

    return {
      id,
      name,
      role:
        typeof rec.role === 'string' && rec.role.trim()
          ? rec.role.trim()
          : 'External partner',
      tier:
        typeof rec.tier === 'number' && Number.isFinite(rec.tier)
          ? rec.tier
          : 1,
      business_weight:
        typeof rec.business_weight === 'number' &&
        Number.isFinite(rec.business_weight)
          ? rec.business_weight
          : 3,
      sole_source: Boolean(rec.sole_source),
      migration_status: migrationStatus,
      data_classes: Array.isArray(rec.data_classes)
        ? rec.data_classes.filter((x): x is string => typeof x === 'string')
        : ['partner-data'],
      depends_on: Array.isArray(rec.depends_on)
        ? rec.depends_on.filter((x): x is string => typeof x === 'string')
        : [],
      documents,
    };
  });

  return {
    assessed_on: assessedOn,
    suppliers,
  };
}

function resolveOidLabel(oid: string): { label: string; kind: 'sig' | 'transport' } | null {
  const clean = oid.trim();
  if (!clean) return null;
  for (const entry of OID_ALGORITHM_MAP) {
    if (clean === entry.prefix || clean.startsWith(entry.prefix)) {
      return { label: entry.label, kind: entry.kind };
    }
  }
  return null;
}

function classifySignatureSignal(text: string): SignatureInput | null {
  const upper = text.toUpperCase();
  const hasUndisclosed = upper.includes('UNDISCLOSED') || upper === 'UNKNOWN';
  if (hasUndisclosed && !upper.includes('ML-DSA') && !upper.includes('RSA')) {
    return null;
  }

  const hasMlDsa = upper.includes('ML-DSA') || upper.includes('DILITHIUM') || upper.includes('FIPS 204');
  const hasSlhDsa = upper.includes('SLH-DSA') || upper.includes('SPHINCS') || upper.includes('FIPS 205');
  const hasClassical =
    upper.includes('RSA') ||
    upper.includes('ECDSA') ||
    upper.includes('ED25519') ||
    upper.includes('P-256') ||
    upper.includes('P-384') ||
    upper.includes('P-521');

  if (upper.includes('HYBRID') && (hasMlDsa || hasSlhDsa)) {
    return { disclosed: true, algorithm: `${hasSlhDsa ? 'SLH-DSA' : 'ML-DSA-65'} + ECDSA (hybrid)` };
  }
  if ((hasMlDsa || hasSlhDsa) && hasClassical) {
    return { disclosed: true, algorithm: `${hasSlhDsa ? 'SLH-DSA' : 'ML-DSA-65'} + ECDSA (hybrid)` };
  }
  if (hasMlDsa) {
    const m = text.match(/ML-DSA-\d+/i);
    return { disclosed: true, algorithm: m ? m[0].toUpperCase() : 'ML-DSA-65' };
  }
  if (hasSlhDsa) {
    const m = text.match(/SLH-DSA[^\s,)]*/i);
    return { disclosed: true, algorithm: m ? m[0] : 'SLH-DSA-128f' };
  }
  if (upper.includes('RSA')) {
    const m = text.match(/RSA[-_\s]?\d{3,4}/i);
    return { disclosed: true, algorithm: m ? m[0].replace(/[_\s]/g, '-').toUpperCase() : 'RSA-2048' };
  }
  if (upper.includes('ECDSA') || upper.includes('P-256') || upper.includes('P-384') || upper.includes('P-521')) {
    return { disclosed: true, algorithm: 'ECDSA P-256' };
  }
  if (upper.includes('ED25519')) {
    return { disclosed: true, algorithm: 'Ed25519' };
  }
  return null;
}

function classifyTransportSignal(text: string): TransportInput | null {
  const upper = text.toUpperCase();
  const hasMlKem =
    upper.includes('ML-KEM') ||
    upper.includes('MLKEM') ||
    upper.includes('KYBER') ||
    upper.includes('FIPS 203');
  const hasTls13 = upper.includes('TLS 1.3') || upper.includes('TLSV1.3') || upper.includes('TLS1.3') || upper.includes('1.3');
  const hasTls12 = upper.includes('TLS 1.2') || upper.includes('TLSV1.2') || upper.includes('TLS1.2') || upper.includes('1.2');
  const hasTlsAny = upper.includes('TLS') || upper.includes('ECDHE') || upper.includes('X25519') || upper.includes('DHE');

  if (hasMlKem) {
    return {
      disclosed: true,
      version: 'TLS 1.3',
      group: upper.includes('1024') ? 'X25519MLKEM1024' : 'ML-KEM hybrid',
    };
  }
  if (hasTls13 && !hasMlKem) {
    const group = upper.includes('P-256') || upper.includes('ECDHE') ? 'ECDHE-P256' : 'X25519';
    return { disclosed: true, version: 'TLS 1.3', group };
  }
  if (hasTls12 || hasTlsAny) {
    return {
      disclosed: true,
      version: 'TLS 1.2',
      group: upper.includes('X25519') ? 'X25519' : 'ECDHE-P256',
    };
  }
  return null;
}

function getPropertyValue(comp: Record<string, unknown>, keyPattern: RegExp): string | null {
  const props = comp.properties;
  if (!Array.isArray(props)) return null;
  for (const item of props) {
    const rec = asRecord(item);
    if (rec && typeof rec.name === 'string' && keyPattern.test(rec.name) && rec.value !== undefined) {
      return String(rec.value);
    }
  }
  return null;
}

interface ParsedCryptoEntry {
  supplierName: string;
  bomRef?: string;
  docType: string;
  years: number;
  source: DocumentSource;
  sig: SignatureInput | null;
  trans: TransportInput | null;
  explicitUndisclosed: boolean;
  roleHint?: string;
  tierHint?: number;
  weightHint?: number;
  soleSourceHint?: boolean;
  migrationHint?: MigrationStatus;
  dataClasses: string[];
}

function parseCycloneDxDataset(
  root: Record<string, unknown>,
  defaultAssessedOn: string,
): NetworkDataset {
  const rawComponents = root.components;
  if (!Array.isArray(rawComponents) || rawComponents.length === 0) {
    throw new Error('CBOM JSON must include a non-empty "components" array.');
  }

  const meta = asRecord(root.metadata);
  const metaTs = typeof meta?.timestamp === 'string' ? meta.timestamp.slice(0, 10) : '';
  const assessedOn = /^\d{4}-\d{2}-\d{2}$/.test(metaTs) ? metaTs : defaultAssessedOn;
  const assessedYear = Number(assessedOn.slice(0, 4)) || 2026;
  const metaComp = asRecord(meta?.component);
  const fallbackVendorName =
    typeof metaComp?.name === 'string' && metaComp.name.trim()
      ? metaComp.name.trim()
      : 'Imported CBOM Target';

  const componentIndex = new Map<string, Record<string, unknown>>();
  for (const rawComp of rawComponents) {
    const comp = asRecord(rawComp);
    if (comp && typeof comp['bom-ref'] === 'string') {
      componentIndex.set(comp['bom-ref'], comp);
    }
  }

  const refToSupplier = new Map<string, string>();
  for (const rawComp of rawComponents) {
    const comp = asRecord(rawComp);
    if (!comp) continue;
    const ref = typeof comp['bom-ref'] === 'string' ? comp['bom-ref'] : '';
    const supRec = asRecord(comp.supplier);
    const supName =
      typeof supRec?.name === 'string' && supRec.name.trim()
        ? supRec.name.trim()
        : typeof comp.publisher === 'string' && comp.publisher.trim()
          ? comp.publisher.trim()
          : typeof comp.group === 'string' && comp.group.trim()
            ? comp.group.trim()
            : typeof comp.name === 'string' && comp.type !== 'cryptographic-asset' && !comp.cryptoProperties
              ? comp.name.trim()
              : '';
    if (ref && supName) {
      refToSupplier.set(ref, supName);
    }
  }

  const dependenciesRaw = Array.isArray(root.dependencies) ? root.dependencies : [];
  const entries: ParsedCryptoEntry[] = [];

  for (const rawComp of rawComponents) {
    const comp = asRecord(rawComp);
    if (!comp) continue;

    const cp = asRecord(comp.cryptoProperties);
    const ap = asRecord(cp?.algorithmProperties);
    const pp = asRecord(cp?.protocolProperties);
    const certp = asRecord(cp?.certificateProperties);
    const compName = typeof comp.name === 'string' ? comp.name.trim() : 'Crypto Asset';

    const oidText = typeof cp?.oid === 'string' ? cp.oid.trim() : '';
    const oidInfo = resolveOidLabel(oidText);

    const cipherTextParts: string[] = [];
    if (Array.isArray(pp?.cipherSuites)) {
      for (const cs of pp.cipherSuites) {
        const csRec = asRecord(cs);
        if (typeof csRec?.name === 'string') cipherTextParts.push(csRec.name);
        if (Array.isArray(csRec?.algorithms)) {
          for (const algRef of csRec.algorithms) {
            if (typeof algRef === 'string') {
              const target = componentIndex.get(algRef);
              const tName = typeof target?.name === 'string' ? target.name : algRef;
              cipherTextParts.push(tName);
            }
          }
        }
      }
    }

    const certSigRef =
      typeof certp?.signatureAlgorithmRef === 'string'
        ? componentIndex.get(certp.signatureAlgorithmRef)
        : null;

    const textTokens = [
      typeof ap?.algorithmName === 'string' ? ap.algorithmName : '',
      typeof ap?.variant === 'string' ? ap.variant : '',
      typeof ap?.name === 'string' ? ap.name : '',
      typeof ap?.parameterSetIdentifier === 'string' ? ap.parameterSetIdentifier : '',
      oidInfo?.label ?? '',
      typeof pp?.type === 'string' && typeof pp?.version === 'string'
        ? `${pp.type} ${pp.version}`
        : typeof pp?.version === 'string'
          ? `TLS ${pp.version}`
          : '',
      ...cipherTextParts,
      typeof certSigRef?.name === 'string' ? certSigRef.name : '',
      compName,
    ].filter(Boolean);

    const combinedText = textTokens.join(' ');
    const isCryptoCandidate =
      comp.type === 'cryptographic-asset' ||
      cp !== null ||
      classifySignatureSignal(combinedText) !== null ||
      classifyTransportSignal(combinedText) !== null;

    if (!isCryptoCandidate) continue;

    const primitive = typeof ap?.primitive === 'string' ? ap.primitive.toLowerCase() : '';
    const assetType = typeof cp?.assetType === 'string' ? cp.assetType.toLowerCase() : '';

    let sig: SignatureInput | null = null;
    let trans: TransportInput | null = null;

    if (oidInfo?.kind === 'sig') {
      sig = classifySignatureSignal(`${oidInfo.label} ${combinedText}`);
    } else if (oidInfo?.kind === 'transport') {
      trans = classifyTransportSignal(`${oidInfo.label} ${combinedText}`);
    }

    if (!sig && primitive !== 'kem' && primitive !== 'key-agree' && assetType !== 'protocol') {
      sig = classifySignatureSignal(combinedText);
    }
    if (!sig && (primitive === 'signature' || assetType === 'certificate')) {
      sig = classifySignatureSignal(combinedText);
    }
    if (!trans) {
      trans = classifyTransportSignal(combinedText);
    }

    const explicitUndisclosed =
      /undisclosed|unknown/i.test(combinedText) && sig === null && trans === null;

    const supRec = asRecord(comp.supplier);
    const propSup = getPropertyValue(comp, /^supplier$/i);
    const supplierName =
      (typeof supRec?.name === 'string' && supRec.name.trim()) ||
      (propSup && propSup.trim()) ||
      (typeof comp.publisher === 'string' && comp.publisher.trim()) ||
      (typeof comp.group === 'string' && comp.group.trim()) ||
      fallbackVendorName;

    const retProp = getPropertyValue(comp, /retention|verifiable_years|must_stay_verifiable_years/i);
    let years = retProp ? Number(retProp) : NaN;
    if (!Number.isFinite(years) && typeof certp?.notValidAfter === 'string') {
      const expYear = Number(certp.notValidAfter.slice(0, 4));
      if (Number.isFinite(expYear) && expYear > assessedYear) {
        years = expYear - assessedYear;
      }
    }
    if (!Number.isFinite(years) || years <= 0) {
      years = 10;
    }

    const tierProp = getPropertyValue(comp, /^tier$/i);
    const weightProp = getPropertyValue(comp, /business_weight|weight/i);
    const roleProp = getPropertyValue(comp, /^role$/i);
    const migProp = getPropertyValue(comp, /migration/i);
    const dcProp = getPropertyValue(comp, /data_class/i);
    const soleProp = getPropertyValue(comp, /sole_source/i);

    entries.push({
      supplierName,
      bomRef: typeof comp['bom-ref'] === 'string' ? comp['bom-ref'] : undefined,
      docType: getPropertyValue(comp, /doc_?type/i) ?? compName,
      years,
      source: assetType === 'certificate' ? 'public certificate' : explicitUndisclosed ? 'none' : 'supplier questionnaire',
      sig,
      trans,
      explicitUndisclosed,
      roleHint: roleProp ?? undefined,
      tierHint: tierProp && Number.isFinite(Number(tierProp)) ? Number(tierProp) : undefined,
      weightHint: weightProp && Number.isFinite(Number(weightProp)) ? Number(weightProp) : undefined,
      soleSourceHint: soleProp ? soleProp.toLowerCase() === 'true' : undefined,
      migrationHint:
        migProp && VALID_MIGRATION_STATUSES.includes(migProp as MigrationStatus)
          ? (migProp as MigrationStatus)
          : undefined,
      dataClasses: dcProp
        ? dcProp
            .split(',')
            .map((x) => x.trim())
            .filter(Boolean)
        : [],
    });
  }

  if (entries.length === 0) {
    throw new Error(
      'CBOM components did not contain any recognizable cryptographic assets, OIDs, or algorithms.',
    );
  }

  // Group parsed crypto entries by supplier and combine matching signature/transport leaves cleanly.
  const grouped = new Map<string, ParsedCryptoEntry[]>();
  for (const entry of entries) {
    const list = grouped.get(entry.supplierName) ?? [];
    list.push(entry);
    grouped.set(entry.supplierName, list);
  }

  const supplierNames = Array.from(grouped.keys());
  const supplierIdByName = new Map<string, string>();
  supplierNames.forEach((name, idx) => {
    supplierIdByName.set(name, slugifyId(name, idx));
  });

  const supplierDepsByName = new Map<string, Set<string>>();
  for (const rawDep of dependenciesRaw) {
    const dep = asRecord(rawDep);
    if (!dep || typeof dep.ref !== 'string' || !Array.isArray(dep.dependsOn)) continue;
    const fromSupplier =
      refToSupplier.get(dep.ref) ??
      entries.find((e) => e.bomRef === dep.ref)?.supplierName;
    if (!fromSupplier) continue;
    for (const targetRef of dep.dependsOn) {
      if (typeof targetRef !== 'string') continue;
      const toSupplier =
        refToSupplier.get(targetRef) ??
        entries.find((e) => e.bomRef === targetRef)?.supplierName;
      if (toSupplier && toSupplier !== fromSupplier) {
        const set = supplierDepsByName.get(fromSupplier) ?? new Set<string>();
        const targetId = supplierIdByName.get(toSupplier);
        if (targetId) set.add(targetId);
        supplierDepsByName.set(fromSupplier, set);
      }
    }
  }

  const suppliers: SupplierInput[] = supplierNames.map((name, idx) => {
    const groupEntries = grouped.get(name) ?? [];
    const completeOrMixed: ParsedCryptoEntry[] = [];
    const sigOnly: ParsedCryptoEntry[] = [];
    const transOnly: ParsedCryptoEntry[] = [];

    for (const item of groupEntries) {
      if (item.sig && !item.trans && !item.explicitUndisclosed) {
        sigOnly.push(item);
      } else if (item.trans && !item.sig && !item.explicitUndisclosed) {
        transOnly.push(item);
      } else {
        completeOrMixed.push(item);
      }
    }

    const documents: DocumentInput[] = [];

    for (const item of completeOrMixed) {
      const sig: SignatureInput = item.sig ?? { disclosed: false };
      const trans: TransportInput = item.trans ?? { disclosed: false };
      const disclosed = !item.explicitUndisclosed && (sig.disclosed || trans.disclosed);
      documents.push({
        type: item.docType,
        must_stay_verifiable_years: item.years,
        signature: sig,
        transport: trans,
        disclosed,
        source: disclosed ? item.source : 'none',
      });
    }

    const pairCount = Math.min(sigOnly.length, transOnly.length);
    for (let i = 0; i < pairCount; i++) {
      const s = sigOnly[i];
      const t = transOnly[i];
      documents.push({
        type: s.docType === t.docType ? s.docType : `${s.docType} / ${t.docType}`,
        must_stay_verifiable_years: Math.max(s.years, t.years),
        signature: s.sig ?? { disclosed: false },
        transport: t.trans ?? { disclosed: false },
        disclosed: true,
        source: s.source === 'public certificate' || t.source === 'public certificate'
          ? 'public certificate'
          : 'supplier questionnaire',
      });
    }

    for (const rem of sigOnly.slice(pairCount)) {
      documents.push({
        type: rem.docType,
        must_stay_verifiable_years: rem.years,
        signature: rem.sig ?? { disclosed: false },
        transport: { disclosed: false },
        disclosed: Boolean(rem.sig?.disclosed),
        source: rem.source,
      });
    }

    for (const rem of transOnly.slice(pairCount)) {
      documents.push({
        type: rem.docType,
        must_stay_verifiable_years: rem.years,
        signature: { disclosed: false },
        transport: rem.trans ?? { disclosed: false },
        disclosed: Boolean(rem.trans?.disclosed),
        source: rem.source,
      });
    }

    const firstTier = groupEntries.find((e) => e.tierHint !== undefined)?.tierHint;
    const firstWeight = groupEntries.find((e) => e.weightHint !== undefined)?.weightHint;
    const firstRole = groupEntries.find((e) => e.roleHint !== undefined)?.roleHint;
    const firstSole = groupEntries.find((e) => e.soleSourceHint !== undefined)?.soleSourceHint;
    const firstMig = groupEntries.find((e) => e.migrationHint !== undefined)?.migrationHint;

    const hasAllPqc = documents.every(
      (d) =>
        d.disclosed &&
        d.signature.disclosed &&
        d.transport.disclosed &&
        /ML-DSA|SLH-DSA/i.test(d.signature.algorithm ?? '') &&
        !/hybrid/i.test(d.signature.algorithm ?? '') &&
        /ML-KEM/i.test(d.transport.group ?? ''),
    );
    const hasSomeTls13 = documents.some((d) =>
      (d.transport.version ?? '').includes('1.3'),
    );

    const migrationStatus: MigrationStatus =
      firstMig ?? (hasAllPqc ? 'complete' : hasSomeTls13 ? 'planned' : 'not-disclosed');

    const dataClasses = Array.from(
      new Set(groupEntries.flatMap((e) => e.dataClasses)),
    );

    return {
      id: supplierIdByName.get(name) ?? slugifyId(name, idx),
      name,
      role: firstRole ?? 'CBOM-assessed partner',
      tier: firstTier ?? 1,
      business_weight: firstWeight ?? 4,
      sole_source: firstSole ?? false,
      migration_status: migrationStatus,
      data_classes: dataClasses.length > 0 ? dataClasses : ['cbom-asset'],
      depends_on: Array.from(supplierDepsByName.get(name) ?? []),
      documents,
    };
  });

  return {
    assessed_on: assessedOn,
    suppliers,
  };
}

// Parses either native suppliers.json format or a CycloneDX-style CBOM JSON snippet into a validated NetworkDataset.
export function parseImportedJsonOrCbom(
  rawText: string,
  defaultAssessedOn = '2026-12-10',
): NetworkDataset {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON syntax';
    throw new Error(`Malformed JSON: ${msg}`);
  }

  if (Array.isArray(parsed)) {
    const first = asRecord(parsed[0]);
    if (first && ('documents' in first || 'tier' in first)) {
      return validateNativeDataset({ suppliers: parsed }, defaultAssessedOn);
    }
    if (first && ('cryptoProperties' in first || first.type === 'cryptographic-asset')) {
      return parseCycloneDxDataset({ components: parsed }, defaultAssessedOn);
    }
    throw new Error(
      'JSON array must contain supplier records or CycloneDX cryptographic components.',
    );
  }

  const root = asRecord(parsed);
  if (!root) {
    throw new Error('Root JSON value must be an object.');
  }

  if ('suppliers' in root) {
    return validateNativeDataset(root, defaultAssessedOn);
  }

  if (root.bomFormat === 'CycloneDX' || 'components' in root) {
    return parseCycloneDxDataset(root, defaultAssessedOn);
  }

  if ('cryptoProperties' in root) {
    return parseCycloneDxDataset({ components: [root] }, defaultAssessedOn);
  }

  throw new Error(
    'Unrecognized JSON format. Provide either a "suppliers" dataset or a CycloneDX CBOM with "components".',
  );
}
