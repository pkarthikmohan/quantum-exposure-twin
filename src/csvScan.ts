export interface CsvDomainEntry {
  host: string;
  tier: 1 | 2;
  retentionYears: number;
}

export function parseDomainCsv(rawText: string, maxRows = 25): CsvDomainEntry[] {
  const lines = rawText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) return [];

  const splitRow = (line: string) =>
    line
      .split(',')
      .map((cell) => cell.trim().replace(/^"|"$/g, ''));

  let startIdx = 0;
  let hostCol = 0;
  let tierCol = -1;
  let retCol = -1;

  const firstCells = splitRow(lines[0]).map((c) => c.toLowerCase());
  const detectedHostCol = firstCells.findIndex((c) =>
    ['domain', 'host', 'hostname', 'url', 'endpoint'].includes(c),
  );
  if (detectedHostCol >= 0) {
    startIdx = 1;
    hostCol = detectedHostCol;
    tierCol = firstCells.findIndex((c) => c === 'tier');
    retCol = firstCells.findIndex((c) =>
      ['retention', 'retention_years', 'years'].includes(c),
    );
  }

  const seen = new Set<string>();
  const out: CsvDomainEntry[] = [];

  for (let i = startIdx; i < lines.length; i++) {
    const cells = splitRow(lines[i]);
    const rawHost = (cells[hostCol] ?? '')
      .replace(/^https?:\/\//i, '')
      .split('/')[0]
      .trim()
      .toLowerCase();
    if (!rawHost || !rawHost.includes('.') || seen.has(rawHost)) continue;
    seen.add(rawHost);

    const parsedTier =
      tierCol >= 0 && Number(cells[tierCol]) === 2 ? (2 as const) : (1 as const);
    const parsedRet =
      retCol >= 0 && Number.isFinite(Number(cells[retCol]))
        ? Math.max(1, Math.min(50, Math.round(Number(cells[retCol]))))
        : 10;

    out.push({
      host: rawHost,
      tier: parsedTier,
      retentionYears: parsedRet,
    });
    if (out.length >= maxRows) break;
  }

  return out;
}
