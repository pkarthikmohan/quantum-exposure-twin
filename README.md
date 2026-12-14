# Quantum Exposure Twin

A synthetic supplier cryptographic risk register that evaluates quantum-readiness per signed record, keeps missing evidence explicit as a range rather than a guess, and maps downstream supply-chain exposure across partner dependencies.

## How to run

```bash
npm install
npm run dev
```

Open the local URL printed by Vite (default `http://localhost:5173`).
To type-check and build a production bundle:

```bash
npm run build
```

## Synthetic seed data

All eight partners, roles, dependency links, documents, and data classes in [`src/data/suppliers.json`](src/data/suppliers.json) are **synthetic and hand-written** for demonstration. No real company names, live endpoints, certificates, or third-party datasets are included. Every readiness band, confidence value, exposure score, and priority rank on screen is computed at runtime from `src/data/suppliers.json` inside [`src/score.ts`](src/score.ts).

## Scoring formula in plain words

1. **Per document (two separate signals).**
   - **Signature score:** `1` for NIST FIPS 204/205 post-quantum signatures (`ML-DSA`, `SLH-DSA`), `0.5` for a hybrid signature, `0` for RSA or elliptic-curve signatures (`ECDSA`), or `null` when undisclosed.
   - **Transport score:** `1` for TLS 1.3 with an ML-KEM hybrid key-exchange group (NIST FIPS 203), `0.5` for TLS 1.3 with a classical group when the supplier's `migration_status` is `planned`, `in-progress`, or `complete`, `0` for any other classical transport, or `null` when undisclosed. Transport is read strictly from disclosed document entries in `src/data/suppliers.json` (or in-memory what-if edits)—there is **no live TLS or endpoint scanning**—and `ML-KEM` hybrid groups receive the full transport score (`1`).
   - **Document score:** `10 × (0.5 × signature + 0.5 × transport)`, or `null` when both signals are undisclosed.
2. **Per supplier readiness band `[low, high]`.**
   - **Low bound:** average of all document scores, counting undisclosed documents as `0`.
   - **High bound:** average of all document scores, counting undisclosed documents as the highest disclosed score of that same document type anywhere in the network (or `10` if no partner has disclosed that type).
   - **Confidence:** disclosed documents divided by total documents.
3. **Business exposure and two priority rankings.**
   - **Record lifetime factor:** longest `must_stay_verifiable_years` across the supplier's documents divided by `10`, clamped to `[1, 3]`.
   - **Criticality:** `business_weight + 1.5 × (number of downstream dependents) + (2 if sole_source)`.
   - **Migration difficulty (1–5) and factor (1.0–2.0):** starts at `1`, adds `1` each for RSA/ECDSA signing, classical-only transport, device/firmware identity scope, partner API scope, and missing/not-disclosed migration status (clamped at `5`), then maps to `1 + (difficulty − 1) / 4`.
   - **Exposure:** `criticality × lifetime_factor × migration_factor`.
   - **Upgrade now:** `exposure × confidence` (confirmed classical risk that should migrate immediately).
   - **Go ask now:** `exposure × (1 − confidence)` (high-exposure unknowns that need discovery questions first).

### Simplifications noted

- Classical-only transport counts any disclosed endpoint without an ML-KEM hybrid group—including TLS 1.3 with classical `X25519` (Meridian exposure `12.0`, Kestrel exposure `10.5`)—because `X25519` is still classical cryptography.
- Device/firmware identity scope checks both `data_classes` (`"device-identity"`) and document types matching device/firmware so Tier-1 hardware partners carrying device identity flows are accounted for even if a `Device Identity` document row is absent.
- Readiness ordering sorts by `low` descending, then `confidence` descending, then `high` descending, placing lowest-certainty classical partners at the bottom.
- Displayed tenths use round-half-to-even so midpoints (`1.25`, `6.25`, `36.75`) format deterministically.

## What-if simulation

Selecting any partner in the detail panel opens an in-memory **What-if** panel with per-document **Signature** (`ML-DSA`, `SLH-DSA`, `Hybrid`, `ECDSA/RSA`, `Undisclosed`) and **Transport** (`TLS 1.3 + ML-KEM hybrid`, `TLS 1.3 classical`, `Other classical`, `Undisclosed`) dropdowns:

- Changing any dropdown copies the dataset in memory (never mutating `src/data/suppliers.json`), re-runs `assessNetwork`, and updates the ranked list, SVG network map, readiness bands, confidence ratios, and both priority rankings live.
- A live **before → after** summary compares the baseline vs. edited readiness band, confidence, `Upgrade now` rank, and `Go ask now` rank.
- While edits are active, a banner appears (`What-if mode: edited evidence, not real data.`). Clicking **Reset** restores baseline values; state is in memory only with no persistence.

## What is not built

- No authentication, user accounts, database, or persistence layer.
- No live TLS or endpoint scanning, certificate fetching, or network calls—transport posture is read from disclosed document records (where `TLS 1.3` + `ML-KEM` hybrid is scored `1`).
- No CBOM, SBOM, or PDF questionnaire ingestion or parsing.
- No machine-learning model or automated discovery crawler.
- No public deployment or hosted demo endpoint.
