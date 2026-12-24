// Parses FIRST EPSS API responses and builds lookup batches.
// EPSS gives the probability (0 to 1) that a CVE is exploited in the next 30 days.

export const EPSS_BATCH_SIZE = 100;

/** Splits CVE IDs into batches of at most EPSS_BATCH_SIZE, de-duplicated. */
export function buildEpssBatches(cveIds, size = EPSS_BATCH_SIZE) {
  const unique = [...new Set(cveIds.map((id) => String(id).toUpperCase()))];
  const batches = [];
  for (let i = 0; i < unique.length; i += size) {
    batches.push(unique.slice(i, i + size));
  }
  return batches;
}

/**
 * Builds a Map from CVE ID to EPSS score.
 * The API returns scores as strings, so they are converted and range-checked.
 * Values outside 0 to 1 or non-numeric are skipped.
 * @returns {Map<string, {epss: number, percentile: number|null, date: string|null}>}
 */
export function parseEpssResponse(json) {
  const result = new Map();
  for (const row of json?.data || []) {
    const cveId = String(row.cve ?? "").trim().toUpperCase();
    const epss = Number(row.epss);
    if (!cveId || !Number.isFinite(epss) || epss < 0 || epss > 1) continue;
    const pct = Number(row.percentile);
    result.set(cveId, {
      epss,
      percentile: Number.isFinite(pct) ? pct : null,
      date: typeof row.date === "string" ? row.date : null,
    });
  }
  return result;
}
