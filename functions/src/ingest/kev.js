// Parses the CISA Known Exploited Vulnerabilities (KEV) JSON catalog.
// Only confirmed-exploited CVEs appear here. Fetching happens elsewhere.

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;

/** Parses a YYYY-MM-DD string as a UTC date. Returns null when missing or invalid. */
export function parseKevDate(value) {
  if (!value || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const date = new Date(value + "T00:00:00Z");
  return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * Builds a Map from CVE ID to KEV details.
 * Entries with a malformed CVE ID are skipped.
 * @returns {Map<string, {dueDate: Date|null, dateAdded: Date|null, vendor: string, product: string, ransomwareKnown: boolean}>}
 */
export function parseKevCatalog(json) {
  const result = new Map();
  for (const entry of json?.vulnerabilities || []) {
    const cveId = String(entry.cveID ?? "").trim().toUpperCase();
    if (!CVE_PATTERN.test(cveId)) continue;
    result.set(cveId, {
      dueDate: parseKevDate(entry.dueDate),
      dateAdded: parseKevDate(entry.dateAdded),
      vendor: String(entry.vendorProject ?? "").toLowerCase(),
      product: String(entry.product ?? "").toLowerCase(),
      ransomwareKnown: entry.knownRansomwareCampaignUse === "Known",
    });
  }
  return result;
}
