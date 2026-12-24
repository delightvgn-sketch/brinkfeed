// Parses NVD CVE API 2.0 responses into normalized alert fields.
// Network fetching lives elsewhere; this module only transforms JSON.

export const MAX_TITLE = 200;
export const MAX_SUMMARY = 1000;
export const MAX_REFERENCES = 20;

/** Removes HTML tags and collapses whitespace. Ingested text is untrusted. */
export function stripHtml(text) {
  return String(text ?? "")
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function truncate(text, max) {
  return text.length <= max ? text : text.slice(0, max - 3).trimEnd() + "...";
}

/** NVD dates often lack a timezone. Treat them as UTC. Returns null if invalid. */
export function parseNvdDate(value) {
  if (!value) return null;
  const hasZone = /(Z|[+-]\d{2}:\d{2})$/.test(value);
  const date = new Date(hasZone ? value : value + "Z");
  return Number.isNaN(date.getTime()) ? null : date;
}

/** Prefers CVSS 3.1, then 3.0, then 2.0. Returns null when no metrics exist. */
export function pickCvss(metrics = {}) {
  const sources = [
    metrics.cvssMetricV31?.[0],
    metrics.cvssMetricV30?.[0],
    metrics.cvssMetricV2?.[0],
  ];
  const found = sources.find((m) => m && m.cvssData);
  if (!found) return null;
  const data = found.cvssData;
  return {
    score: typeof data.baseScore === "number" ? data.baseScore : null,
    vector: data.vectorString ?? null,
    version: data.version ?? null,
  };
}

/** Extracts lowercase vendor and product pairs from a CPE 2.3 string. */
export function parseCpe(criteria) {
  const parts = String(criteria).split(":");
  if (parts.length < 6 || parts[0] !== "cpe") return null;
  const [, , , vendor, product] = parts;
  const clean = (v) => (v && v !== "*" && v !== "-" ? v.toLowerCase() : null);
  const vendorName = clean(vendor);
  const productName = clean(product);
  if (!vendorName || !productName) return null;
  return { vendor: vendorName, product: productName };
}

/** Collects unique vendor and product names from vulnerable configuration matches. */
export function extractVendorsProducts(configurations = []) {
  const vendors = new Set();
  const products = new Set();
  for (const config of configurations) {
    for (const node of config.nodes || []) {
      for (const match of node.cpeMatch || []) {
        if (!match.vulnerable) continue;
        const parsed = parseCpe(match.criteria);
        if (!parsed) continue;
        vendors.add(parsed.vendor);
        products.add(parsed.product);
      }
    }
  }
  return { vendors: [...vendors].sort(), products: [...products].sort() };
}

/** Keeps real CWE IDs only. Drops NVD-CWE-Other and NVD-CWE-noinfo. */
export function extractCwes(weaknesses = []) {
  const cwes = new Set();
  for (const weakness of weaknesses) {
    for (const d of weakness.description || []) {
      if (/^CWE-\d+$/.test(d.value)) cwes.add(d.value);
    }
  }
  return [...cwes];
}

/** Unique reference URLs, capped at MAX_REFERENCES. */
export function extractReferences(references = []) {
  const urls = [...new Set(references.map((r) => r.url).filter(Boolean))];
  return urls.slice(0, MAX_REFERENCES);
}

/** True when NVD tags any reference as pointing to exploit code. */
export function hasPublicExploit(references = []) {
  return references.some((r) => (r.tags || []).includes("Exploit"));
}

/**
 * Normalizes one NVD vulnerability item into the alert shape from the spec.
 * Returns null when the item has no CVE ID.
 * Categories and kevListed/epss are filled in by later steps.
 */
export function normalizeCve(item) {
  const cve = item?.cve;
  if (!cve?.id) return null;

  const englishDesc = (cve.descriptions || []).find((d) => d.lang === "en");
  const summary = truncate(stripHtml(englishDesc?.value ?? ""), MAX_SUMMARY);
  const { vendors, products } = extractVendorsProducts(cve.configurations);

  return {
    alertId: cve.id,
    kind: "cve",
    cveId: cve.id,
    title: truncate(summary || cve.id, MAX_TITLE),
    summary,
    publishedAt: parseNvdDate(cve.published),
    updatedAt: parseNvdDate(cve.lastModified),
    references: extractReferences(cve.references),
    cvss: pickCvss(cve.metrics),
    exploitPublic: hasPublicExploit(cve.references),
    vendors,
    products,
    cwes: extractCwes(cve.weaknesses),
    categories: ["other"],
  };
}

/** Parses a full NVD 2.0 response body. Skips items that cannot be normalized. */
export function parseNvdResponse(json) {
  return (json?.vulnerabilities || []).map(normalizeCve).filter(Boolean);
}
