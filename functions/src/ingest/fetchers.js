// Network fetchers for NVD, CISA KEV, and FIRST EPSS. They return raw JSON.
// Parsing happens in the ingest runner. Error messages never include API keys.
import { buildEpssBatches } from "./epss.js";

export const NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const EPSS_URL = "https://api.first.org/data/v1/epss";
export const NVD_PAGE_SIZE = 2000;

/** NVD wants offsets like 2026-06-01T00:00:00.000+00:00 rather than a trailing Z. */
function nvdDate(date) {
  return date.toISOString().replace(/Z$/, "+00:00");
}

export function buildNvdUrl({ start, end, startIndex = 0, pageSize = NVD_PAGE_SIZE }) {
  const params = new URLSearchParams({
    lastModStartDate: nvdDate(start),
    lastModEndDate: nvdDate(end),
    startIndex: String(startIndex),
    resultsPerPage: String(pageSize),
  });
  return `${NVD_URL}?${params}`;
}

export async function fetchJson(url, { fetchFn = fetch, headers = {} } = {}) {
  const res = await fetchFn(url, { headers: { accept: "application/json", ...headers } });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  return res.json();
}

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Fetches every NVD page for one window.
 * Pauses between requests: NVD allows 5 requests per 30 seconds without a key, 50 with one.
 */
export async function fetchNvdRange({ start, end, apiKey, fetchFn = fetch, sleep = defaultSleep }) {
  const headers = apiKey ? { apiKey } : {};
  const pauseMs = apiKey ? 700 : 6500;
  const vulnerabilities = [];
  let startIndex = 0;
  let total = Infinity;
  while (startIndex < total) {
    await sleep(pauseMs);
    const json = await fetchJson(buildNvdUrl({ start, end, startIndex }), { fetchFn, headers });
    const page = json.vulnerabilities ?? [];
    total = Number(json.totalResults ?? 0);
    if (page.length === 0) break;
    vulnerabilities.push(...page);
    startIndex += page.length;
  }
  return { vulnerabilities };
}

export function fetchKevJson({ fetchFn = fetch } = {}) {
  return fetchJson(KEV_URL, { fetchFn });
}

/** Fetches EPSS scores for the given CVE IDs in batches, merged into one response. */
export async function fetchEpssJson(cveIds, { fetchFn = fetch } = {}) {
  const data = [];
  for (const batch of buildEpssBatches(cveIds)) {
    const json = await fetchJson(`${EPSS_URL}?cve=${batch.join(",")}`, { fetchFn });
    data.push(...(json.data ?? []));
  }
  return { data };
}
