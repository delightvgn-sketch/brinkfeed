// Ingestion pipeline: raw NVD JSON plus KEV and EPSS lookups in, scored alerts stored out.
import { parseNvdResponse } from "./ingest/nvd.js";
import { applyKev, applyEpss } from "./normalize/enrich.js";
import { categorize, EMPTY_CATEGORY_CONFIG } from "./normalize/categorize.js";
import { scoreForAllRoles } from "./score/score.js";
import { upsertAlerts } from "./store/upsert.js";

/** Maps a normalized alert to the field names the scoring functions expect. */
export function toScoringInput(alert) {
  return {
    cvssScore: alert.cvss?.score ?? null,
    epss: alert.epss ?? null,
    kevListed: Boolean(alert.kevListed),
    exploitPublic: Boolean(alert.exploitPublic),
    categories: alert.categories || ["other"],
  };
}

/**
 * Turns raw NVD JSON into alerts that are enriched, categorized, scored for every role, and tagged with their source.
 * No I/O: callers pass in the lookups and configs.
 */
export function buildAlerts({ nvdJson, kevMap, epssMap, rolesConfig, categoriesConfig = EMPTY_CATEGORY_CONFIG, sourceId }) {
  return parseNvdResponse(nvdJson).map((raw) => {
    const enriched = applyEpss(applyKev(raw, kevMap), epssMap);
    const categorized = { ...enriched, categories: categorize(enriched, categoriesConfig) };
    return {
      ...categorized,
      sourceIds: [sourceId],
      roleScores: scoreForAllRoles(toScoringInput(categorized), rolesConfig),
    };
  });
}

/** Full ingest for one NVD response: build alerts, then deduplicate and store. */
export async function ingestNvdResponse({ nvdJson, kevMap, epssMap, rolesConfig, categoriesConfig, store, sourceId, now }) {
  const alerts = buildAlerts({ nvdJson, kevMap, epssMap, rolesConfig, categoriesConfig, sourceId });
  return upsertAlerts(store, alerts, now);
}
