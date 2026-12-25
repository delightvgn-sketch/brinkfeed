// Ingestion pipeline: raw NVD JSON plus KEV and EPSS lookups in, scored alerts stored out.
import { parseNvdResponse } from "./ingest/nvd.js";
import { applyKev, applyEpss } from "./normalize/enrich.js";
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
 * Turns raw NVD JSON into alerts that are enriched, scored for every role, and tagged with their source.
 * No I/O: callers pass in the lookups and roles config.
 */
export function buildAlerts({ nvdJson, kevMap, epssMap, rolesConfig, sourceId }) {
  return parseNvdResponse(nvdJson).map((raw) => {
    const enriched = applyEpss(applyKev(raw, kevMap), epssMap);
    return {
      ...enriched,
      sourceIds: [sourceId],
      roleScores: scoreForAllRoles(toScoringInput(enriched), rolesConfig),
    };
  });
}

/** Full ingest for one NVD response: build alerts, then deduplicate and store. */
export async function ingestNvdResponse({ nvdJson, kevMap, epssMap, rolesConfig, store, sourceId, now }) {
  const alerts = buildAlerts({ nvdJson, kevMap, epssMap, rolesConfig, sourceId });
  return upsertAlerts(store, alerts, now);
}
