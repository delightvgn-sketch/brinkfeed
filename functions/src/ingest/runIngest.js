// Ingest runners. Network and storage are injected, so the logic can be tested with fakes.
import { buildNvdWindows } from "./nvdWindows.js";
import { parseKevCatalog } from "./kev.js";
import { parseEpssResponse } from "./epss.js";
import { ingestNvdResponse } from "../pipeline.js";

const DAY_MS = 86_400_000;
export const NVD_SOURCE_ID = "nvd";

/**
 * One NVD run: fetches changes since the saved cursor, enriches with KEV and EPSS,
 * stores the alerts, then advances the cursor. The cursor only moves after a full success,
 * so a failed run is retried from the same point next time.
 */
export async function runNvdIngest({ store, sourceState, rolesConfig, categoriesConfig, apiKey, now, fetchers, lookbackDays = 30 }) {
  const saved = await sourceState.get(NVD_SOURCE_ID);
  const start = saved?.lastEnd ? new Date(saved.lastEnd) : new Date(now.getTime() - lookbackDays * DAY_MS);
  if (start >= now) return { status: "skipped", reason: "up-to-date" };

  const vulnerabilities = [];
  for (const window of buildNvdWindows(start, now)) {
    const page = await fetchers.fetchNvdRange({ start: window.start, end: window.end, apiKey });
    vulnerabilities.push(...(page.vulnerabilities ?? []));
  }

  const kevMap = parseKevCatalog(await fetchers.fetchKevJson());
  const ids = vulnerabilities.map((v) => v.cve?.id).filter(Boolean);
  const epssMap = parseEpssResponse(await fetchers.fetchEpssJson(ids));

  const counts = await ingestNvdResponse({
    nvdJson: { vulnerabilities },
    kevMap,
    epssMap,
    rolesConfig,
    categoriesConfig,
    store,
    sourceId: NVD_SOURCE_ID,
    now,
  });
  await sourceState.set(NVD_SOURCE_ID, { lastEnd: now.toISOString(), lastCounts: counts });
  return { status: "ok", fetched: vulnerabilities.length, ...counts };
}

async function recordStatus(sourceState, id, fields) {
  try {
    await sourceState.set(id, fields);
  } catch {
    // Recording status must never stop the other sources.
  }
}

/** Runs each source in turn. A failing source is recorded and does not stop the rest. */
export async function runSources({ sources, sourceState, now }) {
  const report = {};
  for (const source of sources) {
    try {
      const result = await source.run();
      report[source.id] = result;
      await recordStatus(sourceState, source.id, { lastStatus: result.status, lastRunAt: now.toISOString(), lastError: null });
    } catch (err) {
      const message = String(err?.message ?? err).slice(0, 200);
      report[source.id] = { status: "error", message };
      await recordStatus(sourceState, source.id, { lastStatus: "error", lastRunAt: now.toISOString(), lastError: message });
    }
  }
  return report;
}
