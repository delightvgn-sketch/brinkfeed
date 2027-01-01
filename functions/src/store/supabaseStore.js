// Supabase (Postgres) stores for alerts and per-source state.
// Takes a client from @supabase/supabase-js (the service role in the ingest job) or a fake in tests.
// Each alert is one row: indexed columns for queries, plus the full alert in a jsonb document.

export const ALERTS_TABLE = "alerts";
export const SOURCES_TABLE = "sources";
const READ_CHUNK = 100;
const WRITE_CHUNK = 100;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function chunks(items, size) {
  const out = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

function check(error) {
  if (error) throw new Error(error.message);
}

/**
 * JSON turns Dates into ISO strings. This turns them back into Dates so the merge rules can compare times.
 * Only strings in full ISO timestamp form are converted; plain dates such as EPSS's "2026-06-01" stay strings.
 */
export function reviveDates(value) {
  if (typeof value === "string" && ISO_DATE.test(value)) return new Date(value);
  if (Array.isArray(value)) return value.map(reviveDates);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, v]) => [key, reviveDates(v)]));
  }
  return value;
}

/** Alert object -> table row. JSON.parse(JSON.stringify()) turns Dates into ISO strings and drops undefined. */
export function toAlertRow(alert) {
  return {
    alert_id: alert.alertId,
    updated_at: alert.updatedAt instanceof Date ? alert.updatedAt.toISOString() : null,
    kev_listed: Boolean(alert.kevListed),
    epss: typeof alert.epss === "number" ? alert.epss : null,
    doc: JSON.parse(JSON.stringify(alert)),
  };
}

export function createSupabaseAlertStore(client, { pauseMs = 0 } = {}) {
  return {
    async getMany(ids) {
      const found = new Map();
      for (const group of chunks(ids, READ_CHUNK)) {
        const { data, error } = await client.from(ALERTS_TABLE).select("alert_id, doc").in("alert_id", group);
        check(error);
        for (const row of data ?? []) found.set(row.alert_id, reviveDates(row.doc));
      }
      return found;
    },
    async setMany(docs) {
      const groups = chunks(docs, WRITE_CHUNK);
      for (let i = 0; i < groups.length; i++) {
        if (i > 0 && pauseMs > 0) await pause(pauseMs);
        const { error } = await client.from(ALERTS_TABLE).upsert(groups[i].map(toAlertRow), { onConflict: "alert_id" });
        check(error);
      }
    },
  };
}

/** Per-source state, stored as one jsonb object per source. set() merges fields into what is already saved. */
export function createSupabaseSourceStore(client) {
  async function get(id) {
    const { data, error } = await client.from(SOURCES_TABLE).select("state").eq("id", id).maybeSingle();
    check(error);
    return data?.state ?? null;
  }
  async function set(id, fields) {
    const current = (await get(id)) ?? {};
    const state = JSON.parse(JSON.stringify({ ...current, ...fields }));
    const { error } = await client.from(SOURCES_TABLE).upsert({ id, state }, { onConflict: "id" });
    check(error);
  }
  return { get, set };
}
