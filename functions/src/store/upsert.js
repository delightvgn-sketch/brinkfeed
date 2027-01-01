// Deduplicating upsert logic. Pure except for the store calls, which are injected.
// Store interface (implemented by Firestore in production, by a Map in tests):
//   getMany(ids): Promise<Map<alertId, doc>>  for IDs that already exist
//   setMany(docs): Promise<void>               writes docs keyed by alertId

function time(value) {
  return value instanceof Date ? value.getTime() : -Infinity;
}

/**
 * Merges an incoming alert into an existing stored alert.
 * Rules (from the spec):
 * - sourceIds are merged, never replaced
 * - an older incoming updatedAt never overwrites newer stored content
 * - ingestedAt is kept from the first time the alert was seen
 * @returns {{doc: object, outcome: "updated"|"unchanged"}}
 */
export function mergeAlert(existing, incoming, now) {
  const sourceIds = [...new Set([...(existing.sourceIds || []), ...(incoming.sourceIds || [])])];
  const sourcesAdded = sourceIds.length > (existing.sourceIds || []).length;
  const incomingIsNewer = time(incoming.updatedAt) > time(existing.updatedAt);

  if (incomingIsNewer) {
    return {
      doc: { ...incoming, sourceIds, ingestedAt: existing.ingestedAt ?? now, lastSeenAt: now },
      outcome: "updated",
    };
  }
  return {
    doc: { ...existing, sourceIds, lastSeenAt: now },
    outcome: sourcesAdded ? "updated" : "unchanged",
  };
}

/**
 * Upserts a batch of alerts. Duplicates within the batch are merged in order.
 * @returns {Promise<{created: number, updated: number, unchanged: number}>}
 */
export async function upsertAlerts(store, incomingAlerts, now) {
  const ids = [...new Set(incomingAlerts.map((a) => a.alertId))];
  const stored = await store.getMany(ids);
  const working = new Map(stored);
  const touched = new Set();
  const counts = { created: 0, updated: 0, unchanged: 0 };

  for (const alert of incomingAlerts) {
    const existing = working.get(alert.alertId);
    if (!existing) {
      const doc = { ...alert, sourceIds: [...(alert.sourceIds || [])], ingestedAt: now, lastSeenAt: now };
      working.set(alert.alertId, doc);
      touched.add(alert.alertId);
      counts.created++;
      continue;
    }
    const { doc, outcome } = mergeAlert(existing, alert, now);
    working.set(alert.alertId, doc);
    // Only real changes are written. Unchanged alerts cost a Firestore write for nothing.
    if (outcome === "updated") touched.add(alert.alertId);
    counts[outcome]++;
  }

  const writes = [...touched].map((id) => working.get(id));
  if (writes.length > 0) await store.setMany(writes);
  return counts;
}
