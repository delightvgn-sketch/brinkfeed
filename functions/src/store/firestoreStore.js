// Firestore implementation of the alert store used by store/upsert.js.
// Takes an injected Firestore instance (firebase-admin in production, a fake in tests).

export const ALERTS_COLLECTION = "alerts";
const READ_CHUNK = 100; // IDs per getAll call
const WRITE_CHUNK = 100; // Small batches keep writes under Firestore's per-second rate limit

function chunks(items, size) {
  const out = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Converts Firestore Timestamps to Dates so the merge logic can compare them. */
export function fromFirestore(data) {
  const out = {};
  for (const [key, value] of Object.entries(data)) {
    out[key] = value && typeof value.toDate === "function" ? value.toDate() : value;
  }
  return out;
}

/** Drops undefined fields, which Firestore rejects. */
export function toFirestore(doc) {
  const out = {};
  for (const [key, value] of Object.entries(doc)) {
    if (value !== undefined) out[key] = value;
  }
  return out;
}

/**
 * @param {object} db  Firestore instance
 * @param {{pauseMs?: number}} options  pause between batch commits, to stay under write-rate limits
 */
export function createFirestoreAlertStore(db, { pauseMs = 0 } = {}) {
  const col = db.collection(ALERTS_COLLECTION);
  return {
    async getMany(ids) {
      const found = new Map();
      for (const group of chunks(ids, READ_CHUNK)) {
        const snaps = await db.getAll(...group.map((id) => col.doc(id)));
        for (const snap of snaps) {
          if (snap.exists) found.set(snap.id, fromFirestore(snap.data()));
        }
      }
      return found;
    },
    async setMany(docs) {
      const groups = chunks(docs, WRITE_CHUNK);
      for (let i = 0; i < groups.length; i++) {
        if (i > 0 && pauseMs > 0) await pause(pauseMs);
        const batch = db.batch();
        for (const doc of groups[i]) batch.set(col.doc(doc.alertId), toFirestore(doc));
        await batch.commit();
      }
    },
  };
}
