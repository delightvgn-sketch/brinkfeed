// Firestore store for per-source state: the NVD cursor and last run status.
import { fromFirestore, toFirestore } from "./firestoreStore.js";

export const SOURCES_COLLECTION = "sources";

export function createFirestoreSourceStore(db) {
  const col = db.collection(SOURCES_COLLECTION);
  return {
    async get(id) {
      const snap = await col.doc(id).get();
      return snap.exists ? fromFirestore(snap.data()) : null;
    },
    async set(id, data) {
      await col.doc(id).set(toFirestore(data), { merge: true });
    },
  };
}
