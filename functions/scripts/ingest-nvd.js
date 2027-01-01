// Entry point for the GitHub Actions ingest. Run from the functions/ directory.
// Needs FIREBASE_SERVICE_ACCOUNT_JSON (required) and NVD_API_KEY (optional).
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { cert, initializeApp } from "firebase-admin/app";
import { getFirestore } from "firebase-admin/firestore";
import { createFirestoreAlertStore } from "../src/store/firestoreStore.js";
import { createFirestoreSourceStore } from "../src/store/firestoreSourceStore.js";
import { runNvdIngest, runSources } from "../src/ingest/runIngest.js";
import { fetchNvdRange, fetchKevJson, fetchEpssJson } from "../src/ingest/fetchers.js";

const here = dirname(fileURLToPath(import.meta.url));
const readConfig = (name) => JSON.parse(readFileSync(join(here, "..", "config", name), "utf8"));

const serviceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
if (!serviceAccount) {
  console.error("FIREBASE_SERVICE_ACCOUNT_JSON is not set");
  process.exit(1);
}

initializeApp({ credential: cert(JSON.parse(serviceAccount)) });
const db = getFirestore();
const now = new Date();

const report = await runSources({
  sources: [
    {
      id: "nvd",
      run: () =>
        runNvdIngest({
          store: createFirestoreAlertStore(db, { pauseMs: 1000 }),
          sourceState: createFirestoreSourceStore(db),
          rolesConfig: readConfig("roles.json"),
          categoriesConfig: readConfig("categories.json"),
          apiKey: process.env.NVD_API_KEY || undefined,
          now,
          fetchers: {
            fetchNvdRange,
            fetchKevJson: () => fetchKevJson(),
            fetchEpssJson: (ids) => fetchEpssJson(ids),
          },
        }),
    },
  ],
  sourceState: createFirestoreSourceStore(db),
  now,
});

console.log(JSON.stringify(report));
process.exitCode = Object.values(report).some((r) => r.status === "error") ? 1 : 0;
