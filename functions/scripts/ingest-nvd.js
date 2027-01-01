// Entry point for the GitHub Actions ingest. Run from the functions/ directory.
// Needs SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY (server-only; never put these in the app) and NVD_API_KEY (optional).
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createClient } from "@supabase/supabase-js";
import { createSupabaseAlertStore, createSupabaseSourceStore } from "../src/store/supabaseStore.js";
import { runNvdIngest, runSources } from "../src/ingest/runIngest.js";
import { fetchNvdRange, fetchKevJson, fetchEpssJson } from "../src/ingest/fetchers.js";

const here = dirname(fileURLToPath(import.meta.url));
const readConfig = (name) => JSON.parse(readFileSync(join(here, "..", "config", name), "utf8"));

const url = process.env.SUPABASE_URL;
const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!url || !key) {
  console.error("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set");
  process.exit(1);
}

const client = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
const now = new Date();

const report = await runSources({
  sources: [
    {
      id: "nvd",
      run: () =>
        runNvdIngest({
          store: createSupabaseAlertStore(client, { pauseMs: 1000 }),
          sourceState: createSupabaseSourceStore(client),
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
  sourceState: createSupabaseSourceStore(client),
  now,
});

console.log(JSON.stringify(report));
process.exitCode = Object.values(report).some((r) => r.status === "error") ? 1 : 0;
