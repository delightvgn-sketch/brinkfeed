import { test } from "node:test";
import assert from "node:assert/strict";
import { fetchJson, fetchEpssJson } from "../src/ingest/fetchers.js";

const noSleep = async () => {};

function scripted(responses) {
  const calls = [];
  const fetchFn = async (url) => {
    calls.push(url);
    const next = responses.shift();
    return {
      ok: next.status === 200,
      status: next.status,
      json: async () => next.body,
    };
  };
  return { calls, fetchFn };
}

test("a 502 is retried and the second attempt's JSON is returned", async () => {
  const { calls, fetchFn } = scripted([{ status: 502 }, { status: 200, body: { data: [] } }]);
  const json = await fetchJson("https://api.first.org/data/v1/epss?cve=CVE-2099-1", { fetchFn, sleep: noSleep });
  assert.deepEqual(json, { data: [] });
  assert.equal(calls.length, 2);
});

test("retries stop after the attempt limit and the error names the host and status, not any key", async () => {
  const { calls, fetchFn } = scripted([{ status: 503 }, { status: 503 }, { status: 503 }]);
  await assert.rejects(
    fetchJson("https://services.nvd.nist.gov/rest/json/cves/2.0?x=1", { fetchFn, sleep: noSleep, headers: { apiKey: "SECRET" } }),
    (err) => err.message === "HTTP 503 from services.nvd.nist.gov",
  );
  assert.equal(calls.length, 3);
});

test("a 404 is not retried", async () => {
  const { calls, fetchFn } = scripted([{ status: 404 }]);
  await assert.rejects(fetchJson("https://www.cisa.gov/x.json", { fetchFn, sleep: noSleep }), /HTTP 404/);
  assert.equal(calls.length, 1);
});

test("EPSS requests are batched, paused between batches, and merged", async () => {
  const ids = Array.from({ length: 250 }, (_, i) => `CVE-2099-${i}`);
  const pauses = [];
  const fetchFn = async (url) => {
    const cves = new URL(url).searchParams.get("cve").split(",");
    return { ok: true, status: 200, json: async () => ({ data: cves.map((cve) => ({ cve, epss: "0.1" })) }) };
  };
  const json = await fetchEpssJson(ids, { fetchFn, sleep: async (ms) => pauses.push(ms) });
  assert.equal(json.data.length, 250);
  assert.deepEqual(pauses, [500, 500]);
});
