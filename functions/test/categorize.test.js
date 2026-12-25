import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { categorize, EMPTY_CATEGORY_CONFIG } from "../src/normalize/categorize.js";
import { buildAlerts } from "../src/pipeline.js";
import { parseKevCatalog } from "../src/ingest/kev.js";
import { parseEpssResponse } from "../src/ingest/epss.js";

const load = (name) =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
const realConfig = load("../../config/categories.json");
const rolesConfig = load("../../config/roles.json");

const testConfig = {
  cwe: { "CWE-79": "web" },
  keywords: { web: ["examplebrowser"], endpoint: ["exampleos"], cloud: ["examplecloud"] },
};

test("no rules and no matches gives other", () => {
  assert.deepEqual(categorize({ cwes: [], vendors: [], products: [] }, EMPTY_CATEGORY_CONFIG), ["other"]);
});

test("a CWE match assigns its category", () => {
  assert.deepEqual(categorize({ cwes: ["CWE-79"], vendors: [], products: [] }, testConfig), ["web"]);
});

test("product matches assign every matching category, sorted and unique", () => {
  const cats = categorize({ cwes: ["CWE-79"], vendors: [], products: ["examplebrowser", "exampleos", "examplebrowser"] }, testConfig);
  assert.deepEqual(cats, ["endpoint", "web"]);
});

test("matching is exact, so a partial product name does not match", () => {
  assert.deepEqual(categorize({ cwes: [], vendors: [], products: ["examplebrowser_pro"] }, testConfig), ["other"]);
});

test("vendor names are matched as well as products", () => {
  const cfg = { cwe: {}, keywords: { mobile: ["googleinc"] } };
  assert.deepEqual(categorize({ cwes: [], vendors: ["googleinc"], products: [] }, cfg), ["mobile"]);
});

test("the real config maps a known CWE and a known product", () => {
  assert.deepEqual(categorize({ cwes: ["CWE-89"], vendors: [], products: [] }, realConfig), ["web"]);
  assert.deepEqual(categorize({ cwes: [], vendors: ["google"], products: ["chrome"] }, realConfig), ["endpoint"]);
});

test("buildAlerts writes categories from the config into each stored alert", () => {
  const nvdJson = load("nvd-sample.json");
  const kevMap = parseKevCatalog(load("kev-sample.json"));
  const epssMap = parseEpssResponse(load("epss-sample.json"));
  const alerts = buildAlerts({ nvdJson, kevMap, epssMap, rolesConfig, categoriesConfig: testConfig, sourceId: "nvd" });
  const a = alerts.find((x) => x.alertId === "CVE-2099-0001");
  assert.deepEqual(a.categories, ["endpoint", "web"]);
  const b = alerts.find((x) => x.alertId === "CVE-2099-0002");
  assert.deepEqual(b.categories, ["other"]);
});
