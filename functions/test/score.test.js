import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  computeBase,
  roleMultiplier,
  roleScore,
  scoreForAllRoles,
  applyStackBoost,
} from "../src/score/score.js";

const rolesConfig = JSON.parse(
  readFileSync(new URL("../config/roles.json", import.meta.url), "utf8")
);

const base = { cvssScore: null, epss: null, kevListed: false, exploitPublic: false, categories: ["other"] };

test("missing CVSS uses neutral default and is flagged", () => {
  const r = computeBase(base);
  assert.equal(r.cvssDefaulted, true);
  assert.ok(Math.abs(r.base - 0.35 * 0.5) < 1e-9);
});

test("missing EPSS counts as zero", () => {
  const withEpss = computeBase({ ...base, cvssScore: 10, epss: 0.5 });
  const withoutEpss = computeBase({ ...base, cvssScore: 10, epss: null });
  assert.ok(withEpss.base > withoutEpss.base);
  assert.ok(Math.abs(withoutEpss.base - 0.35) < 1e-9);
});

test("KEV-only alert gets the KEV weight", () => {
  const r = computeBase({ ...base, cvssScore: 0, epss: 0, kevListed: true });
  assert.ok(Math.abs(r.base - 0.25) < 1e-9);
});

test("all maximum inputs give base of exactly 1", () => {
  const r = computeBase({ cvssScore: 10, epss: 1, kevListed: true, exploitPublic: true });
  assert.ok(Math.abs(r.base - 1.0) < 1e-9);
});

test("out-of-range inputs are clamped", () => {
  const r = computeBase({ cvssScore: 99, epss: 5, kevListed: false, exploitPublic: false });
  assert.ok(Math.abs(r.base - 0.65) < 1e-9);
});

test("multiplier uses highest category weight and defaults to 1.0", () => {
  assert.equal(roleMultiplier(["web", "endpoint"], { web: 1.3, endpoint: 0.9 }), 1.3);
  assert.equal(roleMultiplier([], { web: 1.3 }), 1.0);
  assert.equal(roleMultiplier(["unknown"], { web: 1.3 }), 1.0);
});

test("multiplier is clamped to 0.5 through 1.5", () => {
  assert.equal(roleMultiplier(["x"], { x: 9 }), 1.5);
  assert.equal(roleMultiplier(["x"], { x: 0.1 }), 0.5);
});

test("role score is an integer capped at 100", () => {
  const max = { cvssScore: 10, epss: 1, kevListed: true, exploitPublic: true, categories: ["developer"] };
  const score = roleScore(max, rolesConfig.developer);
  assert.equal(score, 100);
  assert.equal(Number.isInteger(score), true);
});

test("scoring differs by role for the same alert", () => {
  const webAlert = { cvssScore: 8, epss: 0.2, kevListed: false, exploitPublic: false, categories: ["web"] };
  const scores = scoreForAllRoles(webAlert, rolesConfig);
  assert.ok(scores.pentester > scores.soc_analyst, "pentester should rank web issues higher");
  assert.deepEqual(Object.keys(scores).sort(), Object.keys(rolesConfig).sort());
});

test("student and general score identically (flat weights)", () => {
  const a = { cvssScore: 7, epss: 0.1, kevListed: false, exploitPublic: false, categories: ["cloud"] };
  const scores = scoreForAllRoles(a, rolesConfig);
  assert.equal(scores.student, scores.general);
});

test("stack boost adds 10 points on vendor or product match, capped at 100", () => {
  const alert = { vendors: ["google"], products: ["chrome"] };
  assert.equal(applyStackBoost(50, alert, [{ vendor: "Google", product: "x" }]), 60);
  assert.equal(applyStackBoost(50, alert, [{ vendor: "x", product: "chrome" }]), 60);
  assert.equal(applyStackBoost(50, alert, [{ vendor: "apple", product: "safari" }]), 50);
  assert.equal(applyStackBoost(95, alert, [{ vendor: "google", product: "x" }]), 100);
  assert.equal(applyStackBoost(50, alert, []), 50);
});
