import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validateProfile, MAX_STACK, MAX_DISPLAY_NAME } from "../src/api/profile.js";

const rolesConfig = JSON.parse(readFileSync(new URL("../config/roles.json", import.meta.url), "utf8"));
const verified = { emailVerified: true };

test("valid profile is accepted and normalized", () => {
  const r = validateProfile(
    { role: "soc_analyst", displayName: "  Ada  ", stack: [{ vendor: " Google ", product: "Chrome" }] },
    rolesConfig,
    verified
  );
  assert.equal(r.ok, true);
  assert.deepEqual(r.value, { role: "soc_analyst", displayName: "Ada", stack: [{ vendor: "google", product: "chrome" }] });
});

test("unverified email blocks saving a role", () => {
  const r = validateProfile({ role: "student" }, rolesConfig, { emailVerified: false });
  assert.equal(r.ok, false);
  assert.ok(r.errors.includes("email-not-verified"));
});

test("unknown role is rejected, including prototype keys", () => {
  assert.ok(validateProfile({ role: "admin" }, rolesConfig, verified).errors.includes("unknown-role"));
  assert.ok(validateProfile({ role: "__proto__" }, rolesConfig, verified).errors.includes("unknown-role"));
  assert.ok(validateProfile({ role: "constructor" }, rolesConfig, verified).errors.includes("unknown-role"));
});

test("stack limits are enforced", () => {
  const tooMany = Array.from({ length: MAX_STACK + 1 }, (_, i) => ({ vendor: `v${i}`, product: "p" }));
  assert.ok(validateProfile({ role: "general", stack: tooMany }, rolesConfig, verified).errors.includes("stack-too-long"));
  assert.ok(validateProfile({ role: "general", stack: "nope" }, rolesConfig, verified).errors.includes("stack-not-an-array"));
});

test("stack entries must be clean slugs", () => {
  const r = validateProfile({ role: "general", stack: [{ vendor: "<script>", product: "x" }] }, rolesConfig, verified);
  assert.ok(r.errors.includes("vendor-invalid-characters"));
  assert.ok(validateProfile({ role: "general", stack: [{ vendor: "ok", product: "" }] }, rolesConfig, verified).errors.includes("product-empty"));
  assert.ok(validateProfile({ role: "general", stack: [{ vendor: "x".repeat(61), product: "p" }] }, rolesConfig, verified).errors.includes("vendor-too-long"));
});

test("duplicate stack entries are removed", () => {
  const r = validateProfile(
    { role: "general", stack: [{ vendor: "Apple", product: "Safari" }, { vendor: "apple", product: "safari" }] },
    rolesConfig,
    verified
  );
  assert.equal(r.value.stack.length, 1);
});

test("display name limits and types are enforced", () => {
  assert.ok(validateProfile({ role: "general", displayName: "x".repeat(MAX_DISPLAY_NAME + 1) }, rolesConfig, verified).errors.includes("display-name-too-long"));
  assert.ok(validateProfile({ role: "general", displayName: 42 }, rolesConfig, verified).errors.includes("display-name-not-a-string"));
});

test("missing stack and display name default to empty", () => {
  const r = validateProfile({ role: "general" }, rolesConfig, verified);
  assert.deepEqual(r.value, { role: "general", displayName: "", stack: [] });
});

test("non-object input returns errors instead of throwing", () => {
  const r = validateProfile(null, rolesConfig, verified);
  assert.equal(r.ok, false);
  assert.ok(r.errors.includes("unknown-role"));
});
