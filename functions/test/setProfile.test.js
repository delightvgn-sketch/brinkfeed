import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { setProfile } from "../src/api/setProfile.js";
import { FakeFirestore } from "./helpers/fakeFirestore.js";

const rolesConfig = JSON.parse(readFileSync(new URL("../config/roles.json", import.meta.url), "utf8"));
const NOW = new Date("2099-06-01T00:00:00Z");
const LATER = new Date("2099-06-02T00:00:00Z");
const args = (over = {}) => ({
  uid: "user-1",
  email: "Ada@Example.test",
  emailVerified: true,
  data: { role: "pentester", displayName: "Ada", stack: [{ vendor: "Google", product: "Chrome" }] },
  rolesConfig,
  db: new FakeFirestore(),
  now: NOW,
  ...over,
});

test("saves a valid profile with a lowercased email and normalized stack", async () => {
  const a = args();
  const r = await setProfile(a);
  assert.equal(r.ok, true);
  const saved = a.db.store.get("users/user-1");
  assert.equal(saved.email, "ada@example.test");
  assert.equal(saved.role, "pentester");
  assert.deepEqual(saved.stack, [{ vendor: "google", product: "chrome" }]);
  assert.equal(saved.emailVerified, true);
});

test("unverified email is rejected and nothing is written", async () => {
  const a = args({ emailVerified: false });
  const r = await setProfile(a);
  assert.equal(r.ok, false);
  assert.ok(r.errors.includes("email-not-verified"));
  assert.equal(a.db.store.size, 0);
});

test("missing uid or email is rejected", async () => {
  assert.deepEqual((await setProfile(args({ uid: "" }))).errors, ["not-signed-in"]);
  assert.deepEqual((await setProfile(args({ email: "" }))).errors, ["missing-email"]);
});

test("createdAt is kept on later updates, updatedAt moves forward", async () => {
  const a = args();
  await setProfile(a);
  await setProfile({ ...a, data: { role: "student" }, now: LATER });
  const saved = a.db.store.get("users/user-1");
  assert.equal(saved.createdAt.getTime(), NOW.getTime());
  assert.equal(saved.updatedAt.getTime(), LATER.getTime());
  assert.equal(saved.role, "student");
});

test("an invalid role never reaches the database", async () => {
  const a = args({ data: { role: "root" } });
  const r = await setProfile(a);
  assert.ok(r.errors.includes("unknown-role"));
  assert.equal(a.db.store.size, 0);
});
