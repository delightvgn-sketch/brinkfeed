import { test } from "node:test";
import assert from "node:assert/strict";
import { buildNvdWindows } from "../src/ingest/nvdWindows.js";
import { buildNvdUrl } from "../src/ingest/fetchers.js";

const DAY = 86_400_000;

test("a 300-day range splits into windows of at most 120 days, covering it exactly", () => {
  const start = new Date("2099-01-01T00:00:00Z");
  const end = new Date(start.getTime() + 300 * DAY);
  const windows = buildNvdWindows(start, end);
  assert.equal(windows.length, 3);
  for (const w of windows) assert.ok(w.end - w.start <= 120 * DAY);
  assert.equal(windows[0].start.getTime(), start.getTime());
  assert.equal(windows.at(-1).end.getTime(), end.getTime());
  for (let i = 1; i < windows.length; i++) {
    assert.equal(windows[i].start.getTime(), windows[i - 1].end.getTime());
  }
});

test("an empty or reversed range gives no windows", () => {
  const t = new Date("2099-01-01T00:00:00Z");
  assert.deepEqual(buildNvdWindows(t, t), []);
  assert.deepEqual(buildNvdWindows(new Date(t.getTime() + DAY), t), []);
});

test("NVD URLs use an explicit +00:00 offset and encode it", () => {
  const url = buildNvdUrl({
    start: new Date("2099-01-01T00:00:00.000Z"),
    end: new Date("2099-01-02T00:00:00.000Z"),
    startIndex: 2000,
  });
  assert.ok(url.includes("lastModStartDate=2099-01-01T00%3A00%3A00.000%2B00%3A00"), url);
  assert.ok(url.includes("startIndex=2000"));
});
