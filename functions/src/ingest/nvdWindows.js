// Splits a date range into windows that NVD accepts (at most 120 days per request).

export const NVD_MAX_WINDOW_DAYS = 120;
const DAY_MS = 86_400_000;

/** @returns {{start: Date, end: Date}[]} contiguous, non-overlapping windows covering [start, end]. */
export function buildNvdWindows(start, end, maxDays = NVD_MAX_WINDOW_DAYS) {
  if (!(start instanceof Date) || !(end instanceof Date)) {
    throw new TypeError("start and end must be Dates");
  }
  if (end <= start) return [];
  const step = maxDays * DAY_MS;
  const windows = [];
  for (let from = start.getTime(); from < end.getTime(); from += step) {
    windows.push({ start: new Date(from), end: new Date(Math.min(from + step, end.getTime())) });
  }
  return windows;
}
