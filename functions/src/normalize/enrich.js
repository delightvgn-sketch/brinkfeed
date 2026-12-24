// Applies KEV and EPSS lookups to a normalized alert. Returns a new object.
// Alerts without a matching entry keep their defaults (not KEV-listed, EPSS null).

export function applyKev(alert, kevMap) {
  const entry = alert.cveId ? kevMap.get(alert.cveId) : undefined;
  return {
    ...alert,
    kevListed: Boolean(entry),
    kevDueDate: entry?.dueDate ?? null,
    kevRansomwareKnown: entry?.ransomwareKnown ?? false,
  };
}

export function applyEpss(alert, epssMap) {
  const entry = alert.cveId ? epssMap.get(alert.cveId) : undefined;
  return {
    ...alert,
    epss: entry ? entry.epss : null,
    epssDate: entry?.date ?? null,
  };
}
