// Assigns alert categories from CWE IDs and exact vendor/product matches.
// Heuristic by design. Rules live in functions/config/categories.json and are tuned with real data.
// An alert can have several categories. Unmatched alerts get ["other"].

export const EMPTY_CATEGORY_CONFIG = Object.freeze({ cwe: {}, keywords: {} });

/**
 * @param {{cwes?: string[], vendors?: string[], products?: string[]}} alert
 * @param {{cwe: Record<string,string>, keywords: Record<string,string[]>}} config
 * @returns {string[]} sorted, unique category names
 */
export function categorize(alert, config = EMPTY_CATEGORY_CONFIG) {
  const found = new Set();

  for (const cwe of alert.cwes || []) {
    const category = config.cwe?.[cwe];
    if (category) found.add(category);
  }

  const names = new Set([...(alert.vendors || []), ...(alert.products || [])]);
  for (const [category, keywords] of Object.entries(config.keywords || {})) {
    if (keywords.some((k) => names.has(k))) found.add(category);
  }

  return found.size > 0 ? [...found].sort() : ["other"];
}
