// Pure scoring functions. No I/O, no Firebase imports, so they are easy to test.
// Formulas are defined in docs/phase-1-spec.md (Scoring section).

export const BASE_WEIGHTS = Object.freeze({ cvss: 0.35, epss: 0.30, kev: 0.25, exploit: 0.10 });
export const NEUTRAL_CVSS = 0.5; // used when CVSS is missing
export const MULTIPLIER_MIN = 0.5;
export const MULTIPLIER_MAX = 1.5;
export const STACK_BOOST_POINTS = 10;

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

/**
 * Base score from 0 to 1, independent of role.
 * @param {{cvssScore: number|null, epss: number|null, kevListed: boolean, exploitPublic: boolean}} alert
 * @returns {{base: number, cvssDefaulted: boolean}}
 */
export function computeBase(alert) {
  const cvssDefaulted = alert.cvssScore === null || alert.cvssScore === undefined;
  const c = cvssDefaulted ? NEUTRAL_CVSS : clamp(alert.cvssScore / 10, 0, 1);
  const e = alert.epss === null || alert.epss === undefined ? 0 : clamp(alert.epss, 0, 1);
  const k = alert.kevListed ? 1 : 0;
  const x = alert.exploitPublic ? 1 : 0;
  const base =
    BASE_WEIGHTS.cvss * c +
    BASE_WEIGHTS.epss * e +
    BASE_WEIGHTS.kev * k +
    BASE_WEIGHTS.exploit * x;
  return { base, cvssDefaulted };
}

/**
 * Role relevance multiplier: the highest weight among the alert's categories.
 * Categories missing from the role config default to 1.0.
 * @param {string[]} categories
 * @param {Record<string, number>} roleWeights
 * @returns {number} between 0.5 and 1.5
 */
export function roleMultiplier(categories, roleWeights) {
  if (!categories || categories.length === 0) return 1.0;
  const weights = categories.map((cat) => (cat in roleWeights ? roleWeights[cat] : 1.0));
  return clamp(Math.max(...weights), MULTIPLIER_MIN, MULTIPLIER_MAX);
}

/**
 * Score for one role, 0 to 100 (integer).
 * @param {object} alert  alert fields used by computeBase, plus categories
 * @param {Record<string, number>} roleWeights
 */
export function roleScore(alert, roleWeights) {
  const { base } = computeBase(alert);
  const r = roleMultiplier(alert.categories, roleWeights);
  return Math.min(100, Math.round(100 * base * r));
}

/**
 * Scores for every role in the config.
 * @param {object} alert
 * @param {Record<string, Record<string, number>>} rolesConfig  parsed roles.json
 * @returns {Record<string, number>} e.g. { soc_analyst: 72, pentester: 58, ... }
 */
export function scoreForAllRoles(alert, rolesConfig) {
  const result = {};
  for (const [role, weights] of Object.entries(rolesConfig)) {
    result[role] = roleScore(alert, weights);
  }
  return result;
}

/**
 * Adds the per-user stack boost at read time. Capped at 100.
 * @param {number} score
 * @param {{vendors: string[], products: string[]}} alert
 * @param {{vendor: string, product: string}[]} stack  user's stack entries
 */
export function applyStackBoost(score, alert, stack) {
  if (!stack || stack.length === 0) return score;
  const vendors = new Set(alert.vendors || []);
  const products = new Set(alert.products || []);
  const matched = stack.some(
    (entry) =>
      vendors.has(String(entry.vendor).toLowerCase()) ||
      products.has(String(entry.product).toLowerCase())
  );
  return matched ? Math.min(100, score + STACK_BOOST_POINTS) : score;
}
