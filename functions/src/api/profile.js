// Validates profile input for setProfile. Pure logic, no Firebase calls.
// The callable function will pass the result to the Firestore write.

export const MAX_STACK = 50;
export const MAX_FIELD = 60;
export const MAX_DISPLAY_NAME = 60;

const SLUG = /^[a-z0-9._+-]+$/;

function cleanName(value, label, errors) {
  if (typeof value !== "string") {
    errors.push(`${label}-not-a-string`);
    return null;
  }
  const trimmed = value.trim().toLowerCase();
  if (trimmed.length === 0) {
    errors.push(`${label}-empty`);
    return null;
  }
  if (trimmed.length > MAX_FIELD) {
    errors.push(`${label}-too-long`);
    return null;
  }
  if (!SLUG.test(trimmed)) {
    errors.push(`${label}-invalid-characters`);
    return null;
  }
  return trimmed;
}

/**
 * Validates and normalizes a profile.
 * Result: { ok: true, value } or { ok: false, errors: string[] }.
 * @param {object} input         { role, stack?, displayName? }
 * @param {Record<string, object>} rolesConfig  parsed roles.json
 * @param {{emailVerified: boolean}} account
 */
export function validateProfile(input, rolesConfig, account) {
  const errors = [];
  const data = input && typeof input === "object" ? input : {};

  if (!account?.emailVerified) errors.push("email-not-verified");

  if (typeof data.role !== "string" || !Object.hasOwn(rolesConfig, data.role)) {
    errors.push("unknown-role");
  }

  let displayName = "";
  if (data.displayName !== undefined) {
    if (typeof data.displayName !== "string") errors.push("display-name-not-a-string");
    else if (data.displayName.trim().length > MAX_DISPLAY_NAME) errors.push("display-name-too-long");
    else displayName = data.displayName.trim();
  }

  const stack = [];
  const rawStack = data.stack ?? [];
  if (!Array.isArray(rawStack)) {
    errors.push("stack-not-an-array");
  } else if (rawStack.length > MAX_STACK) {
    errors.push("stack-too-long");
  } else {
    const seen = new Set();
    for (const entry of rawStack) {
      if (!entry || typeof entry !== "object") {
        errors.push("stack-entry-not-an-object");
        continue;
      }
      const before = errors.length;
      const vendor = cleanName(entry.vendor, "vendor", errors);
      const product = cleanName(entry.product, "product", errors);
      if (errors.length > before || !vendor || !product) continue;
      const key = `${vendor}/${product}`;
      if (!seen.has(key)) {
        seen.add(key);
        stack.push({ vendor, product });
      }
    }
  }

  if (errors.length > 0) return { ok: false, errors: [...new Set(errors)] };
  return { ok: true, value: { role: data.role, displayName, stack } };
}
