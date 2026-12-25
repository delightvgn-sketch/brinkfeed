// setProfile logic, kept separate from the Cloud Functions wrapper so it can be tested without Firebase.
import { validateProfile } from "./profile.js";

export const USERS_COLLECTION = "users";

/**
 * Validates and saves a user's role and stack.
 * @returns {Promise<{ok: true, profile: object} | {ok: false, errors: string[]}>}
 */
export async function setProfile({ uid, email, emailVerified, data, rolesConfig, db, now }) {
  if (!uid) return { ok: false, errors: ["not-signed-in"] };
  if (!email) return { ok: false, errors: ["missing-email"] };

  const result = validateProfile(data, rolesConfig, { emailVerified });
  if (!result.ok) return result;

  const ref = db.collection(USERS_COLLECTION).doc(uid);
  const existing = await ref.get();
  const createdAt = existing.exists ? (existing.data().createdAt ?? now) : now;

  const profile = {
    email: String(email).toLowerCase(),
    displayName: result.value.displayName,
    role: result.value.role,
    stack: result.value.stack,
    emailVerified: true,
    createdAt,
    updatedAt: now,
  };
  await ref.set(profile, { merge: true });
  return { ok: true, profile };
}
