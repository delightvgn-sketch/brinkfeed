// In-memory stand-in for the slice of @supabase/supabase-js the store uses. Test-only.
export class FakeSupabase {
  constructor() {
    this.tables = { alerts: new Map(), sources: new Map() };
    this.upsertCalls = 0;
    this.failNext = null; // set to an error message to make the next call fail
  }

  takeFailure() {
    const message = this.failNext;
    this.failNext = null;
    return message ? { message } : null;
  }

  from(name) {
    const db = this;
    const table = this.tables[name];
    return {
      select() {
        return {
          in: async (column, values) => {
            const error = db.takeFailure();
            if (error) return { data: null, error };
            const data = [...table.values()]
              .filter((row) => values.includes(row[column]))
              .map((row) => structuredClone(row));
            return { data, error: null };
          },
          eq: (column, value) => ({
            maybeSingle: async () => {
              const error = db.takeFailure();
              if (error) return { data: null, error };
              const row = [...table.values()].find((r) => r[column] === value);
              return { data: row ? structuredClone(row) : null, error: null };
            },
          }),
        };
      },
      upsert: async (rows, { onConflict }) => {
        const error = db.takeFailure();
        if (error) return { error };
        db.upsertCalls++;
        for (const row of [].concat(rows)) {
          const key = row[onConflict];
          table.set(key, { ...(table.get(key) ?? {}), ...structuredClone(row) });
        }
        return { error: null };
      },
    };
  }
}
