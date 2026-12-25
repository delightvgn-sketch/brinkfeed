// In-memory stand-in for the parts of Firestore the code uses: collection, doc, getAll, batch.
// Test-only. Not used by production code.

export class FakeTimestamp {
  constructor(date) {
    this.date = date;
  }
  toDate() {
    return this.date;
  }
}

export class FakeFirestore {
  constructor() {
    this.store = new Map();
    this.commits = 0;
  }
  collection(name) {
    return { doc: (id) => new FakeDocRef(this, `${name}/${id}`, id) };
  }
  async getAll(...refs) {
    return Promise.all(refs.map((r) => r.get()));
  }
  batch() {
    const ops = [];
    return {
      set(ref, data) {
        ops.push({ ref, data });
      },
      commit: async () => {
        this.commits++;
        for (const { ref, data } of ops) await ref.set(data);
      },
    };
  }
  countPrefix(prefix) {
    return [...this.store.keys()].filter((k) => k.startsWith(prefix)).length;
  }
}

class FakeDocRef {
  constructor(db, key, id) {
    this.db = db;
    this.key = key;
    this.id = id;
  }
  async get() {
    const exists = this.db.store.has(this.key);
    return { id: this.id, exists, data: () => this.db.store.get(this.key) };
  }
  async set(data, opts = {}) {
    const prev = opts.merge ? (this.db.store.get(this.key) ?? {}) : {};
    this.db.store.set(this.key, { ...prev, ...data });
  }
}
