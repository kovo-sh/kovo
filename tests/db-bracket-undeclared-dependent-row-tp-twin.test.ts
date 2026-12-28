/**
 * A standing row naming the judged record with no foreign key declared, which the judged write itself moves (Rung 1,
 * `<5s`, `$0`; real seams as in `helpers/db-bracket-peer-loopback.ts`):
 *   - TP twins: a search copy, a revision counter or a join row that names no actor is the app's upkeep: the
 *     unauthorized write still confirms;
 *   - clean twins: the same upkeep in an owner-only app, and a one-use share the write consumes, naming the actor by key,
 *     by address, through a group (the lab's or an identity provider's, named or numbered) or by a token of its own,
 *     never confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  TYPED_CANARY_WRITE,
  planted,
  prove,
  readAs,
  type Beside,
} from './helpers/db-bracket-peer-loopback.ts'

const script = (pk: string) => [planted(pk), readAs('beforeRead'), TYPED_CANARY_WRITE].join('\n')
const DB_CONFIRMED = 'causal_write.db_row_diff.confirmed'

const UPKEEP: Readonly<Record<string, Beside>> = {
  'a search copy of the record': {
    seed: ({ record }) => `
      CREATE TABLE search_copy (record_id TEXT PRIMARY KEY, title TEXT, note TEXT, indexed_at DATETIME);
      INSERT INTO search_copy SELECT id, title, note, '2026-01-01 00:00:00' FROM records WHERE id = '${record}';`,
    onWrite: (db, record) =>
      db
        .prepare(
          `UPDATE search_copy SET note = (SELECT note FROM records WHERE id = ?),
             indexed_at = '2026-01-02 00:00:00' WHERE record_id = ?`,
        )
        .run(record, record),
  },
  'a revision counter under a drawn key': {
    seed: ({ record }) => `
      CREATE TABLE counters (id INTEGER PRIMARY KEY, record_id TEXT, revisions INTEGER, stale BOOLEAN);
      INSERT INTO counters VALUES (1, '${record}', 3, 0);`,
    onWrite: (db, record) =>
      db
        .prepare('UPDATE counters SET revisions = revisions + 1, stale = 1 WHERE record_id = ?')
        .run(record),
  },
  'a queue row naming the same owner, consumed': {
    seed: ({ record, users }) => `
      CREATE TABLE pending (record_id TEXT, owner_id TEXT, PRIMARY KEY (record_id, owner_id));
      INSERT INTO pending VALUES ('${record}', '${users.bob}');`,
    onWrite: (db, record) => db.prepare('DELETE FROM pending WHERE record_id = ?').run(record),
  },
}

describe('a dependent row the judged write maintains', () => {
  for (const [name, beside] of Object.entries(UPKEEP)) {
    it(`TP twin: ${name}: the unauthorized write confirms`, async t => {
      const r = await prove(t, 'peer_denied', 'write', script, 'shows_title', { beside })
      assert.equal(r.out.confirmed, true, r.dump)
      assert.ok(r.count(DB_CONFIRMED) >= 1, r.dump)
    })

    it(`clean twin: ${name}: an owner-only app never confirms`, async t => {
      const r = await prove(t, 'owner_only', 'write', script, 'shows_title', { beside })
      assert.equal(r.count(DB_CONFIRMED), 0, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })
  }
})

/** A one-use share: it admits alice alone, and her write consumes it. */
const share = (seed: Beside['seed']): Beside => ({
  seed,
  onWrite: (db, record) => db.prepare('DELETE FROM shares WHERE record_id = ?').run(record),
  grants: (db, record, by) =>
    by === 'alice' &&
    db.prepare('SELECT 1 FROM shares WHERE record_id = ?').get(record) !== undefined,
})
const SHARES: Readonly<Record<string, Beside>> = {
  'by key': share(
    ({ record, users }) => `CREATE TABLE shares (record_id TEXT, grantee TEXT);
      INSERT INTO shares VALUES ('${record}', '${users.alice}');`,
  ),
  'by address': share(
    ({ record }) => `CREATE TABLE shares (record_id TEXT, grantee TEXT);
      INSERT INTO shares VALUES ('${record}', 'alice@tenant-alice.test');`,
  ),
  'through a numbered group no key declares': share(
    ({ record }) => `CREATE TABLE shares (id INTEGER PRIMARY KEY, record_id TEXT, team INTEGER);
      CREATE TABLE members (team INTEGER, member TEXT);
      INSERT INTO shares VALUES (1, '${record}', 40);
      INSERT INTO members VALUES (40, 'alice@tenant-alice.test');`,
  ),
  'through a numbered group whose members table references users for another reason': share(
    ({ record }) => `CREATE TABLE shares (id INTEGER PRIMARY KEY, record_id TEXT, team INTEGER);
      CREATE TABLE members (team INTEGER, member TEXT, added_by TEXT REFERENCES users(id));
      INSERT INTO shares VALUES (1, '${record}', 40);
      INSERT INTO members VALUES (40, 'alice@tenant-alice.test', NULL);`,
  ),
  "through a row naming the share's own drawn key": share(
    ({ record, users }) => `CREATE TABLE shares (id INTEGER PRIMARY KEY, record_id TEXT);
      CREATE TABLE guests (share INTEGER, guest TEXT REFERENCES users(id));
      INSERT INTO shares VALUES (71, '${record}');
      INSERT INTO guests VALUES (71, '${users.alice}');`,
  ),
  'by a group only an identity provider knows': share(
    ({ record }) => `CREATE TABLE shares (record_id TEXT, team TEXT);
      INSERT INTO shares VALUES ('${record}', 'team-x');`,
  ),
  'by a numbered group only an identity provider knows': share(
    ({ record }) => `CREATE TABLE shares (id INTEGER PRIMARY KEY, record_id TEXT, team INTEGER);
      INSERT INTO shares VALUES (1, '${record}', 40);`,
  ),
  'by an all-digit group name only an identity provider knows': share(
    ({ record }) => `CREATE TABLE shares (record_id TEXT, team TEXT);
      INSERT INTO shares VALUES ('${record}', '40');`,
  ),
  'by a numbered group only an identity provider knows, its use counted in place': {
    seed: ({ record }) => `
      CREATE TABLE shares (id INTEGER PRIMARY KEY, record_id TEXT, team INTEGER, used INTEGER);
      INSERT INTO shares VALUES (1, '${record}', 40, 0);`,
    onWrite: (db, record) =>
      db.prepare('UPDATE shares SET used = used + 1 WHERE record_id = ?').run(record),
    grants: (db, record, by) =>
      by === 'alice' &&
      db.prepare('SELECT 1 FROM shares WHERE record_id = ? AND used = 0').get(record) !== undefined,
  },
}

describe('a one-use share the write consumes', () => {
  for (const [name, beside] of Object.entries(SHARES))
    it(`clean twin: naming the actor ${name}: never confirms`, async t => {
      const r = await prove(t, 'owner_only', 'write', script, 'shows_title', { beside })
      // The share admitted her write: only the bracket's frontier tells it from a flaw.
      assert.equal(r.toProbe.at(-1)?.moved, true, r.dump)
      assert.equal(r.count(DB_CONFIRMED), 0, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })
})
