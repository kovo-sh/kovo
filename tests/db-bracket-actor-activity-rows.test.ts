/**
 * `recall-1ce22b3e61`: an app that logs its actors' requests adds a row referencing the actor inside the very probe a
 * bracket judges (Rung 1, `$0`, < 5s). Every DB read is the production one over a real SQLite file
 * (`bindLabDbSnapshotPort` -> `signRoundDbFact`) and the kernel is untouched; the wire timeline is synthetic.
 *   - TP twins: an entry that only restates one standing at the first read leaves the frame still: the read confirms;
 *   - clean twins: a grant born mid-bracket, and any born row that may say more than a standing one, moves the frame.
 * Known gaps, pinned below: the first entry of its kind, or one like an entry since followed by another kind, reads
 * exactly as a role granted or granted again would, so it still moves the frame.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { DbRowTarget } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { BracketOpening } from '../src/server/runtime/lab/lab-db-row-frontier-batch.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { signRoundDbFact } from '../src/server/verify/coding-prove/prove-db-bracket-seal.ts'
import {
  ACTOR,
  assertConfirmed,
  CANARY,
  KEY,
  OWNER,
  PEER,
  PEER_PK,
  PK,
  reasonOf,
  settle,
  type BracketScenario,
  type Who,
} from './helpers/dj-dbop-bracket.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-actor-activity-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const executor = {
  async run(argv: readonly string[]) {
    assertSandboxRuleArgv(argv, 'lab')
    return runFakeSqlite3Cli(argv, dir, printedRows)
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

const custody = (w: Who) => ({ principal: w.persona, tenant: w.tenant })
const TARGETS: readonly DbRowTarget[] = [
  { table: 'records', pk: PK, owner: custody(OWNER) },
  { table: 'records', pk: PEER_PK, owner: custody(PEER) },
]
/** The actor is the user 77. */
const SCHEMA = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
  CREATE TABLE records (id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT, secret TEXT);
  CREATE TABLE entries (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), kind TEXT, note TEXT,
    at DATETIME DEFAULT CURRENT_TIMESTAMP);
  INSERT INTO users VALUES (3, 'owner'), (77, 'attacker'), (5, 'peer');
  INSERT INTO records VALUES ('${PK}', 3, 'quarterly plan', '${CANARY}'), ('${PEER_PK}', 5, 'peer notes', 'peer-value');`
const STANDING = `INSERT INTO entries VALUES (1, 77, 'record.read', NULL, '2026-01-01 00:00:00');`
const BORN = `INSERT INTO entries (user_id, kind) VALUES (77, 'record.read');`

let seq = 0
/** One read bracket over a fresh database, `during` applied between its two reads. */
async function bracket(seed: string, during: string): Promise<BracketScenario> {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const exec = (sql: string): void => {
    const db = new DatabaseSync(file)
    db.exec(sql)
    db.close()
  }
  exec(SCHEMA + seed)
  const conn = { engine: 'sqlite', container: 'lab-db', file } as const
  const connections = async () => ({ conns: [conn], gaps: [] })
  const port = bindLabDbSnapshotPort({ exec: executor, connections })
  if (port.kind !== 'bound') return assert.fail(port.reason)
  const personas = [OWNER, ACTOR, PEER].map(w => ({
    ...{ handle: w.persona, tenant: w.tenant, identities: [w.persona] },
  }))
  const read = async (opening: BracketOpening | null) => {
    const judged = {
      kind: 'judged_row',
      target: TARGETS[0]!,
      actor: ACTOR.persona,
      opening,
    } as const
    const out = await port.capture(TARGETS, { personas, judged, lastPresent: [] }, signal)
    if (out.capture.kind !== 'complete') return assert.fail(JSON.stringify(out.capture))
    return { out, opening: { links: out.capture.links, upkeep: out.upkeep } }
  }
  const first = await read(null)
  exec(during)
  const last = await read(first.opening)
  return {
    mode: 'read',
    patch: (tag, fact) =>
      signRoundDbFact(
        { onCounter: () => undefined },
        { dbRowSnapshots: { epochId: 'epoch-1', signingKey: KEY } },
        { kind: 'phase', phase: tag },
        fact.span,
        tag === 'sPre' ? first.out : last.out,
      ),
  }
}

const DRAWN_TEXT = 'TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16))))'
/** An append-only table of the actor's entitlement whose latest row wins: one row a day, in order, unless `at` says. */
const history = (
  key: string,
  states: readonly string[],
  at: (i: number) => string = i => `2026-01-0${i + 1} 00:00:00`,
): string => `
  CREATE TABLE grants (id ${key}, user_id INTEGER REFERENCES users(id), state TEXT,
    at DATETIME DEFAULT CURRENT_TIMESTAMP);
  ${states.map((s, i) => `INSERT INTO grants (user_id, state, at) VALUES (77, '${s}', '${at(i)}');`).join('\n')}`
const REGRANT = `INSERT INTO grants (user_id, state) VALUES (77, 'grant');`

describe('a log entry of the actor born inside the probe', () => {
  it('TP: nothing born, the cross-tenant read confirms', async () => {
    assertConfirmed(await bracket(STANDING, 'SELECT 1;'))
  })

  it('TP: one more entry like a standing one: the read still confirms', async () => {
    assertConfirmed(await bracket(STANDING, BORN))
    assertConfirmed(await bracket(STANDING, BORN + BORN))
  })

  it("TP: one more entry like the actor's latest, after other kinds and beside another user's: confirms", async () => {
    const mixed = `INSERT INTO entries VALUES (1, 77, 'record.read', NULL, '2026-01-01 00:00:00'),
      (2, 77, 'login', NULL, '2026-01-02 00:00:00'), (3, 77, 'record.read', NULL, '2026-01-03 00:00:00'),
      (4, 3, 'login', NULL, '2026-01-04 00:00:00');`
    assertConfirmed(await bracket(mixed, BORN))
  })

  it('TP: a log keyed by no number, ordered by its instants alone: confirms', async () => {
    assertConfirmed(await bracket(history(DRAWN_TEXT, ['revoke', 'grant']), REGRANT))
  })
})

const ROLES = `
  CREATE TABLE user_roles (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), role TEXT, until DATETIME);
  INSERT INTO user_roles VALUES (1, 77, 'member', NULL), (2, 77, 'auditor', '2026-01-01 00:00:00');`
const MOVED: Readonly<Record<string, readonly [seed: string, during: string]>> = {
  'a role granted': [ROLES, `INSERT INTO user_roles VALUES (3, 77, 'admin', NULL);`],
  'an expired role granted again with no end': [
    ROLES,
    `INSERT INTO user_roles VALUES (3, 77, 'auditor', NULL);`,
  ],
  'an expired role granted again until later': [
    ROLES,
    `INSERT INTO user_roles VALUES (3, 77, 'auditor', '2999-01-01 00:00:00');`,
  ],
  'an expired role granted again until a time in no stated zone': [
    ROLES,
    `INSERT INTO user_roles VALUES (3, 77, 'auditor', '2026-01-02 00:00:00');`,
  ],
  "another user's role, granted to the actor": [
    `${ROLES} INSERT INTO user_roles VALUES (4, 5, 'admin', NULL);`,
    `INSERT INTO user_roles VALUES (5, 77, 'admin', NULL);`,
  ],
  'a share of the judged record': [
    STANDING,
    `INSERT INTO entries (user_id, kind, note) VALUES (77, 'record.read', '${PK}');`,
  ],
  'a role whose scope hangs off it by a declared key': [
    `${STANDING} CREATE TABLE scopes (id INTEGER PRIMARY KEY, entry INTEGER REFERENCES entries(id), scope TEXT);`,
    `${BORN} INSERT INTO scopes VALUES (1, 2, 'all');`,
  ],
  'a role whose scope hangs off it by an undeclared key': [
    `INSERT INTO entries VALUES (4101, 77, 'record.read', NULL, '2026-01-01 00:00:00');
     CREATE TABLE scopes (id INTEGER PRIMARY KEY, entry INTEGER, scope TEXT);`,
    `${BORN} INSERT INTO scopes VALUES (1, 4102, 'all');`,
  ],
  'a standing role taken away as its like is born': [
    STANDING,
    `${BORN} DELETE FROM entries WHERE id = 1;`,
  ],
  'a revoked grant given again': [history('INTEGER PRIMARY KEY', ['grant', 'revoke']), REGRANT],
  'a grant given, revoked, given and revoked, then given again': [
    history('INTEGER PRIMARY KEY', ['grant', 'revoke', 'grant', 'revoke']),
    REGRANT,
  ],
  'a revoked grant given again, keyed by no number': [
    history(DRAWN_TEXT, ['grant', 'revoke']),
    REGRANT,
  ],
  'a grant and its revocation in the same second, given again': [
    history(DRAWN_TEXT, ['revoke', 'grant'], () => '2026-01-01 00:00:00'),
    REGRANT,
  ],
  'a revocation later by its instant but not by its key, given again': [
    history('INTEGER PRIMARY KEY', ['revoke', 'grant'], i => `2026-01-0${2 - i} 00:00:00`),
    REGRANT,
  ],
  'known gap: the first entry of its kind': ['', BORN],
  'known gap: an entry like one since followed by another kind': [
    `${STANDING} INSERT INTO entries VALUES (2, 77, 'login', NULL, '2026-01-02 00:00:00');`,
    BORN,
  ],
}

describe('a row of the actor born inside the probe that may be a grant', () => {
  for (const [name, [seed, during]] of Object.entries(MOVED))
    it(`never confirms: ${name}`, async () => {
      assertConfirmed(await bracket(seed, 'SELECT 1;'))
      assert.equal(
        reasonOf(settle(await bracket(seed, during))),
        'db_row_diff_grant_frontier_moved',
      )
    })
})
