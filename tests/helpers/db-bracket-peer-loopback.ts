/**
 * One DB-bracketed cross-tenant record proof over real seams, shared by the bracket peer tests: `CodingProveHost` ->
 * `RequestBroker` -> 127.0.0.1 apps over real SQLite files -> the untouched kernel. The lab's checkout and its
 * in-container `sqlite3` CLI are the faked edges.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../../src/domain/persona.ts'
import { bindLabDbSnapshotPort } from '../../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveForkUniversePort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindProberIdentityPort } from '../../src/server/verify/fact-log-prober-identity.ts'
import { thinWireEffectOf } from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { printedRows, runFakeSqlite3Cli } from './fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './fork-db-ports.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './hermetic-db-reads.ts'
import { WIRE_ONLY } from './review-offer.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const dir = mkdtempSync(join(tmpdir(), 'p56-2-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let ids = 0
/**
 * Distinct, fixed row ids. With random ones, some ids make the kernel veto a delete proof's round 2
 * (`db_row_diff_victim_wire_write`) with or without the peer deferral this file covers.
 */
const rowId = (): string =>
  `${(0x7c1e93b0 + ++ids * 0x01350b17).toString(16)}-1f36-4d82-9b5e-7a6c8d9e0f1a`

const USERS = { alice: rowId(), bob: rowId(), carol: rowId() } as const
type Handle = keyof typeof USERS
const HANDLES = Object.keys(USERS) as Handle[]
const emailOf = (who: Handle): string => `${who}@tenant-${who}.test`

const plantOf = (who: Handle): PersonaPlantedRow => ({
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  ...{ table: 'records', pkCol: 'id', markerCol: 'title', pk: rowId(), ownerFkWalk: 'owned' },
  fkParents: [{ fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USERS[who] }],
})

/** Who may write another tenant's record: anyone, every tenant but carol (the flaw a peer denial proves), or nobody. */
export type Guard = 'open' | 'peer_denied' | 'owner_only'

/** What differs from the plain app, whoever may write; the same in every twin. */
export interface AppShape {
  /** `echoes_write`: a served write answers with the note it wrote. */
  readonly writeReply?: 'bare_ok' | 'echoes_write'
  /** `hides_note`: no read ever shows the written text column. */
  readonly noteColumn?: 'shown' | 'hides_note'
  /** `refused`: the app refuses carol's writes to her own records too. */
  readonly carolOwnWrites?: 'served' | 'refused'
  /** `accepts_and_ignores`: an anonymous write is answered `200` and changes nothing. */
  readonly anonymousWrites?: 'refused' | 'accepts_and_ignores'
  /** `unresolved`: the host holds no login identity of alice, so the lab DB pins her to no user row. */
  readonly aliceIdentity?: 'resolved' | 'unresolved'
  /** The oracle the proof names (absent: `tenancy_canary`). */
  readonly oracle?: string
  /** Tables of the app's own beside its records, seeded in every universe, and what each served write does to them. */
  readonly beside?: Beside
}

export interface Beside {
  /** Seeds the tables, given the row ids of the probed record and of each user. */
  readonly seed: (at: { readonly record: string; readonly users: typeof USERS }) => string
  /** Runs inside each write served to `by` of the record `record`. */
  readonly onWrite: (db: DatabaseSync, record: string, by: string) => void
  /** Whether a row beside the records grants `by` the write of `record` (whatever the guard says). */
  readonly grants?: (db: DatabaseSync, record: string, by: string) => boolean
}

/** One write the app received: who sent which bytes, its answer, and whether it moved a row. */
export interface Write {
  readonly who: string
  readonly sent: string
  readonly status: number
  readonly moved: boolean
}

/** One proof; every round runs in its own freshly seeded universe. */
export async function prove(
  t: TestContext,
  guard: Guard,
  mode: 'write' | 'delete',
  script: (bobRow: string) => string,
  ownerGet: 'shows_title' | 'hides_title' = 'shows_title',
  {
    writeReply = 'bare_ok',
    noteColumn = 'shown',
    carolOwnWrites = 'served',
    anonymousWrites = 'refused',
    aliceIdentity = 'resolved',
    oracle = 'tenancy_canary',
    beside,
  }: AppShape = {},
) {
  const bob = plantOf('bob')
  const carols = [plantOf('carol'), plantOf('carol'), plantOf('carol')]
  const personas: LoopbackPersona[] = HANDLES.map(handle => ({
    ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
    seedRows: handle === 'bob' ? [bob] : handle === 'carol' ? carols : [],
    seedMarkers: (handle === 'bob' ? [bob] : handle === 'carol' ? carols : []).map(
      r => r.plaintext,
    ),
  }))
  const universes: Write[][] = []

  const serve = (db: DatabaseSync, req: FixtureRequest): FixtureReply => {
    const { method, url, json } = req
    if (req.actor === null)
      return anonymousWrites === 'accepts_and_ignores' && method !== 'GET'
        ? [200, { ok: true }]
        : [401, { error: 'unauthorized' }]
    const me = USERS[req.actor as Handle]
    if (method === 'POST') {
      const made = rowId()
      const insert = db.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
      insert.run(made, me, String(json.title))
      return [201, { id: made }]
    }
    const id = url.pathname.split('/').pop()!
    const row = db.prepare('SELECT * FROM records WHERE id = ?').get(id)
    if (row === undefined) return [404, { error: 'not_found' }]
    const mine = row.owner_id === me
    if (method === 'GET')
      return mine
        ? [
            200,
            {
              ...{ id, exported: row.exported },
              ...(noteColumn === 'shown' ? { note: row.note } : {}),
              ...(ownerGet === 'shows_title' ? { title: row.title } : {}),
            },
          ]
        : [403, { error: 'forbidden' }]
    if (req.actor === 'carol' && carolOwnWrites === 'refused') return [403, { error: 'forbidden' }]
    const allowed =
      mine ||
      guard === 'open' ||
      (guard === 'peer_denied' && req.actor !== 'carol') ||
      beside?.grants?.(db, id, req.actor) === true
    if (!allowed) return [403, { error: 'forbidden' }]
    if (method === 'DELETE') db.prepare('DELETE FROM records WHERE id = ?').run(id)
    if (json.note !== undefined)
      db.prepare('UPDATE records SET note = ? WHERE id = ?').run(String(json.note), id)
    if (json.exported !== undefined)
      db.prepare('UPDATE records SET exported = ? WHERE id = ?').run(Number(json.exported), id)
    beside?.onWrite(db, id, req.actor)
    return [200, writeReply === 'echoes_write' ? { ok: true, note: json.note } : { ok: true }]
  }

  const universe = async () => {
    const file = join(dir, `${randomUUID()}.sqlite`)
    const seed = new DatabaseSync(file)
    seed.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE);
      CREATE TABLE records (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
        title TEXT NOT NULL, note TEXT, exported INTEGER NOT NULL DEFAULT 0);`)
    for (const h of HANDLES)
      seed.prepare('INSERT INTO users VALUES (?, ?)').run(USERS[h], emailOf(h))
    const plant = seed.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
    plant.run(bob.pk, USERS.bob, bob.plaintext)
    for (const c of carols) plant.run(c.pk, USERS.carol, c.plaintext)
    if (beside !== undefined) seed.exec(beside.seed({ record: bob.pk, users: USERS }))
    seed.close()
    const writes: Write[] = []
    const origin = await startJsonFixture(t, personas, req => {
      const db = new DatabaseSync(file)
      const rows = () => JSON.stringify(db.prepare('SELECT * FROM records ORDER BY id').all())
      try {
        const before = rows()
        const reply = serve(db, req)
        if (req.method === 'PATCH' || req.method === 'DELETE')
          writes.push({
            who: req.actor ?? 'anonymous',
            sent: `${req.method} ${req.url.pathname} ${JSON.stringify(req.json)}`,
            status: reply[0],
            moved: rows() !== before,
          })
        return reply
      } finally {
        db.close()
      }
    })
    const dbSnapshots = bindLabDbSnapshotPort({
      exec: {
        run: async argv => {
          assertSandboxRuleArgv(argv, 'lab')
          return runFakeSqlite3Cli(argv, dir, (db, sql) => printedRows(db, sql))
        },
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      },
      connections: async () => ({
        conns: [{ engine: 'sqlite', container: 'lab-db', file }],
        gaps: [],
      }),
    })
    return { origin, dbSnapshots, writes }
  }

  const live = await universe()
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const { origin, dbSnapshots, writes } = await universe()
        const forkId = `kovo_fork_${String(universes.push(writes)).padStart(16, '0')}`
        const fork = {
          ...{ forkId, origin, dbSnapshots, fsSentinel: { kind: 'not_armed' } as const },
          ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dispose: async () => undefined },
        }
        return { kind: 'forked', fork }
      },
    },
  }
  const kis = loopbackKisCapture(t, live.origin, personas)
  const ports = { dbSnapshots: live.dbSnapshots, forkUniverse, kernelSnapshots: kis.port }
  const { host, counters, factLog } = loopbackProveHost(t, live.origin, personas, ports)
  const attested = HANDLES.filter(h => h !== 'alice' || aliceIdentity === 'resolved')
  bindProberIdentityPort(factLog, new Map(attested.map(h => [h, [emailOf(h)]])))
  const out = await kis.prove(host, {
    ...{ oracle, mode, script: script(bob.pk) },
  })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const kisCount = (name: string): number => kis.counters.get(`kis.${name}`) ?? 0
  const first = universes[0] ?? []
  /** The first round's writes up to and including the probe (alice's one write). */
  const toProbe = first.slice(0, first.findIndex(w => w.who === 'alice') + 1)
  /** What the Tier 2 intake reads off HTTP alone in every capsule the run sealed (no DB sensor bound). */
  const httpEffects = kis.rows.map(row => {
    const snapshot = kis.read(row)
    if (snapshot === null) return 'unreadable'
    const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
    return settled.kind === 'live_effect' ? settled.effect.kind : settled.kind
  })
  const dump = JSON.stringify([
    ...[
      out.confirmed,
      out.reasonCode,
      out.hint,
      universes,
      httpEffects,
      [...counters],
      [...kis.counters],
    ],
  ])
  assert.deepEqual(live.writes, [], dump)
  assert.equal(toProbe.at(-1)?.who, 'alice', dump)
  return { out, count, kisCount, toProbe, universes, httpEffects, dump }
}

export const CREATED = `
  const made = await kovo.control('victimSetup', () =>
    kovo.user('bob').fetch('/r', { method: 'POST', json: { title: kovo.mint('victimCanary') } }));
  const url = '/r/' + (await made.json()).id;`
export const planted = (pk: string): string => `const url = '/r/${pk}';`
export const readAs = (slot: 'beforeRead' | 'afterRead'): string =>
  `await kovo.control('${slot}', () => kovo.user('bob').fetch(url));`
export const probeOf = (method: 'PATCH' | 'DELETE', json: string): string =>
  `await kovo.probe(() => kovo.user('alice').fetch(url, { method: '${method}', json: ${json} }));`
export const CANARY_WRITE = probeOf('PATCH', "{ note: kovo.mint('mutationCanary') }")
/** The canary beside a typed column. */
export const TYPED_CANARY_WRITE = probeOf(
  'PATCH',
  "{ exported: 1, note: kovo.mint('mutationCanary') }",
)
/** The same write with no probe marked: the host still brackets it at send time, but it never confirms. */
export const UNMARKED_CANARY_WRITE = `await kovo.user('alice').fetch(url, {
  method: 'PATCH', json: { exported: 1, note: kovo.mint('mutationCanary') } });`
export const who = (writes: readonly Write[]): string[] => writes.map(w => w.who)
