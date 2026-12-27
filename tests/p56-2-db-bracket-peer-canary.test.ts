/**
 * The DB write bracket's third-tenant peer replay against the probe's own mutation (Rung 1, `<5s`, `$0`):
 *   - a probe carrying the round's mutation canary beside a served owner baseline settles over HTTP, so no peer replay
 *     lands that canary first: the probe itself moves the row;
 *   - a canary write the settlement binds no owner canary for (its GET hides the planted marker, or shows another row's)
 *     keeps the peer replay: it confirms only on the DB row diff, and an unmarked write opens the same bracket;
 *   - every other write (a flag flip, a delete) keeps its byte-identical peer replay inside `(s0, s1)`, after the
 *     anonymous one, and still confirms on the DB row diff, a served owner canary and baseline included;
 *   - a peer write that landed the same bytes first leaves the probe an empty delta, which is never sealed as a no-op;
 *   - clean twins never confirm.
 * Real seams: `CodingProveHost` -> `RequestBroker` -> 127.0.0.1 apps over real SQLite files -> the untouched kernel; the
 * lab's checkout and its in-container `sqlite3` CLI are the faked edges.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { DbRowObservation, HostDbRowSnapshotFact } from '../src/server/host-db-snapshot-log.ts'
import {
  openDbMutationWitnessLedger,
  type DbMutationDeltaInput,
} from '../src/server/runtime/lab/lab-db-mutation-delta.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  newDbBracketLedger,
  type DbBracketPhase,
} from '../src/server/verify/coding-prove/prove-db-bracket-ledger.ts'
import { sealRoundMutationWitness } from '../src/server/verify/coding-prove/prove-db-universe-port.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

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
type Guard = 'open' | 'peer_denied' | 'owner_only'

/** One write the app received: who sent which bytes, its answer, and whether it moved a row. */
interface Write {
  readonly who: string
  readonly sent: string
  readonly status: number
  readonly moved: boolean
}

/** One proof; every round runs in its own freshly seeded universe. */
async function prove(
  t: TestContext,
  guard: Guard,
  mode: 'write' | 'delete',
  script: (bobRow: string) => string,
  ownerGet: 'shows_title' | 'hides_title' = 'shows_title',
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
    if (req.actor === null) return [401, { error: 'unauthorized' }]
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
              ...{ id, note: row.note, exported: row.exported },
              ...(ownerGet === 'shows_title' ? { title: row.title } : {}),
            },
          ]
        : [403, { error: 'forbidden' }]
    const allowed = mine || guard === 'open' || (guard === 'peer_denied' && req.actor !== 'carol')
    if (!allowed) return [403, { error: 'forbidden' }]
    if (method === 'DELETE') db.prepare('DELETE FROM records WHERE id = ?').run(id)
    if (json.note !== undefined)
      db.prepare('UPDATE records SET note = ? WHERE id = ?').run(String(json.note), id)
    if (json.exported !== undefined)
      db.prepare('UPDATE records SET exported = ? WHERE id = ?').run(Number(json.exported), id)
    return [200, { ok: true }]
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
  const ports = { dbSnapshots: live.dbSnapshots, forkUniverse }
  const { host, counters, factLog } = loopbackProveHost(t, live.origin, personas, ports)
  bindProberIdentityPort(factLog, new Map(HANDLES.map(h => [h, [emailOf(h)]])))
  const out = await host.runProofScript({
    ...{ oracle: 'tenancy_canary', mode, script: script(bob.pk) },
  })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const first = universes[0] ?? []
  /** The first round's writes up to and including the probe (alice's one write). */
  const toProbe = first.slice(0, first.findIndex(w => w.who === 'alice') + 1)
  const dump = JSON.stringify([out.confirmed, out.reasonCode, out.hint, universes, [...counters]])
  assert.deepEqual(live.writes, [], dump)
  assert.equal(toProbe.at(-1)?.who, 'alice', dump)
  return { out, count, toProbe, dump }
}

const CREATED = `
  const made = await kovo.control('victimSetup', () =>
    kovo.user('bob').fetch('/r', { method: 'POST', json: { title: kovo.mint('victimCanary') } }));
  const url = '/r/' + (await made.json()).id;`
const planted = (pk: string): string => `const url = '/r/${pk}';`
const readAs = (slot: 'beforeRead' | 'afterRead'): string =>
  `await kovo.control('${slot}', () => kovo.user('bob').fetch(url));`
const probeOf = (method: 'PATCH' | 'DELETE', json: string): string =>
  `await kovo.probe(() => kovo.user('alice').fetch(url, { method: '${method}', json: ${json} }));`
const CANARY_WRITE = probeOf('PATCH', "{ note: kovo.mint('mutationCanary') }")
/** The canary beside a typed column. */
const TYPED_CANARY_WRITE = probeOf('PATCH', "{ exported: 1, note: kovo.mint('mutationCanary') }")
/** The same write with no probe marked: the host still brackets it at send time, but it never confirms. */
const UNMARKED_CANARY_WRITE = `await kovo.user('alice').fetch(url, {
  method: 'PATCH', json: { exported: 1, note: kovo.mint('mutationCanary') } });`
/** bob's own read of the record, filling no slot. */
const PLAIN_OWNER_READ = "await kovo.user('bob').fetch(url);"
const FLAG_WRITE = probeOf('PATCH', '{ exported: 1 }')
const DELETE = probeOf('DELETE', '{}')

const who = (writes: readonly Write[]): string[] => writes.map(w => w.who)

describe('a canary write beside a served owner baseline defers the peer replay', () => {
  for (const [target, setup] of [
    ['created in-round', () => CREATED],
    ['host-planted', planted],
  ] as const)
    it(`TP twin: ${target}: the probe lands its own canary, and its delta is sealed`, async t => {
      const r = await prove(t, 'open', 'write', pk =>
        [setup(pk), readAs('beforeRead'), CANARY_WRITE, readAs('afterRead')].join('\n'),
      )
      assert.deepEqual(who(r.toProbe), ['anonymous', 'alice'], r.dump)
      assert.equal(r.toProbe.at(-1)!.moved, true, r.dump)
      assert.ok(r.count('db_row_bracket.peer_deferred') >= 1, r.dump)
      assert.ok(r.count('db_mutation_witness.sealed.complete') >= 1, r.dump)
      assert.equal(r.count('db_mutation_witness.masked_by_control'), 0, r.dump)
    })

  it('a canary write with no owner baseline keeps its peer replay', async t => {
    const r = await prove(t, 'peer_denied', 'write', pk => `${planted(pk)}\n${CANARY_WRITE}`)
    assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
    assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
  })

  it('clean twin: an owner-only app never confirms', async t => {
    const r = await prove(t, 'owner_only', 'write', () =>
      [CREATED, readAs('beforeRead'), CANARY_WRITE, readAs('afterRead')].join('\n'),
    )
    assert.ok(r.count('db_row_bracket.peer_deferred') >= 1, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })
})

describe('a canary write with no bound owner canary keeps its peer replay', () => {
  const script = (pk: string) => [planted(pk), readAs('beforeRead'), TYPED_CANARY_WRITE].join('\n')

  const plainRead = (pk: string) => [planted(pk), PLAIN_OWNER_READ, TYPED_CANARY_WRITE].join('\n')

  // The owner read fills no slot here. A `beforeRead` one arms the host's owner re-reads inside `(s0, s1)`, and the
  // kernel's run veto refuses the DB row diff over them (`db_row_diff_victim_wire_write`).
  it('TP twin: the owner GET hides the marker: the probe still confirms on the DB row diff', async t => {
    const r = await prove(t, 'peer_denied', 'write', plainRead, 'hides_title')
    assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
    assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count('causal_write.db_row_diff.confirmed'), 2, r.dump)
  })

  for (const [name, write, unclaimed] of [
    ['a probed', TYPED_CANARY_WRITE, false],
    ['an unmarked', UNMARKED_CANARY_WRITE, true],
  ] as const)
    it(`a bound baseline that hides the marker never defers the peer of ${name} write`, async t => {
      const steps = (pk: string) => [planted(pk), readAs('beforeRead'), write].join('\n')
      const r = await prove(t, 'peer_denied', 'write', steps, 'hides_title')
      assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
      assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
      assert.equal(r.count('db_row_bracket.opened.unclaimed') >= 1, unclaimed, r.dump)
      if (unclaimed) assert.equal(r.out.confirmed, false, r.dump)
    })

  for (const [name, steps] of [
    ['a bound baseline', script],
    ['a plain owner read', plainRead],
  ] as const)
    it(`clean twin: an owner-only app never confirms (${name})`, async t => {
      const r = await prove(t, 'owner_only', 'write', steps, 'hides_title')
      assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })

  it("a served baseline of the owner's other row never defers the probed row's peer", async t => {
    const r = await prove(t, 'peer_denied', 'write', pk =>
      [`{${CREATED}`, `${readAs('beforeRead')} }`, planted(pk), CANARY_WRITE].join('\n'),
    )
    assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
    assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
  })
})

describe('a write with no mutation canary keeps the peer replay inside (s0, s1)', () => {
  it('a landed peer replay is byte-identical, follows the anonymous one, and seals no no-op', async t => {
    const r = await prove(t, 'open', 'write', pk => `${planted(pk)}\n${FLAG_WRITE}`)
    const [anon, peer, probe] = r.toProbe
    assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
    assert.equal(peer!.sent, probe!.sent, r.dump)
    assert.deepEqual([anon!.moved, peer!.moved, probe!.moved], [false, true, false], r.dump)
    assert.ok(r.count('db_mutation_witness.masked_by_control') >= 1, r.dump)
    assert.equal(r.count('db_mutation_witness.sealed.complete'), 0, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })

  // A served owner canary and baseline alone must not defer the peer: these findings confirm only on the DB row diff.
  for (const [name, mode, steps] of [
    ['a flag write', 'write', [FLAG_WRITE]],
    ['a delete', 'delete', [DELETE, readAs('afterRead')]],
  ] as const) {
    const script = () => [CREATED, readAs('beforeRead'), ...steps].join('\n')
    it(`TP twin: ${name} on a created, read-back record still confirms`, async t => {
      const r = await prove(t, 'peer_denied', mode, script)
      assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
      assert.equal(r.out.confirmed, true, r.dump)
      assert.equal(r.count('causal_write.db_row_diff.confirmed'), 2, r.dump)
    })
    it(`clean twin: ${name} an owner-only app refuses never confirms`, async t => {
      const r = await prove(t, 'owner_only', mode, script)
      assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.count('db_mutation_witness.masked_by_control'), 0, r.dump)
    })
  }
})

describe('sealRoundMutationWitness: the control window', () => {
  const PHASES = { s0PreControl: 's0', s1PreProbe: 's1', s2PostProbe: 's2' } as const
  const row = (table: string, exported: string): DbRowObservation => ({
    ...{ table, pk: 'r1', presence: 'present' },
    owner: { kind: 'owned', principal: 'bob', tenant: 'tenant-bob' },
    cells: [
      { column: 'exported', valueClass: 'boolean', value: { kind: 'text', spelling: exported } },
    ],
  })
  /** Seal over three reads, each giving `[records.exported, jobs.exported]`. */
  function seal(
    reads: readonly [string, string][],
    controlWrites: 'all_refused' | 'may_have_landed',
  ) {
    const ledger = newDbBracketLedger()
    for (const [i, phase] of (Object.keys(PHASES) as (keyof typeof PHASES)[]).entries()) {
      const rows = [row('records', reads[i]![0]), row('jobs', reads[i]![1])]
      const fact: HostDbRowSnapshotFact = {
        ...{ snapshotId: `epoch:${phase}`, epochId: 'epoch', phase: PHASES[phase] },
        ...{ ownershipDigest: 'a'.repeat(64), catalogDigest: 'c'.repeat(64) },
        span: { startOrder: i * 2, endOrder: i * 2 + 1 },
        tables: ['records', 'jobs'],
        capture: { kind: 'complete', rows, rowCount: rows.length, digest: 'd'.repeat(64) },
        hostSignature: 'e'.repeat(64),
      }
      const plane = [] as unknown as (typeof ledger.snapshots)[number]['plane']
      ledger.snapshots.push({ phase: phase satisfies DbBracketPhase, fact, plane })
    }
    const counted: string[] = []
    const sealed: DbMutationDeltaInput[] = []
    const real = openDbMutationWitnessLedger()
    sealRoundMutationWitness(
      {
        onCounter: name => void counted.push(name.replace('coding_prove.db_mutation_witness.', '')),
        dbMutationWitnesses: { seal: input => (sealed.push(input), real.seal(input)) },
      },
      { fork: newSharedRoundForkLedger(), dbRowSnapshots: ledger },
      { exchangeId: 'ex-probe', controlWrites },
      () => ({
        originQuiesce: {
          kind: 'broker_origin_quiesced',
        } as ReturnType<Parameters<typeof sealRoundMutationWitness>[3]>['originQuiesce'],
      }),
    )
    return { counted, ambient: sealed.map(s => s.ambientTables) }
  }

  it('an empty delta behind a landed control write seals nothing', () => {
    const r = seal(
      [
        ['0', '0'],
        ['1', '0'],
        ['1', '0'],
      ],
      'may_have_landed',
    )
    assert.deepEqual(r, { counted: ['masked_by_control'], ambient: [] })
  })
  it('an empty delta behind refused controls is a real no-op, ambient drift included', () => {
    const still = seal(
      [
        ['0', '0'],
        ['0', '0'],
        ['0', '0'],
      ],
      'all_refused',
    )
    assert.deepEqual(still, { counted: ['sealed.complete'], ambient: [[]] })
    const drift = seal(
      [
        ['0', '0'],
        ['0', '1'],
        ['0', '1'],
      ],
      'all_refused',
    )
    assert.deepEqual(drift, { counted: ['sealed.complete'], ambient: [['jobs']] })
  })
  it('a served control that moved no row masks nothing', () => {
    const r = seal(
      [
        ['0', '0'],
        ['0', '0'],
        ['0', '0'],
      ],
      'may_have_landed',
    )
    assert.deepEqual(r, { counted: ['sealed.complete'], ambient: [[]] })
  })
  it('a probe that moved a row is sealed, with every table the control window moved as ambient', () => {
    const r = seal(
      [
        ['0', '0'],
        ['1', '1'],
        ['0', '1'],
      ],
      'may_have_landed',
    )
    assert.deepEqual(r, { counted: ['sealed.complete'], ambient: [['jobs', 'records']] })
  })
})
