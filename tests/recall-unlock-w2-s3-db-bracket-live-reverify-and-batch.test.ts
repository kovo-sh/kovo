/**
 * RECALL-UNLOCK W2-3 (Rung 1, hermetic SQLite, `$0`, < 5s): the DB-bracket snapshot speedup stays sound.
 *   - (a) `captureDbRowSnapshot` (cached `knownGraph`, batched `classifyLocated`) yields the SAME rows, links, custody,
 *     owner proofs and `ownershipDigest` as the sequential unbatched walk over a freshly introspected catalog;
 *   - (b) a mid-bracket identity-row, tenant-root, membership or duplicate-identity mutation between `s1` and `s2`
 *     still moves `ownershipDigest` / the grant frontier, and the kernel's `frameStable()` rejects the bracket (0 FP);
 *   - (c) a write bracket with no fresh canary never calls the DB-wide `locate` (a deleted planted row still reads
 *     `absent` live), a fresh canary alone is located; a read pre-window addressing no planted key never locates;
 *   - (d) no capture introspects the catalog, and the batched capture issues far fewer engine selects.
 * Synthetic names only (`projects`, `docs`, `alice` / `bob`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type {
  DbRowObservation,
  HostDbRowSnapshotFact,
  RowOwnerCustody,
} from '../src/server/host-db-snapshot-log.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { frameStable, type FrameRead } from '../src/server/kernel/causal/frame-stable.ts'
import {
  createDbPlant,
  type DbPlant,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import {
  captureDbRowSnapshot,
  type CanaryLocation,
  type DbRowTarget,
  type DbSnapshotPort,
  type DbSnapshotReadOutcome,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { classifyRowWithFrontier } from '../src/server/runtime/lab/lab-db-row-frontier.ts'
import { resolveLiveRowOwnership } from '../src/server/runtime/lab/lab-db-row-ownership.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { locatedTargetsOf } from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'w2-s3-db-bracket-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const exec: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
    try {
      return printedRows(db, argv.at(-1)!)
    } finally {
      db.close()
    }
  },
  readSession: HERMETIC_READS,
}

const PERSONAS: readonly LabPlantPersona[] = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
]
const CTX = { personas: PERSONAS }
const ALICE = { principal: 'alice', tenant: 'tenant_a' }
const BOB = { principal: 'bob', tenant: 'tenant_b' }
const signal = (): AbortSignal => new AbortController().signal

let seq = 0
/** `comments -> docs -> projects -> tenants`; bob's tenant is `tenants:2`, alice's `tenants:1`. */
function seedDb(): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec('PRAGMA journal_mode = MEMORY; PRAGMA synchronous = OFF;')
  db.exec(`BEGIN;
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, role TEXT NOT NULL,
      tenant_id INTEGER NOT NULL REFERENCES tenants(id));
    CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE projects (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id), title TEXT);
    CREATE TABLE docs (id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id), title TEXT);
    CREATE TABLE comments (id INTEGER PRIMARY KEY, doc_id INTEGER NOT NULL REFERENCES docs(id), body TEXT);
    INSERT INTO tenants (id, name) VALUES (1, 'ta'), (2, 'tb');
    INSERT INTO users (id, username, role, tenant_id) VALUES (101, 'alice', 'member', 1), (102, 'bob', 'member', 2);
    INSERT INTO projects (id, tenant_id, title) VALUES (10, 2, 'p10'), (20, 1, 'p20');
    INSERT INTO docs (id, project_id, title) VALUES (1, 10, 'd1'), (2, 10, 'd2'), (3, 20, 'd3'), (4, 10, 'd4');
    INSERT INTO comments (id, doc_id, body) VALUES (5, 1, 'c5'), (6, 2, 'c6'), (7, 3, 'c7');
    COMMIT;`)
  db.close()
  return file
}

const write = (file: string, sql: string): void => {
  const db = new DatabaseSync(file)
  db.exec(sql)
  db.close()
}

/** The lab plant with its `introspect` / `selectRows` calls counted. */
function countedPlant(file: string): {
  plant: DbPlant
  calls: { introspect: number; select: number }
} {
  const inner = createDbPlant({ engine: 'sqlite', container: 'lab-db', file }, exec)
  const calls = { introspect: 0, select: 0 }
  const counted = (port: DbPlant): DbPlant => ({
    ...port,
    introspect: s => {
      calls.introspect++
      return port.introspect(s)
    },
    selectRows: (reqs, s) => {
      calls.select++
      return port.selectRows(reqs, s)
    },
    readSnapshot: (s, body) => port.readSnapshot(s, view => body(counted(view))),
  })
  return { plant: counted(inner), calls }
}

const TARGETS: readonly DbRowTarget[] = [
  { table: 'docs', pk: '1', owner: BOB },
  { table: 'docs', pk: '2', owner: BOB },
  { table: 'docs', pk: '3', owner: ALICE },
  { table: 'comments', pk: '5', owner: BOB },
  { table: 'comments', pk: '6', owner: BOB },
]

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const keyOf = (r: { table: string; pk: string }): string => JSON.stringify([r.table, r.pk])

/** The pre-W2-3 sequential unbatched classification (each target re-read, one walk at a time), as reference. */
async function sequentialReference(plant: DbPlant, targets: readonly DbRowTarget[]) {
  const resolution = await resolveLiveRowOwnership(plant, PERSONAS, signal())
  const sorted = [...targets].sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
  const custody = new Map<string, RowOwnerCustody>()
  const proofs = new Map<string, unknown>()
  const links = new Map<string, DbRowObservation>()
  for (const t of sorted) {
    const c = await classifyRowWithFrontier(plant, t, resolution, signal())
    assert.equal(c.kind, 'classified')
    if (c.kind !== 'classified') throw new Error('unreachable')
    custody.set(keyOf(t), c.custody.owner)
    if (c.custody.kind === 'owned') proofs.set(keyOf(t), c.custody.proof)
    for (const r of c.links) {
      const prior = links.get(keyOf(r))
      const merged =
        prior === undefined || prior.owner.kind !== 'owned'
          ? r
          : r.owner.kind !== 'owned'
            ? prior
            : prior.owner.principal === r.owner.principal && prior.owner.tenant === r.owner.tenant
              ? r
              : { ...r, owner: { kind: 'owner_fk_unproven', reason: 'U6' } as const }
      links.set(keyOf(r), merged)
    }
  }
  for (const t of sorted) links.delete(keyOf(t))
  const linkRows = [...links.values()].sort(
    (a, b) => byText(a.table, b.table) || byText(a.pk, b.pk),
  )
  return { resolution, custody, proofs, links: linkRows }
}

/** One capture as the kernel's `FrameStable` reads it (only the fields it judges). */
function frameOf(out: DbSnapshotReadOutcome): FrameRead {
  assert.equal(out.capture.kind, 'complete')
  if (out.capture.kind !== 'complete') throw new Error('unreachable')
  const fact = {
    ownershipDigest: out.ownershipDigest,
    capture: { kind: 'complete', links: out.capture.links },
  } as unknown as HostDbRowSnapshotFact
  const links = new Map(
    out.capture.links.map(r => [
      keyOf(r),
      { row: r, cells: new Map(r.cells.map(c => [c.column, c])) },
    ]),
  )
  return { fact, links }
}

describe('W2-3 (a)+(d): batched capture parity with the sequential unbatched walk', () => {
  it('identical rows, links, custody, proofs and ownershipDigest; zero introspection; fewer selects', async () => {
    const file = seedDb()
    const ref = countedPlant(file)
    const expected = await sequentialReference(ref.plant, TARGETS)
    const { plant, calls } = countedPlant(file)
    const graph = await plant.introspect(signal())
    calls.introspect = 0
    const out = await captureDbRowSnapshot(plant, TARGETS, CTX, signal(), graph)
    assert.equal(calls.introspect, 0, 'a capture never re-introspects the catalog')
    assert.equal(out.capture.kind, 'complete')
    if (out.capture.kind !== 'complete') return
    assert.equal(out.ownershipDigest, expected.resolution.ownershipDigest)
    assert.deepEqual(out.unresolvedParties, [])
    assert.deepEqual(out.capture.links, expected.links)
    assert.ok(out.capture.links.length > 0)
    for (const r of out.capture.rows) {
      assert.equal(r.presence, 'present')
      assert.deepEqual(r.owner, expected.custody.get(keyOf(r)), keyOf(r))
      assert.deepEqual(out.ownerProofs.get(keyOf(r)), expected.proofs.get(keyOf(r)), keyOf(r))
    }
    assert.ok(out.ownerProofs.size > 0)
    // The batched capture (owner plane + one target read + level-batched walks) beats the sequential walk's selects.
    const sequentialSelects = ref.calls.select
    assert.ok(
      calls.select > 0 && calls.select * 2 <= sequentialSelects,
      `batched ${calls.select} selects vs sequential ${sequentialSelects}`,
    )
  })

  it('a deleted target reads absent and its siblings keep their identical live custody', async () => {
    const file = seedDb()
    write(file, 'DELETE FROM comments WHERE id = 6;')
    const { plant } = countedPlant(file)
    const graph = await plant.introspect(signal())
    const out = await captureDbRowSnapshot(plant, TARGETS, CTX, signal(), graph)
    assert.equal(out.capture.kind, 'complete')
    if (out.capture.kind !== 'complete') return
    const gone = out.capture.rows.find(r => r.table === 'comments' && r.pk === '6')
    assert.equal(gone?.presence, 'absent')
    const present = TARGETS.filter(t => !(t.table === 'comments' && t.pk === '6'))
    const expected = await sequentialReference(countedPlant(file).plant, present)
    assert.deepEqual(out.capture.links, expected.links)
  })
})

describe('W2-3 (b): every mid-bracket ownership-plane move still trips frameStable (0 FP)', () => {
  const cases: readonly { name: string; sql: string; digestMoves: boolean }[] = [
    {
      name: "bob's identity row role",
      sql: "UPDATE users SET role = 'admin' WHERE id = 102;",
      digestMoves: true,
    },
    {
      name: 'a duplicate principal identity value',
      sql: "INSERT INTO users (id, username, role, tenant_id) VALUES (104, 'bob', 'member', 1);",
      digestMoves: true,
    },
    {
      name: "bob's tenant root",
      sql: "UPDATE tenants SET name = 'tb2' WHERE id = 2;",
      digestMoves: false,
    },
    {
      name: 'a new tenant membership',
      sql: "INSERT INTO users (id, username, role, tenant_id) VALUES (105, 'dave', 'member', 2);",
      digestMoves: false,
    },
    {
      name: "a target's ancestor re-parented",
      sql: 'UPDATE projects SET tenant_id = 1 WHERE id = 10;',
      digestMoves: false,
    },
  ]
  for (const c of cases) {
    it(`${c.name} between s1 and s2`, async () => {
      const file = seedDb()
      const { plant, calls } = countedPlant(file)
      const graph = await plant.introspect(signal())
      calls.introspect = 0
      const capture = () => captureDbRowSnapshot(plant, TARGETS, CTX, signal(), graph)
      const s0 = await capture()
      const s1 = await capture()
      assert.equal(frameStable([frameOf(s0), frameOf(s1)]), null, 'an unmoved bracket is stable')
      write(file, c.sql)
      const s2 = await capture()
      const fresh = await resolveLiveRowOwnership(plant, PERSONAS, signal())
      // The live capture's digest always equals a full fresh re-resolution's.
      assert.equal(s2.ownershipDigest, fresh.ownershipDigest)
      if (c.digestMoves) assert.notEqual(s2.ownershipDigest, s0.ownershipDigest)
      const s2Frame = s2.capture.kind === 'complete' ? frameOf(s2) : null
      if (s2Frame !== null) assert.notEqual(frameStable([frameOf(s0), frameOf(s1), s2Frame]), null)
      assert.equal(calls.introspect, 1, 'only the reference re-resolution introspected')
    })
  }
})

describe('W2-3 (c): canary locate gating', () => {
  const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`
  const [bobC, aliceC, freshC] = [marker(), marker(), marker()]
  const planted = (pk: string, plaintext: string): PersonaPlantedRow => ({
    plaintext,
    table: 'docs',
    pkCol: 'id',
    markerCol: 'title',
    pk,
    fkParents: [],
    ownerFkWalk: 'owned',
  })

  function harness(withFresh: boolean) {
    const located: string[][] = []
    const counters: string[] = []
    const port: DbSnapshotPort = {
      kind: 'bound',
      capture: () => Promise.reject(new Error('unused')),
      captureScope: () => Promise.reject(new Error('unused')),
      digestScope: () => Promise.reject(new Error('unused')),
      drainSessions: () => Promise.reject(new Error('unused')),
      locateAddressedRows: () => Promise.reject(new Error('unused')),
      scanGrantRows: () => Promise.reject(new Error('unused')),
      locateOwnedRows: () => Promise.reject(new Error('unused')),
      discover: () => Promise.reject(new Error('unused')),
      capturePlant: () => Promise.reject(new Error('unused')),
      captureCreatePre: () => Promise.reject(new Error('unused')),
      captureCreatePost: () => Promise.reject(new Error('unused')),
      locate: async canaries => {
        located.push(canaries.map(c => c.plaintext))
        return canaries.map((c): CanaryLocation => {
          const pk = c.plaintext === bobC ? '1' : c.plaintext === aliceC ? '3' : '9'
          return { kind: 'row', table: 'docs', pk, plantIndex: 0 }
        })
      },
    }
    const personaMap = new Map([
      [
        'bob',
        { id: 'bob', authenticated: true, tenant: 'tenant_b', seedRows: [planted('1', bobC)] },
      ],
      [
        'alice',
        { id: 'alice', authenticated: true, tenant: 'tenant_a', seedRows: [planted('3', aliceC)] },
      ],
    ])
    const core = {
      dbSnapshots: port,
      personaMap,
      evidence: { kind: 'recorded', factLog: new HostFactLog({}), recordedIds: new Set() },
      onCounter: (name: string) => void counters.push(name),
    } as unknown as ProveHostCore
    const state = {
      exchanges: withFresh
        ? [{ pathAndQuery: '/docs', requestBody: `{"title":"${freshC}"}`, actorPersona: 'bob' }]
        : [],
      canaries: withFresh ? [{ kind: 'victimCanary', plaintext: freshC }] : [],
      notes: [],
      fork: newSharedRoundForkLedger(),
    } as unknown as RoundState
    return { core, state, located, counters }
  }

  it('write mode with no fresh canary never calls port.locate', async () => {
    const h = harness(false)
    const got = await locatedTargetsOf(h.core, h.state, signal(), { kind: 'fresh_only' })
    assert.deepEqual(got, [])
    assert.deepEqual(h.located, [])
  })

  it('write mode locates only the fresh HTTP-created canary', async () => {
    const h = harness(true)
    const got = await locatedTargetsOf(h.core, h.state, signal(), { kind: 'fresh_only' })
    assert.deepEqual(h.located, [[freshC]])
    assert.deepEqual(
      got.map(l => [l.target.pk, l.target.owner, l.plaintext]),
      [['9', BOB, freshC]],
    )
  })

  it('a planted row deleted mid-bracket still reads absent live (fail closed without a locate)', async () => {
    const file = seedDb()
    const { plant } = countedPlant(file)
    const graph = await plant.introspect(signal())
    const target: DbRowTarget = { table: 'docs', pk: '1', owner: BOB }
    const s0 = await captureDbRowSnapshot(plant, [target], CTX, signal(), graph)
    write(file, 'DELETE FROM comments WHERE doc_id = 1; DELETE FROM docs WHERE id = 1;')
    const s1 = await captureDbRowSnapshot(plant, [target], CTX, signal(), graph)
    assert.equal(s0.capture.kind === 'complete' && s0.capture.rows[0]!.presence, 'present')
    assert.equal(s1.capture.kind === 'complete' && s1.capture.rows[0]!.presence, 'absent')
  })

  it('read mode: no fresh canary and no addressed planted key never locates; an addressed key locates all', async () => {
    const h = harness(false)
    const none = await locatedTargetsOf(h.core, h.state, signal(), {
      kind: 'when_addressed',
      addresses: () => false,
    })
    assert.deepEqual(none, [])
    assert.deepEqual(h.located, [])
    assert.ok(h.counters.includes('coding_prove.db_canary_locate.unaddressed'))
    const hit = await locatedTargetsOf(h.core, h.state, signal(), {
      kind: 'when_addressed',
      addresses: pk => pk === '3',
    })
    assert.deepEqual(h.located, [[bobC, aliceC]])
    assert.equal(hit.length, 2)
    const fresh = harness(true)
    await locatedTargetsOf(fresh.core, fresh.state, signal(), {
      kind: 'when_addressed',
      addresses: () => false,
    })
    assert.deepEqual(fresh.located, [[bobC, aliceC, freshC]])
  })
})
