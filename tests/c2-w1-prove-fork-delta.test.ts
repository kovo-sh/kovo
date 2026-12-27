/**
 * Council 2 Wave 1 (`c2-w1-prove-fork-delta`, `<5s`, `$0`, Rung 1, zero LLM):
 *   - a `kovo.fork` proof round's DB brackets read the probe fork's OWN database through its fork-bound snapshot port
 *     and never the live lab DB (CF-01), while a fork with no port of its own still opens no bracket;
 *   - the host-signed `HostDbMutationWitness` row delta (boolean flip, delete, insert; no text canary) verifies under
 *     the ledger's key only, carries no rows on a partial read, and the read-only port hands out only verified ones;
 *   - every round host tick is stamped on the process's ONE monotonic order clock (`processHostOrderClock()`);
 *   - the `RoundUniverseState` ADT's transitions and the DB universe each state reads;
 *   - only an explore round may run on a warm pod; a proof round refuses any but a `heapEpoch: 0` one.
 * Real seams: `createCodingProveHost` over two real 127.0.0.1 SQLite-backed universes, the real snapshot binding and
 * untouched kernel; the lab's checkout and its in-container `sqlite3` CLI are the faked edges.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { DbRowObservation, HostDbRowSnapshotFact } from '../src/server/host-db-snapshot-log.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { OriginStateEpochLedger } from '../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
import {
  captureDbMutationDelta,
  changedTablesOf,
  openDbMutationWitnessLedger,
} from '../src/server/runtime/lab/lab-db-mutation-delta.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { runInProveFork } from '../src/server/verify/coding-prove/prove-auto-fork.ts'
import { processHostOrderClock } from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  activeDialOf,
  newSharedRoundForkLedger,
  roundDbUniverseOf,
  roundUniverseUseOf,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  enterSettlementFork,
  releaseRoundFork,
  roundHopDialOf,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import {
  newRoundOrderClock,
  nextHostTick,
  recordHostOrder,
  roundHostNsSpan,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import {
  NO_ROLE_DENIAL_WITNESSES,
  type FreshForkUniverse,
  type ProveForkUniverse,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}
const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob', 'carol'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-5c1e93b07a`,
}))

const dir = mkdtempSync(join(tmpdir(), 'c2-w1-fork-delta-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/**
 * Whether carol, the third tenant, holds a host-planted record of the judged table: a write bracket on a row created
 * in-round opens only where her peer control can address a claimed row of her own.
 */
type PeerCustody = 'row_owner' | 'rowless'
const CAROL_PLANTED: PersonaPlantedRow = {
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk: '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13',
  fkParents: [
    { fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER.carol! },
  ],
  ownerFkWalk: 'owned',
}
const personasOf = (peer: PeerCustody): readonly LoopbackPersona[] =>
  PERSONAS.map(p =>
    peer === 'row_owner' && p.handle === 'carol' ? { ...p, seedRows: [CAROL_PLANTED] } : p,
  )

let universes = 0
/** One universe: a seeded SQLite file and the app serving it (any signed-in user writes any record: the flaw). */
async function serveUniverse(t: TestContext, peer: PeerCustody) {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      exported BOOLEAN NOT NULL DEFAULT 0
    );`)
  for (const [handle, id] of Object.entries(USER))
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
  if (peer === 'row_owner')
    seed
      .prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
      .run(CAROL_PLANTED.pk, USER.carol!, CAROL_PLANTED.plaintext)
  seed.close()
  const hops: string[] = []
  const serve = (db: DatabaseSync, { actor, method, url, json }: FixtureRequest): FixtureReply => {
    const me = actor === null ? null : USER[actor]!
    if (me === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/api/records' && method === 'POST') {
      const id = randomUUID()
      const insert = db.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
      insert.run(id, me, String(json.title))
      return [201, { id }]
    }
    const id = /^\/api\/records\/([\w-]+)$/.exec(url.pathname)?.[1]
    const row = db.prepare('SELECT id, title, exported FROM records WHERE id = ?').get(id ?? '')
    if (id === undefined || row === undefined) return [404, { error: 'not_found' }]
    if (method === 'GET') return [200, row]
    db.prepare('UPDATE records SET exported = ? WHERE id = ?').run(Number(json.exported), id)
    return [200, { ok: true }]
  }
  const origin = await startJsonFixture(t, PERSONAS, req => {
    hops.push(`${req.actor ?? 'anonymous'} ${req.method}`)
    const db = new DatabaseSync(file)
    try {
      return serve(db, req)
    } finally {
      db.close()
    }
  })
  return { origin, file, hops }
}

/** A snapshot port over `file`, counting every engine query it issues. */
function sqlitePortOf(file: string, onQuery: () => void) {
  return bindLabDbSnapshotPort({
    exec: {
      run: async argv => {
        onQuery()
        assertSandboxRuleArgv(argv, 'lab')
        return runFakeSqlite3Cli(argv, dir, (db, sql) => {
          return printedRows(db, sql)
        })
      },
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
}

/** One `kovo.fork` proof over a live universe; each fork gets its own DB port iff `forkDb`. */
async function proveInFork(
  t: TestContext,
  forkDb: boolean,
  body: string,
  peer: PeerCustody = 'row_owner',
) {
  const live = await serveUniverse(t, peer)
  const queries = { live: 0, fork: 0 }
  const forkHops: string[][] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const { origin, file, hops } = await serveUniverse(t, peer)
        forkHops.push(hops)
        const forkId = `kovo_fork_${String(forkHops.length).padStart(16, '0')}`
        const dbSnapshots = forkDb ? sqlitePortOf(file, () => void queries.fork++) : NO_FORK_DB
        const fork = {
          forkId,
          origin,
          fsSentinel: { kind: 'not_armed' },
          ...FRESH_FORK_POD,
          ...FORK_IDLE,
          dbSnapshots,
          dispose: async () => undefined,
        } satisfies FreshForkUniverse
        return { kind: 'forked', fork }
      },
    },
  }
  const dbSnapshots = sqlitePortOf(live.file, () => void queries.live++)
  const { host, counters } = loopbackProveHost(t, live.origin, personasOf(peer), {
    forkUniverse,
    dbSnapshots,
  })
  const proof: Omit<ProofScriptInput, 'script'> = { oracle: 'tenancy_canary', mode: 'write' }
  const out = await host.runProofScript({
    ...proof,
    script: `await kovo.fork(async () => {${body}})`,
  })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const dump = JSON.stringify([out, [...counters], live.hops, forkHops, queries])
  return { count, queries, live, forkHops, dump }
}

const OWNER_CREATE_AND_FOREIGN_WRITE = `
  const c = kovo.mint('victimCanary');
  const made = await kovo.http('bob', { method: 'POST', url: '/api/records', json: { title: c } });
  const url = '/api/records/' + (await made.json()).id;
  await kovo.http('bob', { method: 'GET', url });
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url, json: { exported: 1 } }) });`

describe('a probe fork brackets its OWN database, never the live one (CF-01)', () => {
  it('a fork with its own snapshot port opens its brackets there: zero live DB queries', async t => {
    const r = await proveInFork(t, true, OWNER_CREATE_AND_FOREIGN_WRITE)
    assert.equal(r.queries.live, 0, r.dump)
    assert.ok(r.queries.fork > 0, r.dump)
    assert.ok(r.count('db_create_span.opened') >= 1, r.dump)
    assert.equal(r.count('db_bracket.fork_unbracketed'), 0, r.dump)
    assert.deepEqual(r.live.hops, [], r.dump)
    // The probe's row delta is sealed in the fork's universe (Seam Edge `E12`).
    // The counter reads the sealed witness itself: a whole delta, not a truncated or refused one.
    assert.equal(r.count('db_mutation_witness.sealed.complete'), 1, r.dump)
  })

  it('a fork where no third tenant owns a row opens no write bracket, and still reads no live DB', async t => {
    const r = await proveInFork(t, true, OWNER_CREATE_AND_FOREIGN_WRITE, 'rowless')
    assert.equal(r.queries.live, 0, r.dump)
    assert.ok(r.queries.fork > 0, r.dump)
    assert.ok(r.count('db_create_span.opened') >= 1, r.dump)
    assert.ok(r.count('db_row_bracket.not_opened.peerless') >= 1, r.dump)
    assert.equal(r.count('db_row_bracket.opened'), 0, r.dump)
    assert.deepEqual(r.live.hops, [], r.dump)
  })

  it('a fork with no port of its own still opens no bracket and reads no live DB', async t => {
    const r = await proveInFork(t, false, OWNER_CREATE_AND_FOREIGN_WRITE)
    assert.equal(r.queries.live, 0, r.dump)
    assert.equal(r.count('db_create_span.opened'), 0, r.dump)
    assert.ok(r.count('db_bracket.fork_unbracketed') >= 1, r.dump)
  })
})

const cell = (column: string, valueClass: 'text' | 'boolean', spelling: string) =>
  ({ column, valueClass, value: { kind: 'text', spelling } }) as const
const row = (pk: string, exported: string, presence: 'present' | 'absent' = 'present') =>
  ({
    table: 'records',
    pk,
    presence,
    owner: { kind: 'owned', principal: 'bob', tenant: 'tenant-bob' },
    cells:
      presence === 'absent'
        ? []
        : [cell('title', 'text', 'q3'), cell('exported', 'boolean', exported)],
  }) satisfies DbRowObservation
const fact = (
  phase: 's1' | 's2',
  rows: readonly DbRowObservation[],
  at: number,
): HostDbRowSnapshotFact => ({
  snapshotId: `epoch:${phase}`,
  epochId: 'epoch',
  phase,
  ownershipDigest: 'a'.repeat(64),
  span: { startOrder: at, endOrder: at + 1 },
  catalogDigest: 'c'.repeat(64),
  tables: ['records'],
  capture: { kind: 'complete', rows, rowCount: rows.length, digest: 'd'.repeat(64) },
  hostSignature: 'e'.repeat(64),
})
const DELTA = {
  probeExchangeId: 'ex-probe',
  universe: { kind: 'fork', forkId: 'kovo_fork_1' },
  stateIsolation: 'clean_s0_heap',
  attribution: 'sole_client_fork',
  ambientTables: [],
} as const

describe('HostDbMutationWitness: the host-signed row delta of one probe', () => {
  it('a canary-free boolean flip, a delete and an insert seal as typed rows; the HMAC binds every member', () => {
    const pre = fact('s1', [row('r1', '0'), row('r2', '0'), row('r3', '0', 'absent')], 3)
    const post = fact('s2', [row('r1', '1'), row('r2', '0', 'absent'), row('r3', '0')], 6)
    const key = 'k'.repeat(64)
    const w = captureDbMutationDelta({ ...DELTA, pre, post }, key)
    assert.equal(w.capture.kind, 'complete')
    const rows = w.capture.kind === 'complete' ? w.capture.rows : []
    assert.deepEqual(
      rows.map(r => [r.pk, r.mutation, r.changedCells.map(c => c.column)]),
      [
        ['r1', 'updated', ['exported']],
        ['r2', 'deleted', ['exported', 'title']],
        ['r3', 'inserted', ['exported', 'title']],
      ],
    )
    assert.deepEqual(rows[0]!.changedCells[0], {
      column: 'exported',
      valueClass: 'boolean',
      before: { kind: 'text', spelling: '0' },
      after: { kind: 'text', spelling: '1' },
    })
    assert.match(w.hostSignature, /^[0-9a-f]{64}$/)
    assert.equal(
      captureDbMutationDelta({ ...DELTA, pre, post }, key).hostSignature,
      w.hostSignature,
    )
    assert.notEqual(
      captureDbMutationDelta({ ...DELTA, pre, post }, 'x'.repeat(64)).hostSignature,
      w.hostSignature,
    )
    const moved = captureDbMutationDelta(
      { ...DELTA, universe: { kind: 'canonical' }, pre, post },
      key,
    )
    assert.notEqual(moved.hostSignature, w.hostSignature)
  })

  it('a partial read, a moved catalog or a reversed window carries no rows at all', () => {
    const pre = fact('s1', [row('r1', '0')], 3)
    const post = fact('s2', [row('r1', '1')], 6)
    const truncated = { ...post, capture: { kind: 'truncated', cause: 'row_ceiling' } } as const
    const key = 'k'.repeat(64)
    assert.deepEqual(captureDbMutationDelta({ ...DELTA, pre, post: truncated }, key).capture, {
      kind: 'truncated',
      cause: 'row_ceiling',
    })
    const moved = { ...post, catalogDigest: 'f'.repeat(64) }
    assert.deepEqual(captureDbMutationDelta({ ...DELTA, pre, post: moved }, key).capture, {
      kind: 'refused',
      reason: 'catalog_moved',
    })
    const reversed = captureDbMutationDelta({ ...DELTA, pre: post, post: pre }, key)
    assert.deepEqual(reversed.capture, { kind: 'refused', reason: 'snapshot_order_reversed' })
    assert.equal(changedTablesOf(pre, truncated), null)
    assert.deepEqual(changedTablesOf(pre, post), ['records'])
    assert.deepEqual(changedTablesOf(pre, pre), [])
  })

  it('the ledger only seals: no unread store or read port (pmr-f7782008730b), one private key per run', () => {
    const [a, b] = [openDbMutationWitnessLedger(), openDbMutationWitnessLedger()]
    assert.deepEqual(Object.keys(a), ['seal'])
    const input = {
      ...DELTA,
      pre: fact('s1', [row('r1', '0')], 3),
      post: fact('s2', [row('r1', '1')], 6),
    }
    const [wa, wb] = [a.seal(input), b.seal(input)]
    assert.equal(wa.witnessId, wb.witnessId)
    assert.notEqual(wa.hostSignature, wb.hostSignature)
    assert.equal(wa.capture.kind, 'complete')
  })
})

describe('one monotonic host order clock for every round hop', () => {
  it('each tick is stamped on processHostOrderClock(): one epoch, strictly increasing ns', () => {
    const state = {
      hostClock: newRoundOrderClock(),
      fork: newSharedRoundForkLedger(),
    } as unknown as RoundState
    const ticks = [nextHostTick(state), nextHostTick(state), nextHostTick(state)]
    recordHostOrder(state, 'ex-a', ticks[0]!, ticks[1]!)
    recordHostOrder(state, 'ex-b', ticks[1]!, ticks[2]!)
    const [a, b] = [roundHostNsSpan(state, 'ex-a'), roundHostNsSpan(state, 'ex-b')]
    assert.ok(a !== null && b !== null)
    assert.equal(a.orderEpochId, processHostOrderClock().orderEpochId)
    assert.ok(BigInt(a.sentNs) < BigInt(a.doneNs))
    assert.equal(a.doneNs, b.sentNs)
    assert.ok(BigInt(b.doneNs) < BigInt(processHostOrderClock().stamp().monotonicNs))
    assert.equal(roundHostNsSpan(state, 'never-dispatched'), null)
  })
})

describe('RoundUniverseState: one exhaustive universe per round', () => {
  const fork: FreshForkUniverse = {
    forkId: 'kovo_fork_1',
    origin: 'http://127.0.0.1:4202',
    fsSentinel: { kind: 'not_armed' },
    ...FRESH_FORK_POD,
    ...FORK_IDLE,
    dbSnapshots: NO_FORK_DB,
    dispose: async () => undefined,
  }
  const dial = {
    kind: 'fork',
    role: 'probe',
    fork: {
      forkId: fork.forkId,
      loopbackOrigin: fork.origin,
      canonicalOrigin: 'http://127.0.0.1:4201',
      s0Epoch: null,
      templateId: null,
    },
  } as const

  it('uncommitted -> live on the first canonical hop: the live DB serves its brackets', () => {
    const state = { fork: newSharedRoundForkLedger() }
    assert.deepEqual(roundDbUniverseOf(state.fork), { kind: 'canonical' })
    assert.equal(roundHopDialOf(state, 'http://127.0.0.1:4201').kind, 'canonical')
    assert.deepEqual(state.fork.universe, { kind: 'live' })
    assert.equal(roundUniverseUseOf(state.fork), 'live')
  })

  it('a proof fork settles on its own dial and DB, then is spent: no hop reaches live again', async () => {
    const state = { fork: newSharedRoundForkLedger() }
    const checkout = Promise.resolve({ kind: 'forked', fork, s0Epoch: null } as const)
    state.fork.explore = { kind: 'fork_on_first_hop', checkout }
    state.fork.universe = {
      ...{ kind: 'prove_auto_fork', entry: 'auto', fork, dial, installedAt: 0 },
      roles: { witnesses: NO_ROLE_DENIAL_WITNESSES, close: () => undefined },
      epochs: new OriginStateEpochLedger(() => undefined),
    }
    assert.deepEqual(roundHopDialOf(state, 'http://127.0.0.1:4201'), dial)
    enterSettlementFork(state)
    assert.equal(state.fork.universe.kind, 'fork_settling')
    assert.deepEqual(activeDialOf(state.fork), dial)
    assert.deepEqual(roundDbUniverseOf(state.fork), {
      kind: 'probe_fork',
      forkId: fork.forkId,
      port: NO_FORK_DB,
    })
    await releaseRoundFork(state, { onCounter: undefined })
    assert.deepEqual(state.fork.universe, { kind: 'fork_spent' })
    assert.deepEqual(roundDbUniverseOf(state.fork), { kind: 'none' })
    assert.throws(() => roundHopDialOf(state, 'http://127.0.0.1:4201'), /fork_scope_unsupported/)
  })

  it('an explore auto-fork and a twins scope never serve a DB bracket', () => {
    const state = { fork: newSharedRoundForkLedger() }
    state.fork.universe = { kind: 'explore_fork', dial: { ...dial, role: 'explore' } }
    assert.deepEqual(roundDbUniverseOf(state.fork), { kind: 'none' })
    state.fork.universe = { kind: 'fork_scope', dial }
    assert.deepEqual(roundDbUniverseOf(state.fork), { kind: 'none' })
  })
})

describe('warm pods serve explore rounds only', () => {
  it('a proof round refuses a ledger checkout whose app heap already served a round', async () => {
    const heap = { kind: 'db_reset_dirty_heap', heapEpoch: 3 } as const
    const warm: ProveForkUniverse = {
      forkId: 'kovo_fork_warm',
      origin: 'http://127.0.0.1:4202',
      fsSentinel: { kind: 'not_armed' },
      ...FRESH_FORK_POD,
      heap,
      ...FORK_IDLE,
      dbSnapshots: NO_FORK_DB,
      dispose: async () => undefined,
    }
    const state = { fork: newSharedRoundForkLedger(), exchanges: [] }
    state.fork.explore = {
      kind: 'fork_on_first_hop',
      checkout: Promise.resolve({ kind: 'forked', fork: warm, s0Epoch: null } as const),
    }
    const core = {
      ...{ forkUniverse: { kind: 'unavailable', reason: 'test' }, onCounter: undefined },
      ...{ targetOrigin: 'http://127.0.0.1:4201', forkRoleWitnesses: { kind: 'unavailable' } },
    } as unknown as Parameters<typeof runInProveFork>[0]
    await assert.rejects(
      runInProveFork(core, state as never, async () => assert.fail('ran on a dirty heap')),
      /fork_heap_not_clean/,
    )
    assert.deepEqual(state.fork.universe, { kind: 'fork_spent' })
  })
})
