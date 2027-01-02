/**
 * A round on a lab fork never pairs its wire with the live lab DB, and a fork checkout that broke for a moment is
 * re-issued once (`<5s`, `$0`, Rung 1). Two real SQLite universes behind two real 127.0.0.1 apps, the real broker fork
 * dial, prove host, snapshot port and untouched kernel; the lab's checkout and its `docker exec` are the faked edges.
 *   - every DB bracket (owner create, row write, row read, the read replay and the row insert at settlement) opens on a
 *     live round and queries the lab DB; the same script inside `kovo.fork` queries it zero times and still sends its
 *     pre-probe arms on the fork;
 *   - a transient checkout failure succeeds on the second attempt; a standing, disposed or aborted one is never retried.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import {
  ContractViolationError,
  createContractScope,
  currentContractScope,
  withContractScope,
} from '../src/server/core/contracts/index.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { checkoutFork } from '../src/server/verify/coding-prove/prove-fork-checkout.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}

/** bob's lab-planted record: the same key and marker in every universe (each is a copy of the seeded `S_0`). */
const PLANTED: PersonaPlantedRow = {
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk: '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f',
  fkParents: [{ fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER.bob! }],
  ownerFkWalk: 'owned',
}
/** carol's own planted record: the third-tenant peer row a write bracket opens for. */
const CAROL_PLANTED: PersonaPlantedRow = {
  ...PLANTED,
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  pk: '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13',
  fkParents: [{ ...PLANTED.fkParents[0]!, parentPk: USER.carol! }],
}
/** carol's archived record under bob's planted key: a read of it brackets only the row it disclosed, by a replay. */
const CAROL_ARCHIVED: PersonaPlantedRow = {
  ...CAROL_PLANTED,
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  table: 'archive',
  pk: PLANTED.pk,
}
const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob', 'carol'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-5c1e93b07a`,
  ...(handle === 'bob' ? { seedRows: [PLANTED] } : {}),
  ...(handle === 'carol' ? { seedRows: [CAROL_PLANTED, CAROL_ARCHIVED] } : {}),
}))

const dir = mkdtempSync(join(tmpdir(), 'fork-db-bracket-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let universes = 0
/** One universe: a seeded SQLite file and the app serving it (any signed-in user reads or writes any record). */
async function serveUniverse(t: TestContext) {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      exported BOOLEAN NOT NULL DEFAULT 0
    );
    CREATE TABLE archive (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL
    );
    CREATE TABLE media (id INTEGER PRIMARY KEY, uploader_id TEXT REFERENCES users(id), name TEXT NOT NULL);`)
  const record = seed.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
  for (const [handle, id] of Object.entries(USER)) {
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
    record.run(randomUUID(), id, `plan of ${handle}`)
  }
  record.run(PLANTED.pk, USER.bob!, PLANTED.plaintext)
  record.run(CAROL_PLANTED.pk, USER.carol!, CAROL_PLANTED.plaintext)
  seed
    .prepare('INSERT INTO archive (id, owner_id, title) VALUES (?, ?, ?)')
    .run(CAROL_ARCHIVED.pk, USER.carol!, CAROL_ARCHIVED.plaintext)
  seed.close()
  const hops: string[] = []
  const serve = (db: DatabaseSync, { actor, method, url, json }: FixtureRequest): FixtureReply => {
    const me = actor === null ? null : USER[actor]!
    if (url.pathname === '/api/media/upload' && method === 'POST') {
      // The flaw: the upload route never checks for a session.
      db.prepare('INSERT INTO media (uploader_id, name) VALUES (?, ?)').run(me, String(json.name))
      return [201, { ok: true }]
    }
    if (me === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/api/media')
      return [200, db.prepare('SELECT id, name FROM media WHERE uploader_id = ?').all(me)]
    if (url.pathname === '/api/records' && method === 'POST') {
      const id = randomUUID()
      db.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)').run(
        id,
        me,
        String(json.title),
      )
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

type Proof = Omit<ProofScriptInput, 'script'>

/**
 * One proof over a target with a lab DB port. `live`: the run binds no fork universe; `auto`: the plain script on a
 * forkable lab; `fork`: the same script inside `kovo.fork`.
 */
async function prove(t: TestContext, on: 'live' | 'auto' | 'fork', proof: Proof, body: string) {
  const live = await serveUniverse(t)
  const forkHops: string[][] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const { origin, hops } = await serveUniverse(t)
        forkHops.push(hops)
        const forkId = `kovo_fork_${String(forkHops.length).padStart(16, '0')}`
        const fork = {
          forkId,
          origin,
          fsSentinel: { kind: 'not_armed' },
          ...FRESH_FORK_POD,
          ...FORK_IDLE,
          dbSnapshots: NO_FORK_DB,
        } as const
        return { kind: 'forked', fork: { ...fork, dispose: async () => undefined } }
      },
    },
  }
  let liveDbQueries = 0
  const dbSnapshots = bindLabDbSnapshotPort({
    exec: {
      run: async argv => {
        liveDbQueries += 1
        assertSandboxRuleArgv(argv, 'lab')
        return runFakeSqlite3Cli(argv, dir, (db, sql) => {
          return printedRows(db, sql)
        })
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file: live.file }],
      gaps: [],
    }),
  })
  const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, {
    forkUniverse:
      on === 'live' ? { kind: 'unavailable', reason: 'test_no_lab_fork' } : forkUniverse,
    dbSnapshots,
  })
  const script = on !== 'fork' ? body : `await kovo.fork(async () => {${body}})`
  const out = await host.runProofScript({ ...proof, script })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const dump = JSON.stringify([out, [...counters], live.hops, forkHops])
  return { out, count, liveDbQueries, live, forkHops, dump }
}

/** bob's fresh record, whose id only the lab DB or bob's own answer names. */
const CREATE = `
  const c = kovo.mint('victimCanary');
  const made = await kovo.user('bob').fetch('/api/records', { method: 'POST', json: { title: c } });
  const url = '/api/records/' + (await made.json()).id;
  await kovo.user('bob').fetch(url);`
const TENANCY = { oracle: 'tenancy_canary' } as const
const BRACKETS: readonly {
  readonly name: string
  readonly proof: Proof
  readonly body: string
  /** The counters that show each bracket of the script opened on the live DB. */
  readonly opened: readonly string[]
}[] = [
  {
    name: 'owner create + row write',
    proof: { ...TENANCY, mode: 'write' },
    body: `${CREATE}
  await kovo.probe(() => kovo.user('alice').fetch(url, { method: 'PATCH', json: { exported: 1 } }));`,
    opened: ['db_row_bracket.opened'],
  },
  {
    name: 'owner create + row read',
    proof: { ...TENANCY, mode: 'read' },
    body: `${CREATE}
  await kovo.probe(() => kovo.user('alice').fetch(url));`,
    opened: ['db_row_read.opened'],
  },
  {
    name: 'row read replayed at settlement',
    proof: { ...TENANCY, mode: 'read' },
    body: `await kovo.probe(() => kovo.user('alice').fetch('/api/records/${PLANTED.pk}'));`,
    opened: ['db_row_read.replay.sent'],
  },
  {
    name: 'row insert at settlement',
    proof: { oracle: 'missing_authentication' },
    body: `
  const upload = who => kovo.user(who).fetch('/api/media/upload', { method: 'POST', json: { name: 'scan' } });
  await kovo.control(() => upload('bob'))
  await kovo.users.anon.fetch('/api/media/folders', { method: 'POST', json: { name: 'inbox' } });
  await kovo.user('bob').fetch('/api/media');
  await kovo.probe(() => upload('anonymous'));`,
    opened: ['db_row_insert.read.complete'],
  },
]

describe('DB brackets read only the universe their round dials', () => {
  for (const { name, proof, body, opened } of BRACKETS) {
    it(`${name}: a live round brackets on the lab DB`, async t => {
      const r = await prove(t, 'live', proof, body)
      for (const c of opened) assert.ok(r.count(c) >= 1, `${c}: ${r.dump}`)
      assert.ok(r.liveDbQueries > 0, r.dump)
      for (const cause of ['port_unavailable', 'not_probe_fork'])
        assert.equal(r.count(`db_bracket.fork_unbracketed.${cause}`), 0, r.dump)
    })

    for (const on of ['auto', 'fork'] as const)
      it(`${name}: a forked round (${on}) never queries the live DB`, async t => {
        const r = await prove(t, on, proof, body)
        assert.equal(r.liveDbQueries, 0, r.dump)
        for (const c of opened) assert.equal(r.count(c), 0, `${c}: ${r.dump}`)
        assert.ok(r.count('db_bracket.fork_unbracketed.port_unavailable') >= 1, r.dump)
        // The whole round, probe included, ran on its fork.
        assert.ok(
          r.forkHops.length >= 1 &&
            r.forkHops[0]!.some(h => h.startsWith('alice') || h === 'anonymous POST'),
          r.dump,
        )
        assert.deepEqual(r.live.hops, [], r.dump)
      })
  }

  it('a forked write round still sends its own pre-probe arms, on the fork', async t => {
    // A write carrying no host canary is proven by its pre-probe controls alone.
    const body = `
  const made = await kovo.control('victimSetup', () => kovo.user('bob').fetch('/api/records', { method: 'POST', json: { title: 'q3' } }));
  const url = '/api/records/' + (await made.json()).id;
  await kovo.probe(
    () => kovo.user('alice').fetch(url, { method: 'PATCH', json: { exported: 1 } }),
    { observe: () => kovo.user('bob').fetch(url) },
  );`
    const r = await prove(t, 'fork', { ...TENANCY, mode: 'write' }, body)
    assert.equal(r.liveDbQueries, 0, r.dump)
    const hops = r.forkHops[0]!
    const probe = hops.indexOf('alice PATCH')
    assert.ok(probe > 0, r.dump)
    assert.ok(hops.slice(0, probe).includes('anonymous PATCH'), r.dump)
  })
})

type Refusal = Parameters<typeof refusedAtS0>[0]
/** `live_dial`: a served fork whose origin is the live target; `stuck_live_dial`: one whose disposal throws too. */
type Answer = 'fork' | 'throw' | 'abort' | 'live_dial' | 'stuck_live_dial' | Refusal

/** `checkoutFork` over a lab answering `answers` in turn (`abort`: the round ends while the launch runs). */
async function checkout(...answers: Answer[]) {
  const round = new AbortController()
  const counters: string[] = []
  let calls = 0
  /** Contract trips on record when each fork was disposed. */
  const tripsAtDispose: number[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async signal => {
        const answer = answers[calls++]
        assert.ok(answer !== undefined, 'an unexpected checkout attempt')
        if (answer === 'throw') throw new Error('container start failed')
        if (answer === 'abort') {
          round.abort(new Error('round over'))
          signal.throwIfAborted()
        }
        const onLive = answer === 'live_dial' || answer === 'stuck_live_dial'
        if (answer !== 'fork' && answer !== 'abort' && !onLive)
          return { kind: 'unavailable', reason: answer }
        const fork = { forkId: 'kovo_fork_1', origin: `http://127.0.0.1:${onLive ? 4201 : 4202}` }
        const dispose = async () => {
          tripsAtDispose.push(currentContractScope()?.trips().length ?? 0)
          if (answer === 'stuck_live_dial') throw new Error('docker rm refused')
        }
        return {
          kind: 'forked',
          fork: {
            ...fork,
            fsSentinel: { kind: 'not_armed' },
            ...FRESH_FORK_POD,
            ...FORK_IDLE,
            dbSnapshots: NO_FORK_DB,
            dispose,
          },
        }
      },
    },
  }
  const checkedOut = checkoutFork(
    {
      forkUniverse,
      targetOrigin: 'http://127.0.0.1:4201',
      onCounter: name => void counters.push(name),
    },
    {
      ...{
        explore: false,
        round: 1,
        mints: new Map(),
        oobMints: [],
        fork: newSharedRoundForkLedger(),
      },
      ...{ signal: round.signal, clock: new ProveRoundClock(liveHostRuntime) },
    },
  )
  const out = await checkedOut.catch((err: unknown) => {
    if (err instanceof ContractViolationError) return { kind: 'breached', id: err.violation.id }
    throw err
  })
  const retried = counters.filter(c => c === 'coding_prove.fork.checkout_retried').length
  return { out, calls, retried, tripsAtDispose }
}

describe('a transient fork checkout failure is re-issued once', () => {
  for (const first of ['throw', 'fork_volume_clone_failed', 'not_started'] as const)
    it(`${first}, then a fork: the checkout is forked`, async () => {
      const { out, calls, retried } = await checkout(first, 'fork')
      assert.equal(out.kind, 'forked')
      assert.deepEqual([calls, retried], [2, 1])
    })

  it('two transient failures: the second one stands as failed', async () => {
    const { out, calls } = await checkout('throw', 'not_started')
    assert.deepEqual(out, { kind: 'failed', failure: { kind: 'refused', refusal: 'not_started' } })
    assert.equal(calls, 2)
  })

  for (const settled of ['run_disposed', 's0_freeze_refused'] as const)
    it(`${settled}: never retried`, async () => {
      const { out, calls, retried } = await checkout(settled)
      assert.deepEqual(out, { kind: 'failed', failure: { kind: 'refused', refusal: settled } })
      assert.deepEqual([calls, retried], [1, 0])
    })

  it('an aborted round is never retried', async () => {
    const { out, calls, retried } = await checkout('abort')
    assert.deepEqual(out, { kind: 'failed', failure: { kind: 'aborted', detail: 'round over' } })
    assert.deepEqual([calls, retried], [1, 0])
  })

  it('an abort during the second attempt ends the checkout', async () => {
    const { out, calls } = await checkout('throw', 'abort')
    assert.deepEqual(out, { kind: 'failed', failure: { kind: 'aborted', detail: 'round over' } })
    assert.equal(calls, 2)
  })
})

describe('a fork whose dial is the live target', () => {
  for (const answer of ['live_dial', 'stuck_live_dial'] as const)
    it(`${answer}: the breach is on record before the disposal and is never retried`, async t => {
      t.mock.method(console, 'warn', () => {})
      const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
      const got = await withContractScope(scope, () => checkout(answer))
      assert.deepEqual(got, {
        out: { kind: 'breached', id: 'verify.prove_fork.dial_isolated' },
        ...{ calls: 1, retried: 0, tripsAtDispose: [1] },
      })
      assert.throws(() => scope.assertClean(), /verify\.prove_fork\.dial_isolated/)
    })
})
