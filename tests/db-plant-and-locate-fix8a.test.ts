/**
 * Lab DB planter and canary-locate telemetry (Rung 1, hermetic SQLite, `$0`, < 5s):
 *   - a planted row holds its canary in the marker cell alone: a required UNIQUE text cell, a sibling-less one and a
 *     sibling copy of an earlier canary each take their own fresh draw, so a `one`-cell locate names the row;
 *   - a typed UUID canary holds no kernel token: its locate answers `canary_untokened` and no database is read;
 *   - `db_canary_locate.calls` counts every canary asked for, `located` the named rows, and each refusal splits by
 *     `.planted` / `.fresh`;
 *   - a fork's bracket opening that reads nothing says whether its probe fork had no port or it was no probe fork.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { locateDbCanaries } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { locatedTargetsOf } from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import {
  snapshotPortOfRound,
  snapshotPortOn,
} from '../src/server/verify/coding-prove/prove-db-universe-port.ts'
import {
  newSharedRoundForkLedger,
  type RoundForkLedger,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-fix8a-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** Every engine exec the executor ran. */
let execs = 0
const exec: DbPlantExecutor = {
  async run(argv) {
    execs++
    assertSandboxRuleArgv(argv, 'lab')
    return runFakeSqlite3Cli(argv, dir, (db, sql) => {
      if (sql.startsWith('SELECT')) return printedRows(db, sql)
      db.exec(sql)
      return ''
    })
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

let seq = 0
/** A lab DB whose `posts` table carries `columns` beside its owner FK, then runs `extra`. */
function lab(columns: string, extra = ''): { file: string; conn: DbConnection } {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
    INSERT INTO users VALUES (1, 'alice'), (2, 'bob');
    CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), ${columns});
    ${extra}`)
  db.close()
  return { file, conn: { engine: 'sqlite', container: 'lab-db', file } }
}

const owner = { table: 'users', pk: '1' }

/** Plants one canary in `posts.body` under user 1, and returns it with the whole planted row. */
async function plantPost(at: { file: string; conn: DbConnection }) {
  const plant = createDbPlant(at.conn, exec)
  const scope = { kind: 'cross_tenant', tenantRoot: owner } as const
  const [out] = await plant.insertOwned([{ table: 'posts', column: 'body', owner, scope }], signal)
  if (out?.kind !== 'planted') return assert.fail(JSON.stringify(out))
  const { plaintext, cell } = out.canary
  const db = new DatabaseSync(at.file)
  const row = db.prepare('SELECT * FROM posts WHERE id = ?').get(Number(cell.pk))!
  db.close()
  const located = await locateDbCanaries(
    [plant],
    [{ owner: 'alice', plaintext }],
    { personas: [] },
    signal,
    'one',
  )
  return { plaintext, pk: cell.pk, row, located }
}

const FRESH = /^kovo_tc_[0-9a-f]{32}$/

describe('a planted row holds its canary in one cell', () => {
  it('a required UNIQUE text cell takes its own fresh draw, and the row is located', async () => {
    const r = await plantPost(lab('body TEXT, ref_code TEXT NOT NULL UNIQUE'))
    assert.equal(r.row.body, r.plaintext)
    assert.match(String(r.row.ref_code), FRESH)
    assert.notEqual(r.row.ref_code, r.plaintext)
    assert.deepEqual(r.located, [{ kind: 'row', table: 'posts', pk: r.pk, plantIndex: 0 }])
  })

  it('sibling-less required text cells each take their own fresh draw', async () => {
    const r = await plantPost(lab('body TEXT, title TEXT NOT NULL, summary TEXT NOT NULL'))
    const cells = [r.row.body, r.row.title, r.row.summary].map(String)
    for (const cell of cells) assert.match(cell, FRESH)
    assert.equal(new Set(cells).size, 3)
    assert.equal(r.located[0]?.kind, 'row', JSON.stringify(r.located))
  })

  it('a sibling cell holding an earlier canary is replaced by a fresh draw, never by this canary', async () => {
    const earlier = `kovo_tc_${randomBytes(16).toString('hex')}`
    const at = lab(
      'body TEXT, title TEXT NOT NULL',
      `INSERT INTO posts VALUES (7, 1, 'hello', '${earlier}');`,
    )
    const r = await plantPost(at)
    assert.match(String(r.row.title), FRESH)
    assert.ok(![earlier, r.plaintext].includes(String(r.row.title)))
    assert.equal(r.located[0]?.kind, 'row', JSON.stringify(r.located))
  })
})

/** The production lab port over `conns`, counting each connection discovery. */
function boundPort(conns: readonly DbConnection[]) {
  const seen = { discoveries: 0 }
  const port = bindLabDbSnapshotPort({
    exec,
    connections: async () => {
      seen.discoveries++
      return { conns: [...conns], gaps: [] }
    },
  })
  if (port.kind !== 'bound') throw new Error('the lab port is bound')
  return { port, seen }
}

describe('a canary with no kernel token is never searched for', () => {
  const uuid = { owner: 'alice', plaintext: randomUUID() }

  it('a UUID plaintext answers canary_untokened with no discovery and no database read', async () => {
    const { conn } = lab('body TEXT')
    const { port, seen } = boundPort([conn])
    const before = execs
    const refused = [{ kind: 'refused', reason: 'canary_untokened' }]
    const ctx = { personas: [] }
    assert.deepEqual(
      await locateDbCanaries([createDbPlant(conn, exec)], [uuid], ctx, signal, 'one'),
      refused,
    )
    assert.deepEqual(await port.locate([uuid], ctx, signal, 'one'), refused)
    assert.deepEqual([execs - before, seen.discoveries], [0, 0])
  })

  it('beside it, a tokened canary no row holds is still row_absent', async () => {
    const { port } = boundPort([lab('body TEXT').conn])
    const missing = { owner: 'alice', plaintext: `kovo_tc_${randomBytes(16).toString('hex')}` }
    assert.deepEqual(await port.locate([uuid, missing], { personas: [] }, signal, 'one'), [
      { kind: 'refused', reason: 'canary_untokened' },
      { kind: 'refused', reason: 'row_absent' },
    ])
  })
})

describe('db_canary_locate counts what it was asked and what it found', () => {
  it('calls = located + refusals, each refusal split by planted / fresh', async () => {
    const [held, gone, fresh] = Array.from(
      { length: 3 },
      () => `kovo_tc_${randomBytes(16).toString('hex')}`,
    ) as [string, string, string]
    const { conn } = lab('body TEXT', `INSERT INTO posts VALUES (1, 1, '${held}');`)
    const seed = (pk: string, plaintext: string): PersonaPlantedRow => ({
      ...{ plaintext, table: 'posts', pkCol: 'id', markerCol: 'body', pk },
      ...{ fkParents: [], ownerFkWalk: 'owned' },
    })
    const counters = new Map<string, number>()
    const core = testProveHostCore({
      dbSnapshots: boundPort([conn]).port,
      personas: [
        {
          ...testProvePersona('alice', 'tenant_a'),
          seedRows: [seed('1', held), seed('2', gone), seed('3', randomUUID())],
        },
      ],
      evidence: { kind: 'recorded', factLog: new HostFactLog({}), recordedIds: new Set() },
      onCounter: name => void counters.set(name, (counters.get(name) ?? 0) + 1),
    })
    const state = {
      exchanges: [
        { actorPersona: 'alice', pathAndQuery: '/posts', requestBody: `{"body":"${fresh}"}` },
      ],
      canaries: [{ kind: 'victimCanary', plaintext: fresh }],
      notes: [],
      fork: newSharedRoundForkLedger(),
      clock: new ProveRoundClock(liveHostRuntime),
    } as unknown as RoundState
    const got = await locatedTargetsOf(core, state, signal, { kind: 'every_round' })
    assert.deepEqual(
      got.map(l => l.target.pk),
      ['1'],
    )
    const located = [...counters].filter(([n]) => n.includes('.db_canary_locate.'))
    assert.deepEqual(
      Object.fromEntries(located.map(([n, k]) => [n.split('.db_canary_locate.')[1], k])),
      {
        calls: 4,
        located: 1,
        row_absent: 2,
        'row_absent.planted': 1,
        'row_absent.fresh': 1,
        canary_untokened: 1,
        'canary_untokened.planted': 1,
      },
    )
  })
})

describe('fork_unbracketed names why a fork opening read nothing', () => {
  const dialed = {
    forkId: 'fork_probe',
    loopbackOrigin: 'http://127.0.0.1:4302',
    canonicalOrigin: 'http://127.0.0.1:4301',
    s0Epoch: null,
    templateId: null,
  }
  const clock = new ProveRoundClock(liveHostRuntime)
  /** A round on `universe`, and the counters its openings emit. */
  function roundOn(universe: unknown) {
    const counters: string[] = []
    const core = {
      dbSnapshots: boundPort([]).port,
      onCounter: (name: string) => void counters.push(name),
    }
    const fork = { ...newSharedRoundForkLedger(), universe } as RoundForkLedger
    return { core, state: { fork, clock }, counters }
  }
  const unavailable = { kind: 'unavailable', reason: 'fork_db_unreadable' }
  const probeFork = (dbSnapshots: unknown) => ({
    kind: 'prove_auto_fork',
    fork: { forkId: dialed.forkId, dbSnapshots },
  })
  const counted = (cause: string) => [`coding_prove.db_bracket.fork_unbracketed.${cause}`]

  it('port_unavailable: the round dials its probe fork, whose databases cannot be read', () => {
    const hop = roundOn(probeFork(unavailable))
    const dial = { kind: 'fork', role: 'probe', fork: dialed } as const
    assert.equal(snapshotPortOn(hop.core, hop.state, dial), null)
    assert.deepEqual(hop.counters, counted('port_unavailable'))
    const settled = roundOn(probeFork(unavailable))
    assert.equal(snapshotPortOfRound(settled.core, settled.state), null)
    assert.deepEqual(settled.counters, counted('port_unavailable'))
  })

  it('not_probe_fork: another fork is dialed, or the round is on a fork no bracket reads', () => {
    const own = boundPort([]).port
    const hop = roundOn(probeFork(own))
    const other = { ...dialed, forkId: 'fork_other' }
    assert.equal(
      snapshotPortOn(hop.core, hop.state, { kind: 'fork', role: 'probe', fork: other }),
      null,
    )
    assert.deepEqual(hop.counters, counted('not_probe_fork'))
    const spent = roundOn({ kind: 'fork_spent' })
    assert.equal(snapshotPortOfRound(spent.core, spent.state), null)
    assert.deepEqual(spent.counters, counted('not_probe_fork'))
  })

  it('the probe fork with a readable port is handed it and counts nothing', () => {
    const own = boundPort([]).port
    const hop = roundOn(probeFork(own))
    assert.equal(
      snapshotPortOn(hop.core, hop.state, { kind: 'fork', role: 'probe', fork: dialed }),
      own,
    )
    assert.deepEqual(hop.counters, [])
  })
})
