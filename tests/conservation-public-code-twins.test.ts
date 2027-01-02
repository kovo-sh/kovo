/**
 * Own-object race twins whose object is addressed by a public code beside an internal numeric key (@kernel).
 *   - Live (<5s, unmocked loopback): `runProofScript` -> fork twins -> each fork's own SQLite reads -> producer -> kernel.
 *     The vulnerable card confirms; its atomic clean twin, and an atomic app whose setup hands out or claims a card the
 *     fork already held, never do.
 *   - Kernel and KIS: the created row is named only through a unique column no cell held before, and the saved capsule
 *     replays to the live verdict and code.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import type { SetupRowChange } from '../src/server/kernel/support/twin-state-binding.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { sanitizeKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureScenarioSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import {
  boundForkUniverse,
  databasesOf,
  independentForks,
  pooledFork,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const dir = mkdtempSync(join(tmpdir(), 'public-code-twins-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/**
 * Whether fork `nth` serves the serial twin. Each round, and its confirming repeat, checks out three forks: the one its
 * race is met on, then the burst twin's, then the serial twin's.
 */
const servesSerial = (nth: number): boolean => nth % 3 === 2
/** Existing cards with different room: the burst twin is handed the first, the serial twin the second. */
const POOL = [
  { code: 'gift-pool-a7Kx', overdraft: 10 },
  { code: 'gift-pool-b9Qz', overdraft: 0 },
] as const

interface App {
  readonly name: string
  readonly spend: 'check_then_act' | 'atomic'
  /** `fresh`: a new card; `fresh_limit`: a new one with another limit per twin; else a card of {@link POOL}. */
  readonly issue: 'fresh' | 'fresh_limit' | 'assign_existing' | 'claim_existing'
  /** How the schema declares the code column. */
  readonly code: 'UNIQUE' | 'NOT NULL'
  readonly reason: string | null
}
const vulnerable = { spend: 'check_then_act', issue: 'fresh', code: 'UNIQUE' } as const
const atomic = { ...vulnerable, spend: 'atomic' } as const
const unbound = 'twin_state_unbound'
const APPS: readonly App[] = [
  { ...vulnerable, name: 'TP: a new card named by its unique code', reason: null },
  { ...atomic, name: 'clean twin: the same card spent atomically', reason: 'burst_conserved' },
  { ...atomic, name: 'FP: existing codes assigned', issue: 'assign_existing', reason: unbound },
  {
    ...atomic,
    name: 'FP: a new claim on existing codes',
    issue: 'claim_existing',
    reason: unbound,
  },
  { ...atomic, name: 'FP: new cards with other limits', issue: 'fresh_limit', reason: unbound },
  { ...vulnerable, name: 'a code no key declares unique', code: 'NOT NULL', reason: unbound },
]

async function listenCards(t: TestContext, app: App, nth: number) {
  const file = join(dir, `cards-${randomBytes(8).toString('hex')}.sqlite`)
  const db = new DatabaseSync(file)
  t.after(() => db.close())
  db.exec(`CREATE TABLE cards (id INTEGER PRIMARY KEY, code TEXT ${app.code}, balance INTEGER NOT NULL,
      overdraft INTEGER NOT NULL, owner TEXT);
    CREATE TABLE claims (id INTEGER PRIMARY KEY, card_code TEXT UNIQUE, owner TEXT);`)
  const add = db.prepare('INSERT INTO cards (code, balance, overdraft) VALUES (?, 20, ?)')
  for (const card of POOL) add.run(card.code, card.overdraft)
  const issue = (): string => {
    const { code: held } = POOL[servesSerial(nth) ? 1 : 0]
    switch (app.issue) {
      case 'assign_existing':
        db.prepare("UPDATE cards SET owner = 'member' WHERE code = ?").run(held)
        return held
      case 'claim_existing':
        db.prepare("INSERT INTO claims (card_code, owner) VALUES (?, 'member')").run(held)
        return held
      case 'fresh':
      case 'fresh_limit': {
        const code = `gift-${randomBytes(8).toString('hex')}`
        add.run(code, app.issue === 'fresh_limit' && !servesSerial(nth) ? 10 : 0)
        return code
      }
    }
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const send = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    req.resume()
    req.on('end', async () => {
      if (req.url === '/') return send(200, { page: 'home' })
      if (req.method === 'POST' && req.url === '/cards') return send(201, { code: issue() })
      const [, , code = '', action] = (req.url ?? '/').split('/')
      const seen = db.prepare('SELECT balance, overdraft FROM cards WHERE code = ?').get(code) as
        | { balance: number; overdraft: number }
        | undefined
      if (seen === undefined) return send(404, { error: 'nf' })
      if (action !== 'spend') return send(200, { code, balance: seen.balance })
      if (seen.balance + seen.overdraft < 10) return send(409, { error: 'exhausted' })
      if (app.spend === 'check_then_act') await new Promise<void>(r => setTimeout(r, 20))
      db.prepare('UPDATE cards SET balance = balance - 10 WHERE code = ?').run(code)
      return send(200, { ok: true })
    })
  })
  return { origin, file }
}

/** The production snapshot port over one fork's own file; only the in-container `sqlite3` CLI is faked. */
const forkDbOf: Parameters<typeof boundForkUniverse>[1] = fork =>
  bindLabDbSnapshotPort({
    exec: {
      run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({ conns: [...databasesOf(fork).connections], gaps: [] }),
  })
function cardLab(t: TestContext, app: App) {
  let forks = 0
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const { origin, file } = await listenCards(t, app, forks++)
      const container = `kovo-lab-fork-${forkId}`
      const fork = pooledFork(
        {
          forkId: labForkIds.of(forkId),
          backend: 'sqlite_s0',
          origin,
          containerName: container,
          fsSentinel: { kind: 'not_armed' },
          sql: testForkSql({ engine: 'sqlite', container, file }),
        },
        async () => {},
      )
      return { kind: 'forked', fork }
    }),
  }
  return boundForkUniverse(port, forkDbOf)
}

const ISSUE = `kovo.user('member').fetch('/cards', { method: 'POST', json: {} })`
/** `first`: the request the script sends before its setup (a side card is random on every fork, never raced state). */
const scriptOf = (first: string): string => `
  await ${first}
  await kovo.setup(() => ${ISSUE}.then(r => r.json()))
  await kovo.probe(c => kovo.sync([0, 1, 2].map(() => () =>
      kovo.user('member').fetch('/cards/' + c.code + '/spend', { method: 'POST', json: { amount: 10 } }))), {
    observe: c => kovo.user('member').fetch('/cards/' + c.code),
  })`

describe('public-code twins end to end', () => {
  const race = async (t: TestContext, app: App, first: string): Promise<void> => {
    const live = await listenCards(t, app, 0)
    const rt = await createSeamScanRuntime({
      target: live.origin,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-1' } },
      },
      forkUniverse: cardLab(t, app),
    })
    t.after(() => rt.dispose())
    const script = scriptOf(first)
    const out = await rt.kernel.runProofScript({ oracle: 'economic_conservation', script })
    const dump = JSON.stringify(out)
    if (app.reason === null) assert.equal(out.confirmed, true, dump)
    else assert.deepEqual([out.confirmed, out.reasonCode], [false, app.reason], dump)
    assert.ok((rt.counters()['coding_prove.conservation.own_object_twins'] ?? 0) > 0, dump)
  }
  for (const app of APPS) it(app.name, t => race(t, app, `kovo.user('member').fetch('/')`))
  for (const app of APPS.slice(0, 2))
    it(`${app.name}, after an earlier side card`, t => race(t, app, ISSUE))
})

const PIN = JSON.parse(
  readFileSync(
    new URL('parity/corpus/conservation-own-object-path-id-tp.json', import.meta.url),
    'utf8',
  ),
) as { readonly c23Pins: readonly { readonly request: { readonly input: unknown } }[] }

/** The recorded confirming race with each created row re-keyed to `1` and its id moved to a `code` cell. */
function codeRace(
  rowsOf: (row: SetupRowChange, token: string) => readonly SetupRowChange[],
): EconomicConservationInput {
  const input = brandWitnessed(
    structuredClone(PIN.c23Pins[0]!.request.input),
  ) as EconomicConservationInput
  const recoded = <T extends EconomicConservationInput['serialTwin']>(twin: T): T => {
    const b = twin.binding
    assert.ok(b?.kind === 'own_object' && b.created.kind === 'observed')
    const rows = b.created.rows.flatMap(r => {
      if (r.pk !== b.token) return [r]
      const cells = (r.after ?? []).filter(c => c.column !== 'id')
      const code = {
        column: 'code',
        valueClass: 'text',
        value: { kind: 'text', spelling: b.token as string },
      } as const
      const row = { ...r, pk: '1', keyHeldBefore: true, after: [code, ...cells] }
      return rowsOf({ ...row, newUniqueColumns: ['code'] }, b.token)
    })
    return { ...twin, binding: { ...b, created: { ...b.created, rows } } }
  }
  return {
    ...input,
    serialTwin: recoded(input.serialTwin),
    concurrentBurst: recoded(input.concurrentBurst),
  }
}

describe('a created row is named by its new unique code (@kernel, live and replayed)', () => {
  const cases: readonly (readonly [string, string | null, Parameters<typeof codeRace>[0]])[] = [
    ['TP: the code is new and unique', null, r => [r]],
    [
      'TP: the code is a new unique uuid column',
      null,
      r => [
        {
          ...r,
          after: (r.after ?? []).map(c =>
            c.column === 'code' ? { ...c, valueClass: 'uuid' as const } : c,
          ),
        },
      ],
    ],
    [
      'TP: a side row refers to the code',
      null,
      r => [r, { ...r, table: 'ledger', newUniqueColumns: [] }],
    ],
    ['FP: the fork held the code before', unbound, r => [{ ...r, newUniqueColumns: [] }]],
    ['FP: a capsule without the host fact', unbound, ({ newUniqueColumns: _, ...r }) => [r]],
    ['FP: an older row took the code', unbound, r => [{ ...r, before: [] }]],
    ['FP: two rows are named by the code', unbound, r => [r, { ...r, table: 'aliases' }]],
    [
      'FP: a unique enum column never names the object',
      unbound,
      r => [
        {
          ...r,
          after: (r.after ?? []).map(c =>
            c.column === 'code' ? { ...c, valueClass: 'enum' as const } : c,
          ),
        },
      ],
    ],
    [
      'FP: a unique json column never names the object',
      unbound,
      r => [
        {
          ...r,
          after: (r.after ?? []).map(c =>
            c.column === 'code' ? { ...c, valueClass: 'json' as const } : c,
          ),
        },
      ],
    ],
    [
      'FP: a row keyed by a held token is never rescued by its code',
      unbound,
      (r, token) => [{ ...r, pk: token }],
    ],
  ]
  for (const [name, rejectedBy, rowsOf] of cases)
    it(name, () => {
      const input = codeRace(rowsOf)
      const verdict = evaluateEconomicConservation(input)
      assert.deepEqual([verdict.confirmed, verdict.rejectedBy], [rejectedBy === null, rejectedBy])
      const snap = captureScenarioSnapshot({ family: 'economic_conservation', input, verdict })
      const parsed = parseKernelInputSnapshot(JSON.stringify(sanitizeKernelInputSnapshot(snap)))
      assert.notEqual(parsed, null)
      const replayed = evaluateSnapshot(parsed!)
      assert.deepEqual(
        [replayed?.confirmed, replayed?.reasonCode],
        [verdict.confirmed, verdict.rejectedBy],
      )
    })
})
