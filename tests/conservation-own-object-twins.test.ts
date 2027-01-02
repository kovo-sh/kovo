/**
 * Own-object race twins of `economic_conservation` (@kernel): each fork twin creates its own object and the server names
 * it with a random id.
 *   - Kernel: every pin of `tests/parity/corpus/conservation-own-object-*-tp.json` and of the rejecting
 *     `r305-own-object-*` cases, through the evaluator itself.
 *   - KIS: a persisted, sanitized capsule replays to the live verdict and code.
 *   - Live (<5s, unmocked loopback): `runProofScript` -> fork twins -> producer -> kernel; the vulnerable card confirms,
 *     its atomic clean twin never does, and both count `coding_prove.conservation.own_object_twins`. Neither does an
 *     atomic app whose setup assigns existing cards with different limits, or one whose serial id has reserved characters.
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
import {
  freshTokenAbstraction,
  FRESH_STATE,
} from '../src/server/kernel/support/twin-state-binding.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { sanitizeKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureScenarioSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { raceArmTargetOf } from '../src/server/verify/inline/race-twin-request-identity.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import {
  boundForkUniverse,
  pooledFork,
  independentForks,
  testForkSql,
  databasesOf,
} from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: { readonly input: unknown }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const PINS = [
  'conservation-own-object-path-id-tp',
  'conservation-own-object-body-id-tp',
  'r305-own-object-twins-not-created-7947fcaaa7ed-fp',
  'r305-own-object-temporal-null-state-c72942440fa4-fp',
].flatMap(id => {
  const url = new URL(`parity/corpus/${id}.json`, import.meta.url)
  return (JSON.parse(readFileSync(url, 'utf8')) as { readonly c23Pins: readonly Pin[] }).c23Pins
})
const inputOf = (p: Pin) => brandWitnessed(p.request.input) as EconomicConservationInput

describe('own-object twins (@kernel)', () => {
  for (const p of PINS)
    it(`${p.side === 'tp' ? 'TP twin' : 'FP'}: ${p.id}`, () => {
      const v = evaluateEconomicConservation(inputOf(p))
      assert.deepEqual([v.confirmed, v.rejectedBy], [p.expected.confirmed, p.expected.rejectedBy])
      if (p.side === 'tp') assert.equal(v.subRule, 'over_admission')
    })

  it('a token is abstracted only at a token boundary', () => {
    const abstract = freshTokenAbstraction('card_a1b2')
    assert.equal(abstract('/cards/card_a1b2/spend'), `/cards/${FRESH_STATE}/spend`)
    assert.equal(abstract('card_a1b23'), 'card_a1b23')
    assert.equal(abstract('xcard_a1b2'), 'xcard_a1b2')
  })

  it('a decoded value holding the percent-encoded token never reads as the token', () => {
    const abstract = freshTokenAbstraction('card/a1b2')
    assert.equal(abstract('card/a1b2'), FRESH_STATE)
    assert.equal(abstract('card%2Fa1b2'), 'card%2Fa1b2')
  })

  it('a race arm path is read decoded once: %2F names the token, %252F another value', () => {
    const target = (pathAndQuery: string): string | null => {
      const request = { origin: 'http://a.test', method: 'POST', pathAndQuery, headers: {} }
      const get = () => ({
        ...{ exchangeId: 'x1', seq: 1, startedAt: 0, durationMs: 1 },
        request: { ...request, bodySha256: '', bodyBytes: 0, nonce: '' },
      })
      const none = () => undefined
      return raceArmTargetOf(
        { get, body: none, requestBody: none, list: () => [] },
        'x1',
        'card/a1b2',
      )
    }
    assert.equal(target('/cards/card%2Fa1b2/spend'), '/cards/%00fresh-state/spend')
    assert.equal(target('/cards/card%252Fa1b2/spend'), '/cards/card%252Fa1b2/spend')
  })
})

describe('own-object twins replay from a sanitized KIS capsule', () => {
  for (const p of PINS)
    it(p.id, () => {
      const input = inputOf(p)
      const verdict = evaluateEconomicConservation(input)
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

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const dir = mkdtempSync(join(tmpdir(), 'own-object-twins-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/**
 * `check_then_act` races its balance check. Every other app is atomic and clean: `assigned` hands out an existing pool
 * card (the serial twin another one than the burst twin, with another overdraft limit), `reserved_id` mints ids with a
 * slash in the serial twin's universe alone.
 */
type Card = 'check_then_act' | 'atomic' | 'assigned' | 'reserved_id'
/** Forks of one round: the one its race is met on, then the burst twin's ({@link BURST_FORK}), then the serial twin's. */
const BURST_FORK = 1
const POOL = [
  { id: 'card_pool_a7Kx', overdraft: 10 },
  { id: 'card_pool_b9Qz', overdraft: 0 },
] as const
/** One card app instance over its own SQLite file (`nth`: its fork, 0 first); every card starts at the same balance. */
async function listenCards(t: TestContext, kind: Card, nth: number) {
  const file = join(dir, `cards-${randomBytes(8).toString('hex')}.sqlite`)
  const db = new DatabaseSync(file)
  t.after(() => db.close())
  db.exec(`CREATE TABLE cards (id TEXT PRIMARY KEY, balance INTEGER NOT NULL,
    overdraft INTEGER NOT NULL DEFAULT 0, owner TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`)
  for (const card of kind === 'assigned' ? POOL : [])
    db.prepare('INSERT INTO cards (id, balance, overdraft) VALUES (?, 20, ?)').run(
      card.id,
      card.overdraft,
    )
  const issue = (): string => {
    if (kind === 'assigned') {
      const { id } = POOL[nth <= BURST_FORK ? 0 : 1]
      db.prepare("UPDATE cards SET owner = 'member' WHERE id = ?").run(id)
      return id
    }
    const slash = kind === 'reserved_id' && nth > BURST_FORK ? '/' : '_'
    const id = `card${slash}${randomBytes(8).toString('hex')}`
    const balance = kind === 'reserved_id' ? 100 : 20
    db.prepare("INSERT INTO cards (id, balance, owner) VALUES (?, ?, 'member')").run(id, balance)
    return id
  }
  const cardOf = (id: string) =>
    db.prepare('SELECT balance, overdraft FROM cards WHERE id = ?').get(id) as
      | { balance: number; overdraft: number }
      | undefined
  const { origin } = await listenDisposable(t, (req, res) => {
    const send = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    let body = ''
    req.on('data', chunk => (body += String(chunk)))
    req.on('end', async () => {
      if (req.url === '/') return send(200, { page: 'home' })
      if (req.method === 'POST' && req.url === '/cards')
        return send(201, { id: issue(), currency: 'USD' })
      if (req.url === '/cards/newest')
        return send(200, db.prepare('SELECT id FROM cards ORDER BY rowid DESC LIMIT 1').get())
      const [, , segment = '', action] = (req.url ?? '/').split('/')
      const id = segment === 'spend' ? String(JSON.parse(body).card) : decodeURIComponent(segment)
      const seen = cardOf(id)
      if (segment === 'spend' && seen === undefined) return send(422, { error: 'unknown_card' })
      if (seen === undefined) return send(404, { error: 'nf' })
      if (segment !== 'spend' && action !== 'spend') return send(200, { id, balance: seen.balance })
      if (seen.balance + seen.overdraft < 10) return send(409, { error: 'exhausted' })
      if (kind === 'check_then_act') await new Promise<void>(r => setTimeout(r, 20))
      db.prepare('UPDATE cards SET balance = balance - 10 WHERE id = ?').run(id)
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
function cardLab(t: TestContext, kind: Card, db: 'fork_db' | 'no_fork_db') {
  let forks = 0
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const { origin, file } = await listenCards(t, kind, forks++)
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
  return db === 'fork_db' ? boundForkUniverse(port, forkDbOf) : boundForkUniverse(port)
}
const SPEND = `c => () => kovo.user('member').fetch('/cards/' + c.id + '/spend', { method: 'POST', json: { amount: 10 } })`
/** Names the card in the body; the last arm percent-encodes an id the JSON body needs no encoding for. */
const SPEND_BY_BODY = `(c, i) => () =>
    kovo.user('member').fetch('/cards/spend', { method: 'POST', json: { ref: c.id, card: i === 2 ? encodeURIComponent(c.id) : c.id } })`
const scriptOf = (spend: string) => `
  const read = c => kovo.user('member').fetch('/cards/' + encodeURIComponent(c.id))
  const spend = ${spend}
  await kovo.setup(() => kovo.user('member').fetch('/cards', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(c => kovo.sync([spend(c, 0), spend(c, 1), spend(c, 2)]), { observe: read })`

/** A race met mid-round: the host replays the whole script once per twin, each pass on its own fork. */
const MET_RACE = `
  await kovo.user('member').fetch('/')
  await kovo.setup(() => kovo.user('member').fetch('/cards', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(c => kovo.sync([0, 1, 2].map(() => () =>
      kovo.user('member').fetch('/cards/' + c.id + '/spend', { method: 'POST', json: { amount: 10 } }))), {
    observe: c => kovo.user('member').fetch('/cards/' + c.id),
  })`

/** The script made another random-id card first: it differs on every fork, and is no part of the raced state. */
const SIDE_CARD = MET_RACE.replace(
  "await kovo.user('member').fetch('/')",
  "await kovo.user('member').fetch('/cards', { method: 'POST', json: {} })",
)
/** The script made the raced card before its setup, which only looks it up. */
const EARLIER_CARD = SIDE_CARD.replace(
  "kovo.setup(() => kovo.user('member').fetch('/cards', { method: 'POST', json: {} })",
  "kovo.setup(() => kovo.user('member').fetch('/cards/newest')",
)

describe('own-object twins end to end', () => {
  const cases = [
    { race: 'twins', kind: 'check_then_act', db: 'fork_db', reason: null },
    { race: 'twins', kind: 'atomic', db: 'fork_db', reason: 'burst_conserved' },
    { race: 'twins', kind: 'assigned', db: 'fork_db', reason: 'twin_state_unbound' },
    { race: 'twins', kind: 'reserved_id', db: 'fork_db', reason: 'twin_workload_mismatch' },
    { race: 'twins', kind: 'check_then_act', db: 'no_fork_db', reason: 'twin_state_unbound' },
    { race: 'met_mid_round', kind: 'check_then_act', db: 'fork_db', reason: null },
    { race: 'met_mid_round', kind: 'atomic', db: 'fork_db', reason: 'burst_conserved' },
    {
      race: 'met_mid_round',
      kind: 'check_then_act',
      db: 'no_fork_db',
      reason: 'twin_state_unbound',
    },
    { race: 'side_card', kind: 'check_then_act', db: 'fork_db', reason: null },
    { race: 'side_card', kind: 'atomic', db: 'fork_db', reason: 'burst_conserved' },
    { race: 'earlier_card', kind: 'check_then_act', db: 'fork_db', reason: null },
    { race: 'earlier_card', kind: 'atomic', db: 'fork_db', reason: 'burst_conserved' },
  ] as const
  const scripts = { met_mid_round: MET_RACE, side_card: SIDE_CARD, earlier_card: EARLIER_CARD }
  for (const { race, kind, db, reason } of cases)
    it(`a random-id card (${race}, ${kind}, ${db})`, async t => {
      const live = await listenCards(t, kind, 0)
      const rt = await createSeamScanRuntime({
        target: live.origin,
        personas: {
          member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-1' } },
        },
        forkUniverse: cardLab(t, kind, db),
      })
      t.after(() => rt.dispose())
      const out = await rt.kernel.runProofScript({
        oracle: 'economic_conservation',
        script:
          race === 'twins'
            ? scriptOf(kind === 'reserved_id' ? SPEND_BY_BODY : SPEND)
            : scripts[race],
      })
      const dump = JSON.stringify(out)
      if (reason === null) assert.equal(out.confirmed, true, dump)
      else assert.deepEqual([out.confirmed, out.reasonCode], [false, reason], dump)
      assert.ok((rt.counters()['coding_prove.conservation.own_object_twins'] ?? 0) > 0, dump)
    })
})
