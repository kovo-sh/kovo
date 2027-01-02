/**
 * Which `(prober, attested owner)` persona pairs the prove rounds on an operation already covered (Rung 1, `$0`, no
 * internal mocks): real loopback rounds through the untouched kernel, the production verdict recorder, the run's ledger,
 * its checkpoint, and the rows `kovo-board open` prints.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import {
  recordProveVerdict,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  asPriorRun,
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PROBER = 'prober'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner_1', tenant: 'tenant-a', role: 'member', token: 'owner-1-session-51c7e09ab3' },
  { handle: 'owner_2', tenant: 'tenant-b', role: 'member', token: 'owner-2-session-77d0c2e91a' },
  { handle: PROBER, tenant: 'tenant-c', role: 'member', token: 'prober-session-8e24d1f60c' },
]

/** `owner` creates a record carrying its canary, then the prober reads that record. */
const probeObjectOf = (owner: string): string => `
  const canary = kovo.mint('victimCanary')
  const rec = await kovo.setup(async () =>
    (await kovo.user('${owner}').fetch('/api/records', { method: 'POST', json: { note: canary } })).json())
  const read = who => kovo.user(who).fetch('/api/records/' + (rec.id ?? '501'))
  await kovo.control(() => read('${owner}'))
  await kovo.probe(() => read('${PROBER}'))
`
/** The same plant, refused to a signed-in outsider and then read signed out. */
const SIGNED_OUT_PROBE = `
  const canary = kovo.mint('victimCanary')
  const rec = await kovo.setup(async () =>
    (await kovo.user('owner_1').fetch('/api/records', { method: 'POST', json: { note: canary } })).json())
  const read = who => kovo.user(who).fetch('/api/records/' + rec.id)
  await kovo.control(() => read('owner_1'))
  await kovo.user('anonymous').fetch('/api/records', { method: 'POST', json: { note: 'draft' } })
  await read('${PROBER}')
  await kovo.probe(() => read('anonymous'))
`
/** The prober reads a record no other persona planted in the round. */
const PROBE_WITHOUT_OWNER = `await kovo.probe(() => kovo.user('${PROBER}').fetch('/api/records/501'))`

type Records = 'enforced' | 'signed_out_hole' | 'creates_refused'

/** An app over loopback, its prove host, and the ledger and board its verdicts land on. */
async function harness(t: TestContext, records: Records) {
  const rows = new Map<string, { readonly owner: string; readonly note: string }>()
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    const hole = records === 'signed_out_hole' && method === 'GET'
    if (actor === null && !hole) return [401, { error: 'unauthorized' }]
    if (method === 'POST') {
      if (records === 'creates_refused') return [403, { error: 'forbidden' }]
      const id = String(501 + rows.size)
      rows.set(id, { owner: String(actor), note: String(json['note']) })
      return [201, { id, note: json['note'] }]
    }
    const id = url.pathname.split('/')[3] ?? ''
    const row = rows.get(id)
    if (row === undefined) return [404, { error: 'not_found' }]
    if (actor !== null && row.owner !== actor) return [403, { error: 'forbidden' }]
    return [200, { id, note: row.note }]
  })
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const ledger = new RunSurfaceLedger()
  const prove = async (script: string, actor = PROBER) => {
    const factLog = new HostFactLog()
    factLog.recordExchange({
      ...{ exchangeId: 'probe', origin, method: 'GET', actor },
      ...{ pathAndQuery: '/api/records/501', status: 403 },
    })
    const out = await host.runProofScript({ oracle: 'cross_tenant_read', script })
    recordProveVerdict(
      { ledger, factLog, servedIdParamsOf: () => [], bump: () => {} },
      out,
      'probe',
    )
    return out
  }
  const proofs = () => ledger.snapshot().operations.flatMap(o => o.proofs)
  return { origin, ledger, prove, proofs }
}

function adapterOver(target: string, ledger: RunSurfaceLedger): RunSurfaceAdapter {
  return new RunSurfaceAdapter({
    ...{ target, ledger },
    personas: PERSONAS.map(p => ({ id: p.handle, authenticated: true })),
    counter: () => {},
    onAnomaly: () => {},
  })
}

/** The facts `kovo-board open` prints on `GET /api/records/:id`. */
function printedFacts(t: TestContext, target: string, ledger: RunSurfaceLedger): string[] {
  const tmp = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-owner-pairs-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const adapter = adapterOver(target, ledger)
  adapter.declareSource([{ method: 'GET', pathTemplate: '/api/records/:id' }])
  const sources = new SourceRouteSink()
  sources.bind({
    repoRoot: tmp(),
    plane: { hostDir: tmp(), mountedAt: '/kovo-shared' },
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  const { board } = factBoundBoard()
  const { text } = runKovoBoardCommand(board, 'w1', ['open'], undefined, sources, boardLeadHost())
  const row = text.split('\n').find(l => l.startsWith('OP\tGET /api/records/:id'))
  assert.ok(row !== undefined, text)
  return row.split('\t')
}
const pairsIn = (facts: readonly string[]) => facts.filter(f => f.startsWith('proberOwnerPairs='))

describe('the owners a prove round was judged against', () => {
  it('a refused probe names the one owner it was tried on; the next owner is added beside it', async t => {
    const h = await harness(t, 'enforced')
    const first = await h.prove(probeObjectOf('owner_1'))
    assert.equal(first.confirmed, false, JSON.stringify(first))
    assert.deepEqual(first.attestedOwners, ['owner_1'])
    assert.deepEqual(pairsIn(printedFacts(t, h.origin, h.ledger)), [
      'proberOwnerPairs=(prober,owner_1)',
    ])

    await h.prove(probeObjectOf('owner_2'))
    await h.prove(probeObjectOf('owner_2'))
    assert.deepEqual(
      h.proofs().map(p => [p.persona, p.attestedOwners, p.attempts]),
      [
        [PROBER, ['owner_1'], 1],
        [PROBER, ['owner_2'], 2],
      ],
    )
    assert.deepEqual(pairsIn(printedFacts(t, h.origin, h.ledger)), [
      'proberOwnerPairs=(prober,owner_1),(prober,owner_2)',
    ])
    const [row] = adapterOver(h.origin, h.ledger).coverage().open_operations
    assert.deepEqual(row?.proberOwnerPairs, [
      { prober: PROBER, attestedOwner: 'owner_1' },
      { prober: PROBER, attestedOwner: 'owner_2' },
    ])
  })

  it('a confirmed proof names its owner', async t => {
    const h = await harness(t, 'signed_out_hole')
    const out = await h.prove(SIGNED_OUT_PROBE, 'anonymous')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(
      h.proofs().map(p => [p.verdict.kind, p.persona, p.attestedOwners]),
      [['confirmed', 'anonymous', ['owner_1']]],
    )
  })

  it('a round with no planted owner, or whose setup the app refused, names none', async t => {
    for (const [records, script] of [
      ['enforced', PROBE_WITHOUT_OWNER],
      ['creates_refused', probeObjectOf('owner_1')],
    ] as const) {
      const h = await harness(t, records)
      const out = await h.prove(script)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.deepEqual(
        h.proofs().map(p => p.attestedOwners),
        [[]],
        `${records}: ${JSON.stringify(out)}`,
      )
      const facts = printedFacts(t, h.origin, h.ledger)
      assert.ok(facts.includes('proveAttempts=1'), facts.join(' '))
      assert.deepEqual(pairsIn(facts), [])
    }
  })
})

describe('the pairs in a surface checkpoint', () => {
  const TARGET = 'http://app-a.test'
  const recorded = (): RunSurfaceLedger => {
    const ledger = new RunSurfaceLedger()
    for (const attestedOwners of [['owner_1'], ['owner_2', 'owner_1'], ['owner_1', 'owner_2']])
      ledger.recordProve({
        ...{ origin: TARGET, method: 'GET', path: '/api/records/7', oracle: 'cross_tenant_read' },
        ...{ persona: PROBER, attestedOwners, wireObservedServedIdParams: [], reasonCode: null },
        verdict: { kind: 'kernel_judged', outcome: 'open' },
      })
    return ledger
  }
  const body = (): any => JSON.parse(JSON.stringify(surfaceCheckpointOf(recorded().snapshot())))
  const restored = (raw: unknown, asPrior = false): RunSurfaceLedger => {
    const read = parseSurfaceCheckpoint(raw)
    assert.ok(read.kind === 'loaded', JSON.stringify(read))
    const ledger = new RunSurfaceLedger()
    ledger.restore(asPrior ? asPriorRun(read.surface) : read.surface)
    return ledger
  }
  const ownersIn = (l: RunSurfaceLedger) =>
    l.snapshot().operations.flatMap(o => o.proofs.map(p => [p.attestedOwners, p.attempts]))

  it('survive the round trip, one row per set of owners whatever their order', () => {
    const rows = ownersIn(recorded())
    assert.equal(rows.length, 2)
    assert.deepEqual(
      rows.map(([, attempts]) => attempts),
      [1, 2],
    )
    assert.deepEqual(ownersIn(restored(body())), rows)
  })

  it('a row saved before the field loads with no owner', () => {
    const old = body()
    for (const p of old.operations[0].proofs) delete p.attestedOwners
    assert.deepEqual(ownersIn(restored(old)), [[[], 3]])
  })

  it("another run's pairs are not this run's", t => {
    assert.deepEqual(pairsIn(printedFacts(t, TARGET, restored(body()))), [
      'proberOwnerPairs=(prober,owner_1),(prober,owner_2)',
    ])
    assert.deepEqual(pairsIn(printedFacts(t, TARGET, restored(body(), true))), [])
  })
})
