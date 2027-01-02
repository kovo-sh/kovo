/**
 * Rung 1 (`$0`): an operation is off the list of open work only while a proof of it stands. Real prove host, kernel and lab
 * copies over 127.0.0.1, the run's own surface ledger, and the list `kovo-board open` prints.
 *   - a case the policy review dropped lists its operation again once no other proof stands, and its lead opens again;
 *   - a round the host calls an outage of the target rules nothing out.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  bindDroppedCases,
  publishDroppedCase,
  type DroppedCase,
} from '../src/server/engine/coding-swarm/dropped-cases.ts'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import {
  crossScript,
  openAuthzLab,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  type AuthzLoopbackLab,
  type Who,
} from './helpers/authz-core-loopback.ts'
import { realRoundLedger } from './helpers/real-scan-seam.ts'
import { rootCaller } from './helpers/route-hops.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { verdictRecorder } from './helpers/verdict-recorder.ts'

useAuthzLoopbackHost()

const ORACLE = 'cross_tenant_read'
const FORK: DroppedCase['ranOn'] = { kind: 'fork', forkId: 'fork-b' }
const SWAPPED: Readonly<Record<string, Who>> = { olga: 'mia', mia: 'olga' }

async function scan(t: TestContext, setup: Pick<AuthzLoopbackLab, 'guard' | 'universe' | 'serve'>) {
  const lab = await openAuthzLab({ ...setup, tenants: TWO_WORKSPACES })
  t.after(lab.close)
  const { rt, target } = lab
  const { board, counters } = factBoundBoard()
  board.leads.bindDeclaredVariants(rt.surfaceLedger)
  t.after(bindDroppedCases(rt.runId, board, 'host', text => text))
  const adapterOver = (ledger: RunSurfaceLedger) =>
    new RunSurfaceAdapter({
      ...{ target, ledger, counter: () => {}, onAnomaly: () => {} },
      personas: rt.personas ?? [],
    })
  const adapter = adapterOver(rt.surfaceLedger)
  t.after(rt.hopTap.subscribe(hop => adapter.recordHop(hop)))
  const monitor = new OriginLivenessMonitor({
    ...{ target, onLost: () => {}, counter: () => {} },
    awaitRecovery: () => new Promise(() => {}),
  })
  t.after(() => monitor.dispose())
  const { kernel } = realRoundLedger(rt, target, () => {}, adapter, monitor).rounds.runtimeFor('w1')
  const rowOn = (on: RunSurfaceAdapter) =>
    on.tally().open.find(r => r.method === 'GET' && r.pathTemplate === '/api/reports/:id')
  const owedOn = (on: RunSurfaceAdapter) => ({
    personas: [...new Set(rowOn(on)?.servedOwners.map(o => o.prober))].toSorted(),
    authz: rowOn(on)?.outstandingProofFamilies.includes('authz') === true,
    unjudged: (rowOn(on)?.accessOpen ?? []).map(f => f.persona).toSorted(),
  })
  let proofs = 0
  return {
    ...{ board, counters, ledger: rt.surfaceLedger },
    /** `attacker` asks for the other one's report; the prover's own lead on it is settled by the verdict. */
    prove: async (attacker: Who): Promise<ProofScriptOutcome> => {
      const raw = crossScript(false).replaceAll('%72eports', 'reports')
      const script = attacker === 'mia' ? raw : raw.replaceAll(/olga|mia/g, who => SWAPPED[who]!)
      const roundId = `p${++proofs}`
      const out = await kernel.runProofScript({
        oracle: ORACLE,
        script,
        roundId: `w1:${roundId}`,
        caller: rootCaller(),
      })
      board.leads.observeProof('w1', [roundId], out)
      return out
    },
    drop: (probeExchangeId: string, ranOn = FORK) =>
      publishDroppedCase(rt.runId, {
        ...{ probeExchangeId, ranOn },
        changedBy: ['PATCH /api/members/9 -> 200'],
      }),
    suspect: () =>
      monitor.observe({
        ...{ kind: 'broker.origin_breaker_open', runId: rt.runId, origin: target, timestamp: 0 },
        ...{ statusClass: 'origin_down', consecutiveOpens: 2, reason: 'resets' },
        from: 'live_target',
      }),
    /** Who sent each round the ledger holds there. */
    attempts: () =>
      rt.surfaceLedger
        .snapshot()
        .operations.flatMap(o => o.proofs.map(p => `${p.persona}:${p.phase}`)),
    /** Whether access control is open there and for whom, and whom no verdict judged once it closed: now, and after a resume. */
    owed: () => {
      const read = parseSurfaceCheckpoint(
        JSON.parse(JSON.stringify(surfaceCheckpointOf(rt.surfaceLedger.snapshot()))),
      )
      assert.ok(read.kind === 'loaded')
      const resumed = new RunSurfaceLedger()
      resumed.restore(read.surface)
      const now = owedOn(adapter)
      assert.deepEqual(owedOn(adapterOver(resumed)), now)
      return now
    },
  }
}

const probeOf = (out: ProofScriptOutcome): string => out.timeline!.at(-1)!.exchangeId
const CLOSED = { personas: [], authz: false, unjudged: [] }
const REOPENED = { personas: ['mia', 'olga'], authz: true, unjudged: [] }

describe('a case the policy review dropped', () => {
  const sealed = async (t: TestContext) => {
    const s = await scan(t, { guard: 'none' })
    s.board.postLead('w1', 'src', 'a foreign report opens', { kind: 'model_authored' }, {
      ...{ origin: null, route: 'GET /api/reports/:id', oracle: ORACLE },
    } as Parameters<typeof s.board.postLead>[4])
    const mia = await s.prove('mia')
    assert.equal(mia.reasonCode, 'effect_policy_open')
    assert.deepEqual(s.owed(), { ...CLOSED, unjudged: ['olga'] }, 'one seal closes it')
    const olga = await s.prove('olga')
    assert.deepEqual(s.owed(), CLOSED)
    return { ...s, mia, olga, state: () => s.board.leads.rows()[0]!.state.kind }
  }

  it('lists its operation again once no other seal stands, as its lead opens again', async t => {
    const s = await sealed(t)
    s.drop(probeOf(s.mia))
    assert.equal(s.state(), 'open')
    assert.deepEqual(s.owed(), { ...CLOSED, unjudged: ['mia'] }, "olga's seal still stands")
    s.drop(probeOf(s.olga))
    assert.deepEqual(s.owed(), REOPENED)
    await s.prove('mia')
    assert.deepEqual(s.owed(), { ...CLOSED, unjudged: ['olga'] }, 'a new proof closes it')
    s.drop(probeOf(s.mia))
    assert.deepEqual(s.owed(), { ...CLOSED, unjudged: ['olga'] }, 'the same case, told again')
  })

  it('leaves the operation closed while another proof of that persona stands', async t => {
    const s = await sealed(t)
    const again = await s.prove('mia')
    s.drop(probeOf(s.mia))
    assert.deepEqual(s.owed(), CLOSED)
    s.drop(probeOf(s.olga))
    assert.deepEqual(s.owed(), { ...CLOSED, unjudged: ['olga'] })
    s.drop(probeOf(again))
    assert.deepEqual(s.owed(), REOPENED)
  })

  it('opens neither when its probe ran on no copy', async t => {
    const s = await sealed(t)
    s.drop(probeOf(s.mia), { kind: 'canonical' })
    assert.equal(s.state(), 'settled_policy_sealed')
    assert.deepEqual(s.owed(), CLOSED)
  })
})

/** A report anybody may read, signed in or not: the host's own signed-out control refutes the crossing. */
async function servePublicReports() {
  const notes = new Map<string, string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown) =>
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      if (req.method === 'POST') {
        const id = `rep_${randomUUID()}`
        notes.set(id, String((JSON.parse(raw) as { note: unknown }).note))
        return send(201, { id })
      }
      const id = req.url?.split('/')[3] ?? ''
      const note = notes.get(id)
      return note === undefined ? send(404, {}) : send(200, { id, note })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async () => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

describe('a round the host calls an outage', () => {
  for (const [name, reasonCode, lab] of [
    ['refuted', 'public_route_or_anon_canary_leak', { serve: servePublicReports }],
    ['sealed', 'effect_policy_open', {}],
  ] as const)
    it(`settles nothing for its prover, and the same ${name} round with the target up does`, async t => {
      const s = await scan(t, { ...{ guard: 'none', universe: 'live' }, ...lab })
      const isUnjudged = (who: Who) => s.owed().unjudged.includes(who)
      assert.equal((await s.prove('mia')).reasonCode, reasonCode)
      assert.deepEqual(
        [isUnjudged('mia'), isUnjudged('olga')],
        [false, true],
        'one verdict leaves less',
      )
      s.suspect()
      assert.equal((await s.prove('olga')).reasonCode, 'infra_unavailable')
      assert.deepEqual([isUnjudged('mia'), isUnjudged('olga')], [false, true])
      assert.deepEqual(s.attempts(), ['mia:live', 'olga:live'])
    })

  it('clean twin: the second refuted round with the target up settles its prover too', async t => {
    const s = await scan(t, { guard: 'none', universe: 'live', serve: servePublicReports })
    await s.prove('mia')
    await s.prove('olga')
    const { authz, unjudged } = s.owed()
    assert.equal(authz, false)
    assert.ok(!unjudged.includes('mia') && !unjudged.includes('olga'), unjudged.join())
  })

  it('is no attempt when the outage cut it short', () => {
    const r = verdictRecorder({ origin: 'http://app-a.test', actor: 'mia', n: 1 })
    const cut = {
      confirmed: false,
      oracle: ORACLE,
      round: 1,
      reasonCode: 'infra_unavailable',
    } as const
    r.record({ ...cut, errorClass: 'http_error' }, 0)
    assert.deepEqual(r.proofsOf(0), [])
    r.record(cut, 0)
    assert.deepEqual(r.proofsOf(0)[0]?.verdict, {
      kind: 'host_unarmed',
      outcome: 'transient_error',
    })
  })
})

describe('what a sealed row says of its claims', () => {
  const ORIGIN = 'http://app-a.test'
  const sealedRow = (over: object) => ({
    ...{ phase: 'live', oracle: ORACLE, persona: 'mia', reasonCode: 'effect_policy_open' },
    ...{ attempts: 1, verdict: { kind: 'policy_sealed', outcome: 'open' }, ...over },
  })
  const loaded = (proof: object) => {
    const op = { origin: ORIGIN, op: 'GET /api/reports/:id', sources: [], answers: [] }
    const read = parseSurfaceCheckpoint({
      ...{ version: 4, operations: [{ ...op, proofs: [proof] }], mounts: [] },
    })
    assert.ok(read.kind === 'loaded')
    return read.surface.operations[0]!.proofs[0]!.verdict
  }

  it('a checkpoint saved before the verdict held them loads with the claims it named, or as unnamed', () => {
    const kind = 'policy_sealed'
    assert.deepEqual(loaded(sealedRow({ sealedClaims: ['tenancy_canary'] })), {
      ...{ kind, outcome: 'open', rounds: [] },
      sealed: { kind: 'named', claims: ['tenancy_canary'] },
    })
    assert.deepEqual(loaded(sealedRow({})), {
      ...{ kind, outcome: 'open', rounds: [], sealed: { kind: 'unnamed' } },
    })
  })

  it('a case dropped before its verdict is recorded, or after a resume, drops that round alone', () => {
    const record = (ledger: RunSurfaceLedger, id: string) =>
      ledger.recordProve({
        ...{
          origin: ORIGIN,
          method: 'GET',
          path: '/api/reports/:id',
          oracle: ORACLE,
          persona: 'mia',
        },
        ...{ attestedOwners: [], wireObservedServedIdParams: [], reasonCode: 'effect_policy_open' },
        verdict: {
          ...{ kind: 'policy_sealed', outcome: 'open', rounds: [['own', id]] },
          sealed: { kind: 'named', claims: ['tenancy_canary'] },
        },
      })
    const dropOn = (ledger: RunSurfaceLedger, probeExchangeId: string) =>
      ledger.recordDroppedProof({ probeExchangeId, changedBy: [], announce: () => ({ seq: 1 }) })
    const rows = (ledger: RunSurfaceLedger) =>
      ledger
        .snapshot()
        .operations.flatMap(o => o.proofs)
        .map(p => [p.verdict.kind === 'policy_sealed' && p.verdict.sealed.kind, p.attempts])
    const first = new RunSurfaceLedger()
    assert.equal(dropOn(first, 'x1'), true)
    assert.equal(dropOn(first, 'x1'), false)
    for (const id of ['x1', 'x2', 'x3']) record(first, id)
    assert.deepEqual(rows(first), [
      ['dropped', 1],
      ['named', 2],
    ])
    const read = parseSurfaceCheckpoint(
      JSON.parse(JSON.stringify(surfaceCheckpointOf(first.snapshot()))),
    )
    assert.ok(read.kind === 'loaded')
    const resumed = new RunSurfaceLedger()
    resumed.restore(read.surface)
    assert.deepEqual(rows(resumed), rows(first))
    dropOn(resumed, 'x3')
    assert.deepEqual(rows(resumed), [
      ['dropped', 2],
      ['named', 1],
    ])
  })
})
