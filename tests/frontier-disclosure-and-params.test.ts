/**
 * Three raw facts the Root's open work no longer hides (Rung 1, `$0`, no internal mocks): what an access-untried write owes
 * beside access control, a served read's open disclosure claim, and that names were sent where nothing declares any. Real
 * surface ledger and adapter; the disclosure verdicts are the real prover's, over 127.0.0.1.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { sourceIdentityOf } from '../src/server/core/coverage/operation-identity.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SurfaceProof } from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  sealsAccess,
  sealsDisclosure,
} from '../src/server/engine/coding-swarm/access-settlement.ts'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { recordFrontierConvergence } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { rootOpenWorkOf } from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { paramNamesOf } from '../src/server/protocol/param-name.ts'
import {
  isAuthzClaim,
  NON_AUTHZ_PROVING_PATHS,
  proofFamiliesOf,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  ONE_WORKSPACE,
  openAuthzLab,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
} from './helpers/authz-core-loopback.ts'
import { realRoundLedger } from './helpers/real-scan-seam.ts'
import { NO_PROVES } from './helpers/root-surface-host.ts'
import { rootCaller, tappedHop } from './helpers/route-hops.ts'

useAuthzLoopbackHost()

const APP = 'http://app-a.test'
const EVERY = ['authz', 'input_execution', 'header_contract']
const SEALED_ACCESS: SurfaceProof['verdict'] = {
  ...{ kind: 'policy_sealed', outcome: 'open', rounds: [] },
  sealed: { kind: 'named', claims: ['access_control', 'tenancy_canary'] },
}
const REFUTED: SurfaceProof['verdict'] = { kind: 'kernel_judged', outcome: 'enforced_control' }

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'mia', authenticated: true }],
  })
  const partsOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  let n = 0
  return {
    serve(op: string) {
      const { method, path } = partsOf(op)
      const sent = { url: `${APP}${path}`, method, persona: 'mia', status: 200 }
      adapter.recordHop(tappedHop({ ...sent, exchangeId: `x${++n}`, json: { ok: true } }))
    },
    sendParams(op: string, names: readonly string[], unread: boolean) {
      const at = sourceIdentityOf({ origin: APP, ...partsOf(op) })
      assert.ok(at.kind !== 'rejected', op)
      const sent = { names: paramNamesOf('body', names), unread }
      ledger.recordSentParams(at.identity.key, sent, true)
    },
    settle(op: string, oracle: string, verdict = REFUTED, reasonCode = 'public_operation_veto') {
      const by = { oracle, persona: 'mia', attestedOwners: [], wireObservedServedIdParams: [] }
      const out = ledger.recordProve({
        ...{ origin: APP, ...partsOf(op), ...by, verdict, reasonCode },
      })
      assert.equal(out.kind, 'recorded')
    },
    row: (op: string) => adapter.tally().open.find(r => openOpOf(r) === op) ?? assert.fail(op),
    counts: () => adapter.tally().openWork,
    frontier: () => rootFrontierOf(adapter.tally()),
    claim: (op: string) =>
      rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES).unproved_served_claims.get(op) ??
      assert.fail(op),
  }
}

describe('what an access-untried write owes beside access control', () => {
  const WRITE = 'POST /invoices'
  it('TP: is named, and the write stays listed as access-untried too', () => {
    const s = surface()
    s.serve(WRITE)
    assert.deepEqual(s.frontier().untriedServedWrites, [WRITE])
    assert.deepEqual(s.frontier().untriedFamilyWrites, [
      `${WRITE} (input_execution,header_contract)`,
    ])
    s.settle(WRITE, 'intra_tenant_rbac', SEALED_ACCESS, 'effect_policy_open')
    assert.deepEqual(s.frontier().untriedServedWrites, [])
    assert.deepEqual(s.frontier().untriedFamilyWrites, [
      `${WRITE} (input_execution,header_contract)`,
    ])
  })

  it('clean twin: a write that owes access control alone is listed once', () => {
    const s = surface()
    s.serve(WRITE)
    for (const oracle of ['xss_stored', 'header_contract']) s.settle(WRITE, oracle)
    assert.deepEqual(s.frontier().untriedServedWrites, [WRITE])
    assert.deepEqual(s.frontier().untriedFamilyWrites, [])
  })
})

describe('disclosure is a question of its own', () => {
  const READ = 'GET /reports'
  it('TP: only a served read is asked it, and an access verdict leaves it open and visible', () => {
    const s = surface()
    for (const op of [READ, 'POST /reports', 'DELETE /reports/all']) s.serve(op)
    assert.deepEqual(s.row(READ).outstandingProofFamilies, [...EVERY, 'disclosure'])
    assert.deepEqual(s.row('POST /reports').outstandingProofFamilies, EVERY)
    assert.deepEqual(s.row('DELETE /reports/all').outstandingProofFamilies, EVERY)
    assert.equal(s.counts().unprovedDisclosureCount, 1)

    s.settle(READ, 'intra_tenant_rbac', SEALED_ACCESS, 'effect_policy_open')
    s.settle(READ, 'header_contract')
    s.settle(READ, 'xss_stored', { kind: 'confirmed', receiptId: 'rc' }, 'confirmed')
    assert.deepEqual(s.row(READ).outstandingProofFamilies, ['disclosure'])
    assert.deepEqual(s.frontier().unprovedServedReads, [])
    assert.ok(s.frontier().unprovedNonAuthzOps.includes(`${READ} (disclosure)`))
    assert.match(s.claim(READ), /^\(disclosure\) /)
  })

  it('a seal speaks for the family its claims name, and a dropped or unnamed one for no disclosure', () => {
    const named = (...claims: string[]) => ({ kind: 'named', claims }) as const
    assert.deepEqual(proofFamiliesOf('sensitive_disclosure'), ['disclosure'])
    assert.equal(sealsAccess(named('sensitive_disclosure')), false)
    assert.equal(sealsDisclosure(named('sensitive_disclosure')), true)
    assert.equal(sealsDisclosure(named('tenancy_canary')), false)
    assert.equal(sealsDisclosure({ kind: 'dropped', claims: ['sensitive_disclosure'] }), false)
    assert.equal(sealsDisclosure({ kind: 'unnamed' }), false)
  })

  it('it is still an access-control claim to the policy review and the pivot hints', () => {
    assert.equal(isAuthzClaim('sensitive_disclosure'), true)
    assert.ok(!NON_AUTHZ_PROVING_PATHS.includes('sensitive_disclosure'))
  })
})

/** A notes app whose owner alone may edit and read a memo; the member's `/card` view shows the memo too. */
async function serveNotes() {
  const notes = new Map<string, { id: string; title: string; memo: string }>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown) =>
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) return send(401, { error: 'unauthenticated' })
      const isOwner = who === 'olga'
      if (req.url === '/api/settings') return isOwner ? send(200, { plan: 'team' }) : send(403, {})
      if (req.method === 'POST') {
        const { title } = JSON.parse(raw) as { title: string }
        const memo = `ZK-${7731 + 1318 * notes.size}`
        const made = { id: `n_${randomUUID()}`, title, memo }
        notes.set(made.id, made)
        return send(201, { id: made.id })
      }
      const [, , , id = '', leaf] = (req.url ?? '').split('/')
      const note = notes.get(id)
      if (note === undefined) return send(404, {})
      if (req.method === 'PATCH') {
        if (!isOwner) return send(403, {})
        note.memo = (JSON.parse(raw) as { memo: string }).memo
        return send(200, { ok: true })
      }
      return send(200, isOwner || leaf === 'card' ? note : { id, title: note.title })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async () => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

const MAKE = `
const a = kovo.user('olga'), b = kovo.user('mia')
const make = async title =>
  '/api/notes/' + (await (await a.fetch('/api/notes', { method: 'POST', json: { title } })).json()).id
`
const CONFIRMING = `${MAKE}
await a.fetch('/api/settings')
await b.fetch('/api/settings')
const ns = [await make('alpha'), await make('beta')]
for (const n of ns) {
  await kovo.control('privileged', () => a.fetch(n))
  await kovo.control('lowBefore', () => b.fetch(n))
}
for (const n of ns) await kovo.control('exposure', () => b.fetch(n + '/card'))`
const SEALING = `${MAKE}
const n = await make('alpha'), c = n + '/card'
await kovo.control('lowBefore', () => b.fetch(c))
await kovo.control('plant', () => a.fetch(n, { method: 'PATCH', json: { memo: kovo.mint('mutationCanary') } }))
await kovo.probe(() => b.fetch(c), { params: { fieldPath: '/memo' } })`
const PROJECTION = {
  mode: 'projection_differential',
  args: {
    ...{ privilegedEntityPath: '/id', privilegedFieldPath: '/memo' },
    ...{ exposureEntityPath: '/id', exposureFieldPath: '/memo' },
  },
}

/** The families `GET /api/notes/:id/card` still owes after one real round, and the run's convergence counter. */
async function settledBy(
  t: TestContext,
  tenants: typeof ONE_WORKSPACE,
  round: { readonly script: string } & Partial<typeof PROJECTION>,
) {
  const lab = await openAuthzLab({ guard: 'none', tenants, serve: serveNotes })
  t.after(lab.close)
  const { rt, target } = lab
  const adapter = new RunSurfaceAdapter({
    ...{ target, ledger: rt.surfaceLedger, counter: () => {}, onAnomaly: () => {} },
    personas: rt.personas ?? [],
  })
  t.after(rt.hopTap.subscribe(hop => adapter.recordHop(hop)))
  const monitor = new OriginLivenessMonitor({
    ...{ target, onLost: () => {}, counter: () => {} },
    awaitRecovery: () => new Promise(() => {}),
  })
  t.after(() => monitor.dispose())
  const { kernel } = realRoundLedger(rt, target, () => {}, adapter, monitor).rounds.runtimeFor('w1')
  const out = await kernel.runProofScript({
    ...{ oracle: 'sensitive_disclosure', roundId: 'w1:p1', caller: rootCaller() },
    ...round,
  })
  const row = adapter.tally().open.find(r => openOpOf(r) === 'GET /api/notes/:id/card')
  const counters: Record<string, number> = {}
  recordFrontierConvergence(rt, (name, n) => void (counters[name] = n))
  return { out, owed: row?.outstandingProofFamilies, counters }
}

describe('one real disclosure verdict closes disclosure, never access control', () => {
  it('TP: confirmed', async t => {
    const s = await settledBy(t, ONE_WORKSPACE, { script: CONFIRMING, ...PROJECTION })
    assert.equal(s.out.confirmed, true, s.out.reasonCode ?? '')
    assert.deepEqual(s.owed, EVERY)
    assert.deepEqual(s.counters, { 'frontier.sealed_still_open': 0 })
  })

  it('TP: policy_sealed', async t => {
    const s = await settledBy(t, TWO_WORKSPACES, { script: SEALING })
    assert.equal(s.out.reasonCode, 'effect_policy_open')
    assert.deepEqual(s.owed, EVERY)
    assert.deepEqual(s.counters, { 'frontier.sealed_still_open': 0 })
  })
})

describe('names sent where nothing declares any', () => {
  const WRITE = 'POST /invoices'
  it('TP: are counted on the open row, never named', () => {
    const s = surface()
    s.serve(WRITE)
    s.sendParams(WRITE, ['note', 'ada@example.test'], true)
    const known = { kind: 'undeclared', sentCount: 2, unreadRequests: 1, triedInputOracles: [] }
    assert.deepEqual(s.row(WRITE).params, known)
    assert.match(s.claim(WRITE), / params=undeclared\(sent=2\)/)
    assert.ok(!s.claim(WRITE).includes('ada@example.test'))
  })

  it('clean twin: no name was sent, so the row says nothing', () => {
    const s = surface()
    s.serve(WRITE)
    assert.deepEqual(s.row(WRITE).params, {
      kind: 'undeclared',
      sentCount: 0,
      unreadRequests: 0,
      triedInputOracles: [],
    })
    assert.ok(!s.claim(WRITE).includes('params='))
  })
})
