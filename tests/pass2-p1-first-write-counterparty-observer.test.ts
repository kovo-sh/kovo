/**
 * A write its object takes once, observed by the counterparty the first time it is sent (rung 1, `<5s`, `$0`, 127.0.0.1
 * only): the production seam proves it on a loopback app, and the run's own lead goes through the Tier 2 intake.
 *
 *   TP     an approval whose new state its request never spells: the model names the read, the host runs it twice before
 *          and once after the one write, and the intake reviews the state change;
 *   CLEAN  the same `200` with nothing changed, or a page that moves by itself, stays excluded (`unwitnessed_source_only`);
 *   NONE   no read named, or the prober's own: the host sends none of its own and the refusal stands.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { evidenceOf, leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

useAuthzLoopbackHost()

/** What the app does with an approval by somebody else, and whether its request page counts its own views. */
interface App {
  readonly approval: 'persisted' | 'ignored'
  readonly page: 'still' | 'moving'
}

/** Requests that are approved once: a second approval is refused `409`. Only Olga may read them. */
const serveRequests = (app: App) => async (): Promise<AppCopy> => {
  const requests = new Map<string, { id: string; state: string; views: number }>()
  const server = createServer((req, res) => {
    req.resume().on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) return send(401, { error: 'unauthenticated' })
      const key = (req.url ?? '').split('/')[3]
      if (key === undefined) {
        if (req.method !== 'POST') return send(200, [...requests.values()])
        const made = { id: String(4101 + requests.size), state: 'pending', views: 0 }
        requests.set(made.id, made)
        return send(201, { id: made.id })
      }
      const request = requests.get(key)
      if (request === undefined) return send(404, { error: 'not_found' })
      if (req.method === 'POST') {
        if (request.state !== 'pending') return send(409, { error: 'already_decided' })
        if (app.approval === 'persisted') request.state = 'approved'
        return send(200, { ok: true })
      }
      if (who !== 'olga') return send(403, { error: 'forbidden' })
      if (app.page === 'moving') request.views += 1
      return send(200, request)
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

const PERSISTS: App = { approval: 'persisted', page: 'still' }
const RBAC = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE }
const STEADY_READS = 'coding_prove.causal_arm.counterparty_steady_read.sent'
const observing = (who: string, url: string): string =>
  `, { observe: () => kovo.user('${who}').fetch(${url}) }`
const OBJECT = `'/api/requests/' + id`

/** Mia approves Olga's request once; `options` are those of her probe. */
async function approve(
  app: App,
  options: string,
  claim: { oracle: string; tenants: typeof ONE_WORKSPACE; mode?: string } = RBAC,
  before = '',
) {
  const { out, rows, stored, counters, why } = await proveOnForks({
    ...claim,
    ...{ guard: 'none', serve: serveRequests(app) },
    script: `
const id = await kovo.setup(async () =>
  (await (await kovo.user('olga').fetch('/api/requests', { method: 'POST', json: {} })).json()).id)
${before}
await kovo.probe(() => kovo.user('mia').fetch('/api/requests/' + id + '/approve', { method: 'POST', json: {} })${options})`,
  })
  assert.equal(out.confirmed, false, why)
  const sealed = rows.at(-1) ?? assert.fail(why)
  const { facts } = sealed.snapshot
  const evidence = evidenceOf({ storage: stored.storage }, stored.runId)
  // Asked of the round's own capsule, so a clean twin the lead selection already drops must be excluded here as well.
  const lead = {
    ...{ id: 'lead-approve', origin: facts[0]!.origin, method: 'POST' },
    ...{ operationKey: 'POST /api/requests/:id/approve', vulnClass: claim.oracle },
    ...{ pathTemplate: '/api/requests/:id/approve', rejectCode: out.reasonCode },
    ...{ admitClass: 'premise_gap', kisSnapshotId: sealed.id },
  } as unknown as StoredVerificationLead
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: () => leadWitnessesOf([leadWitness(lead, sealed.snapshot, sealed.id)]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], effects: WIRE_ONLY },
      ...{ authority: evidence.authority, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  evidence.release()
  assert.ok(entry, why)
  const write = facts.find(f => f.actorPersona === 'mia' && f.path.endsWith('/approve'))
  assert.ok(write, why)
  const writeSeq = write.seq ?? assert.fail(why)
  const reads = facts.filter(f => f.actorPersona === 'olga' && f.method === 'GET')
  return {
    intake:
      entry.kind === 'review'
        ? `review:${entry.case.effect.kind}`
        : entry.kind === 'excluded'
          ? entry.reason
          : entry.kind,
    writes: facts.filter(f => f.actorPersona === 'mia' && f.method === 'POST').length,
    readsBefore: reads.filter(f => (f.seq ?? Infinity) < writeSeq).length,
    steadyReads: counters[STEADY_READS] ?? 0,
    hint: out.hint ?? '',
    why,
  }
}

describe('TP: one approval, observed the first time it is sent', { concurrency: true }, () => {
  for (const [name, options, claim] of [
    ['a named RBAC claim', observing('olga', OBJECT), RBAC],
    ['a flagless proof', observing('olga', OBJECT), { ...RBAC, oracle: 'universal' }],
    ['a list that holds the object', observing('olga', `'/api/requests'`), RBAC],
  ] as const)
    test(name, async () => {
      const r = await approve(PERSISTS, options, claim)
      assert.equal(r.intake, 'review:state_delta', r.why)
      assert.equal(r.writes, 1, 'the write is never sent again')
      assert.equal(r.readsBefore, 2, r.why)
      assert.ok(r.steadyReads > 0, r.why)
    })

  test('a cross-tenant write', async () => {
    const claim = { oracle: 'tenancy_canary', tenants: TWO_WORKSPACES, mode: 'write' }
    const r = await approve(PERSISTS, observing('olga', OBJECT), claim)
    assert.equal(r.intake, 'review:state_delta', r.why)
    assert.equal(r.writes, 1, r.why)
  })

  test('a script that already looked once more: the host adds no third read', async () => {
    const look = `await kovo.user('olga').fetch(${OBJECT})`
    const r = await approve(PERSISTS, observing('olga', OBJECT), RBAC, look)
    assert.equal(r.intake, 'review:state_delta', r.why)
    assert.deepEqual([r.readsBefore, r.steadyReads], [2, 0], r.why)
  })
})

describe(
  'CLEAN: an observed 200 that changed nothing is never a state delta',
  { concurrency: true },
  () => {
    for (const page of ['still', 'moving'] as const)
      for (const [name, claim] of [
        ['RBAC', RBAC],
        ['tenancy', { oracle: 'tenancy_canary', tenants: TWO_WORKSPACES, mode: 'write' }],
      ] as const)
        test(`${name}, a ${page} page`, async () => {
          const r = await approve({ approval: 'ignored', page }, observing('olga', OBJECT), claim)
          assert.equal(r.intake, 'review:accepted_write', r.why)
          assert.ok(r.readsBefore >= 2, 'the observer did look')
        })
  },
)

test('a write that carries a mutation canary shows itself against one read: no second look', async () => {
  const { rows, counters, why } = await proveOnForks({
    ...{ ...RBAC, guard: 'none' },
    script: `
await kovo.setup(() => kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plan', slug: 'rep_plan' } }))
const note = kovo.mint('mutationCanary')
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/rep_plan', { method: 'PATCH', json: { note } })${observing('olga', `'/api/reports/rep_plan'`)})`,
  })
  const capsule = rows.at(-1)?.snapshot ?? assert.fail(why)
  const wire = thinWireEffectOf(capsule, { runId: 'stored', port: { kind: 'wire_only' } })
  assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'state_delta', why)
  assert.equal(counters[STEADY_READS] ?? 0, 0, why)
})

describe('NONE: without a counterparty read the refusal stands', { concurrency: true }, () => {
  test('no read named: the host derives none, and the hint names the observer, not a second send', async () => {
    const r = await approve(PERSISTS, '')
    assert.equal(r.intake, 'review:accepted_write', r.why)
    assert.deepEqual([r.readsBefore, r.steadyReads], [0, 0], r.why)
    assert.ok(r.hint.includes('{ observe: () => kovo.user("olga").fetch(readUrl) }'), r.hint)
    assert.ok(!r.hint.includes('Send it again'), r.hint)
  })

  test("the prober's own read, or one that was refused, is never repeated", async () => {
    const r = await approve(PERSISTS, observing('mia', OBJECT))
    assert.equal(r.intake, 'review:accepted_write', r.why)
    assert.equal(r.steadyReads, 0, r.why)
    const own = await approve(PERSISTS, observing('mia', `'/api/requests'`))
    assert.equal(own.intake, 'review:accepted_write', own.why)
    assert.equal(own.steadyReads, 0, own.why)
  })
})
