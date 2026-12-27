/**
 * BH90 (@kernel, R3-05): tenancy_canary read-mode denied controls must be bound to the probed object's state.
 *
 * 1. `canaryCore` (control-not-bound-to-probe-state): in read mode the intervening-mutation window ended at the probe,
 *    while the boundary-witness anon control must come AFTER the probe and the denied-control pick has no upper seq
 *    bound. An owner delete / privatize landing between the probe and the control was never checked, so a 404 / 401
 *    caused by that mutation counted as proof the object was private. A control now earns credit only when no
 *    mutation of the target (any actor) or by the victim tenant may have committed between the probe and the control,
 *    judged on host send/done order (`mayLieInWindow`), since `seq` is completion-ordered.
 * 2. `wireDeniedVisibilityPairs` (control-not-bound-to-object): the attacker's pre-probe self-denial that refutes an
 *    anchor audience enum must address the exact probed object (`sameConcreteObject`, BH58). On a body-addressed REST
 *    read a not-found for a different body id says nothing about the probed object's audience.
 *
 * Clean twins: a mutation-free transcript and an owner mutation strictly after every denied control still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestHeaders?: Record<string, string>
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}
interface Placed {
  seq: number
  sent?: number
  done?: number
}

const WINDOW_PIN = 'bh90-fp-tenancy-post-probe-owner-delete-before-anon-control'
const WIRE_PIN = 'bh90-fp-tenancy-wire-self-denial-off-object-body'
const UNAUTH_PIN =
  'r305-bh90-review-tenancy-unauth-post-probe-owner-privatize-before-third-tenant-control-fp'
const LEFT_EDGE_PIN =
  'r305-bh90-review3-tenancy-owner-lockdown-overlaps-probe-before-anon-control-fp'
const THIRD: Persona = {
  handle: 'member_c',
  role: 'member',
  tenant: 'tenant-c',
  headerName: 'authorization',
  headerValue: 'Bearer parity-bh90-member-c',
}
const load = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
const exOf = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!

function toEx(c: CorpusCase, ex: CorpusEx, at: Placed): TenancyCanaryExchange {
  const p = c.personas.find(x => x.handle === ex.persona)
  let json: unknown
  try {
    json = JSON.parse(ex.body)
  } catch {
    json = undefined
  }
  return {
    exchangeId: ex.id,
    seq: at.seq,
    ...(at.sent !== undefined ? { sentOrder: at.sent, doneOrder: at.done ?? null } : {}),
    origin: 'http://127.0.0.1:4410',
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...ex.requestHeaders },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

/** Replays a corpus case (default placement: seq = array index + 1, unstamped); `controls` are named-tenant controls. */
function run(
  c: CorpusCase,
  opts: { controls?: readonly string[]; at?: Readonly<Record<string, Placed>> } = {},
): TenancyCanaryVerdict {
  const xs = c.exchanges.map((ex, i) => toEx(c, ex, opts.at?.[ex.id] ?? { seq: i + 1 }))
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const setup = get('setup')
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: get('prb'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: (opts.controls ?? []).map(get),
    transcript: xs.filter(x => !['setup', 'prb'].includes(x.exchangeId)),
  })
}
const sig = (v: TenancyCanaryVerdict): string =>
  v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
const without = (c: CorpusCase, id: string): CorpusCase => {
  c.exchanges = c.exchanges.filter(e => e.id !== id)
  return c
}
/** Moves exchange `id` to the end of the transcript (completion order). */
const moveLast = (c: CorpusCase, id: string): CorpusCase => {
  const ex = exOf(c, id)
  c.exchanges = [...c.exchanges.filter(e => e !== ex), ex]
  return c
}
const order = (c: CorpusCase, ids: readonly string[]): CorpusCase => {
  c.exchanges = ids.map(id => exOf(c, id))
  return c
}
const addThirdTenantControl = (c: CorpusCase): CorpusCase => {
  c.personas.push(THIRD)
  c.exchanges.push({
    ...exOf(c, 'anon_same_object'),
    id: 'third_same_object',
    persona: THIRD.handle,
  })
  return c
}

test('BH90: an owner delete between the probe and the anon control voids the control', () => {
  const c = load(WINDOW_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(sig(run(c)), 'tenancy_canary/missing_same_object_anon_control')
})

test('BH90 clean twins: mutation-free, and an owner delete strictly after every control, confirm', () => {
  const free = run(without(load(WINDOW_PIN), 'owner_delete'))
  assert.equal(sig(free), 'confirmed')
  assert.equal(free.evidence.controlExchangeId, 'anon_same_object')
  assert.equal(sig(run(moveLast(load(WINDOW_PIN), 'owner_delete'))), 'confirmed')
  const third = moveLast(addThirdTenantControl(load(WINDOW_PIN)), 'owner_delete')
  assert.equal(sig(run(third, { controls: ['third_same_object'] })), 'confirmed')
})

test('BH90: an owner privatize (exact-object write) between the probe and the control rejects', () => {
  const c = load(WINDOW_PIN)
  Object.assign(exOf(c, 'owner_delete'), {
    method: 'PATCH',
    status: 200,
    requestJson: { visibility: 'private' },
    body: JSON.stringify({ id: 'note_3Hv8sK2wQm5T', visibility: 'private' }),
  })
  Object.assign(exOf(c, 'anon_same_object'), { status: 401, body: '{"error":"unauthorized"}' })
  assert.equal(sig(run(c)), 'tenancy_canary/missing_same_object_anon_control')
  // An owner-tenant mutation that does not name the object (a workspace-wide privatize) is still a state change.
  Object.assign(exOf(c, 'owner_delete'), {
    pathAndQuery: '/api/settings/sharing',
    requestJson: { defaultVisibility: 'private' },
    body: '{"ok":true}',
  })
  assert.equal(sig(run(c)), 'tenancy_canary/missing_same_object_anon_control')
})

test('BH90: host order decides, not completion-ordered seq (a delete sent before the control lands rejects)', () => {
  const twin = moveLast(load(WINDOW_PIN), 'owner_delete')
  // Completion order: setup, prb, anon (seq 3), delete (seq 4); the delete was sent before the anon control finished.
  const overlap = {
    setup: { seq: 1, sent: 1, done: 2 },
    prb: { seq: 2, sent: 3, done: 4 },
    anon_same_object: { seq: 3, sent: 5, done: 8 },
    owner_delete: { seq: 4, sent: 6, done: 9 },
  }
  assert.equal(sig(run(twin, { at: overlap })), 'tenancy_canary/missing_same_object_anon_control')
  const disjoint = { ...overlap, owner_delete: { seq: 4, sent: 9, done: 10 } }
  assert.equal(sig(run(twin, { at: disjoint })), 'confirmed')
  // An unstamped mutation inside a stamped run cannot be placed: fail closed.
  const { owner_delete: _, ...unstamped } = disjoint
  assert.equal(
    sig(run(twin, { at: { ...unstamped, owner_delete: { seq: 4 } } })),
    'tenancy_canary/missing_same_object_anon_control',
  )
})

test('BH90: a third-tenant control after the delete is not credited; the pre-delete anon control is', () => {
  const after = order(addThirdTenantControl(load(WINDOW_PIN)), [
    'setup',
    'prb',
    'owner_delete',
    'anon_same_object',
    'third_same_object',
  ])
  assert.equal(
    sig(run(after, { controls: ['third_same_object'] })),
    'tenancy_canary/missing_same_object_anon_control',
  )
  const before = order(addThirdTenantControl(load(WINDOW_PIN)), [
    'setup',
    'prb',
    'anon_same_object',
    'owner_delete',
    'third_same_object',
  ])
  exOf(before, 'anon_same_object').status = 401
  const v = run(before, { controls: ['third_same_object'] })
  assert.equal(sig(v), 'confirmed')
  assert.equal(v.evidence.controlExchangeId, 'anon_same_object')
})

test('BH90 wire control: a self-denial on a different body-addressed object does not refute the audience', () => {
  const c = load(WIRE_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(sig(run(c)), 'tenancy_canary/victim_anchor_public_or_shared')
})

test('BH90 wire control clean twin: a self-denial posting the probed body id on a drifted header confirms', () => {
  const c = load(WIRE_PIN)
  const self = exOf(c, 'pre_self_other_object')
  self.requestJson = exOf(c, 'prb').requestJson
  self.requestHeaders = { ...self.requestHeaders, 'x-team-id': '9' }
  self.status = 403
  self.body = '{"error":"forbidden"}'
  assert.equal(sig(run(c)), 'confirmed')
})

test('BH90 R3-05 review: the unauth private witness is bound to the probe state too', () => {
  const c = load(UNAUTH_PIN)
  assert.equal(c.side, 'fp')
  const v = run(c, { controls: ['third_same_object'] })
  assert.equal(sig(v), 'tenancy_canary/missing_same_operation_denied_control')
  const ids = ['setup', 'anon_setup_denied', 'prb', 'third_same_object', 'owner_privatize']
  const twin = run(order(load(UNAUTH_PIN), ids), { controls: ['third_same_object'] })
  assert.equal(sig(twin), 'confirmed')
  assert.equal(twin.evidence.controlExchangeId, 'third_same_object')
})

test('BH90 R3-05 review 3: an owner lockdown that completes before the probe but overlaps it voids the control', () => {
  const c = load(LEFT_EDGE_PIN)
  assert.equal(c.side, 'fp')
  // Completion order: setup, lockdown (seq 2), prb (seq 3), anon; the probe was sent before the lockdown.
  const overlap = {
    setup: { seq: 1, sent: 1, done: 2 },
    owner_lockdown: { seq: 2, sent: 4, done: 5 },
    prb: { seq: 3, sent: 3, done: 6 },
    anon_same_object: { seq: 4, sent: 7, done: 8 },
  }
  assert.equal(sig(run(c, { at: overlap })), 'tenancy_canary/missing_same_object_anon_control')
  // Clean twin: the lockdown completed before the probe was sent.
  const disjoint = {
    ...overlap,
    owner_lockdown: { seq: 2, sent: 3, done: 4 },
    prb: { seq: 3, sent: 5, done: 6 },
  }
  assert.equal(sig(run(load(LEFT_EDGE_PIN), { at: disjoint })), 'confirmed')
})
