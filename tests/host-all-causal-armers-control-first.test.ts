/**
 * Gap 2A W0a2 (<1s, `$0`): every remaining host causal armer cites CONTROL_FIRST controls with a post-control re-read.
 *
 * - `armForeignTenantPeerControl` (the `replayAsPersona` broker): an unsafe probe cites the host's pre-probe
 *   `role: 'control'` peer control even when the peer's re-armed anti-forgery carrier (`ForgeryPlaneCustody`) makes its
 *   body differ from the probe's, over a script's own post-probe replay, and never asks for a replay; a served
 *   CONTROL_FIRST control still voids the arm; a safe-read probe never cites one.
 * - `armCausalTenancyDelta` (small-domain wiring, untouched kernel): a cross-tenant flip whose anonymous and third-tenant
 *   controls precede the probe confirms beside the owner's post-control re-read (`control_order.first`); with the
 *   owner's only re-read BEFORE the controls it is `post_control_re_read_missing` (fail closed); the victim-canary
 *   round's post-probe controls still arm (`control_order.later`) but the kernel rejects them (`control_after_probe`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import {
  armForeignTenantPeerControl,
  type ForeignPeerReplayPort,
} from '../src/server/verify/coding-prove/tactics/third-tenant-control.tactic.ts'
import { armCausalTenancyDelta } from '../src/server/verify/coding-prove/prove-causal-authz-settlement.ts'
import { evaluateCausalProofWithKis } from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import { postControlReReadMiss } from '../src/server/verify/coding-prove/prove-causal-small-domain-producer.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

const ORIGIN = 'https://app.example.test'
const STANDALONE = { kind: 'standalone' } as const
const ITEM = '/api/items/it-1'
const BASE = { id: 'it-1', title: 'quarterly', archived: false, tenant_id: 't-b' }

const persona = (id: string, tenant: string | null): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: 'member',
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = new Map(
  [
    persona('owner', 't-b'),
    persona('viewer', 't-a'),
    persona('outsider', 't-c'),
    persona('anonymous', null),
  ].map(p => [p.id, p]),
)

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly status: number
  readonly path?: string
  readonly body?: unknown
  readonly response: unknown
  readonly roleTag?: string
}

function exchange(s: Step, seq: number): RecordedProveExchange {
  const body = s.body === undefined ? undefined : JSON.stringify(s.body)
  const path = s.path ?? ITEM
  const headers: Record<string, string> = {
    accept: 'application/json',
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: s.body,
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: PERSONAS.get(s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.roleTag === undefined ? {} : { roleTag: s.roleTag }),
  } as RecordedProveExchange
}

const FLIP = { archived: true }
const create: Step = {
  id: 'create',
  who: 'owner',
  method: 'POST',
  path: '/api/items',
  status: 201,
  body: { title: 'quarterly' },
  response: BASE,
}
const read = (id: string, over: Record<string, unknown> = {}): Step => ({
  id,
  who: 'owner',
  method: 'GET',
  status: 200,
  response: { ...BASE, ...over },
})
const patch = (id: string, who: string, status: number, roleTag?: string): Step => ({
  id,
  who,
  method: 'PATCH',
  status,
  body: FLIP,
  response: status < 300 ? { ...BASE, ...FLIP } : { error: 'denied' },
  ...(roleTag === undefined ? {} : { roleTag }),
})

/** Host order: CONTROL_FIRST (`anon < peer control < owner re-read < probe`), else the legacy post-probe controls. */
function round(order: 'control_first' | 'no_post_control_re_read' | 'control_later') {
  const controls = [
    patch('anon', 'anonymous', 401, 'anon'),
    patch('peer', 'outsider', 403, 'control'),
  ]
  const pre =
    order === 'control_first'
      ? [read('check'), ...controls, read('re-read')]
      : order === 'no_post_control_re_read'
        ? [read('check'), ...controls]
        : [read('check')]
  const steps: Step[] = [
    create,
    read('before'),
    ...pre,
    patch('probe', 'viewer', 200, 'probe'),
    read('after', FLIP),
    ...(order === 'control_later' ? controls : []),
  ]
  // Gap 2A H1: the third-tenant peer's own served write (`session_capability` custody) closes the round.
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, i + 1)),
    ['peer'],
  )
  const state = { exchanges, ...newRoundExecLedgers() } as unknown as RoundState
  const counters: string[] = []
  const core = {
    personaMap: PERSONAS,
    evidence: { kind: 'unbound' },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: { kind: 'bound', onCausalProofEvaluated: () => undefined },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const at = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const claim = {
    probe: at('probe'),
    create: at('create'),
    baseline: at('before'),
    readback: at('after'),
  }
  return { core, state, claim, counters, at }
}

describe('replayAsPersona broker: the unsafe probe cites its CONTROL_FIRST peer control', () => {
  const port = (calls: string[]): ForeignPeerReplayPort => ({
    personaMap: PERSONAS,
    replayAsPersona: async id => {
      calls.push(id)
      throw new Error('no replay expected')
    },
  })
  const input = (recorded: readonly RecordedProveExchange[], probe: RecordedProveExchange) => ({
    ownerTenantId: 't-b',
    proberPersona: 'viewer',
    probe,
    anchorSeq: 1,
    recorded,
  })

  test("the peer's re-armed pre-probe control is cited over a script's post-probe replay; no replay sent", async () => {
    const created = exchange(create, 1)
    // ForgeryPlaneCustody: the peer's own anti-forgery token, so its raw body differs from the probe's.
    const first = { ...exchange(patch('peer', 'outsider', 403, 'control'), 2) }
    const armed = { ...first, rawRequestBody: '{"archived":true,"_csrf":"peer-own"}' }
    const probe = { ...exchange(patch('probe', 'viewer', 200, 'probe'), 3) }
    const probeBody = { ...probe, rawRequestBody: '{"archived":true,"_csrf":"prober-own"}' }
    const late = {
      ...exchange(patch('late', 'outsider', 404), 5),
      rawRequestBody: probeBody.rawRequestBody,
    }
    const calls: string[] = []
    const r = await armForeignTenantPeerControl(
      port(calls),
      input([created, armed, probeBody, late], probeBody),
    )
    assert.deepEqual(calls, [])
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.exchangeId, 'peer')
    assert.ok(r.exchange.seq < probeBody.seq)
  })

  test('FP: a served CONTROL_FIRST peer control voids the arm', async () => {
    const served = exchange(patch('peer', 'outsider', 200, 'control'), 2)
    const probe = exchange(patch('probe', 'viewer', 200, 'probe'), 3)
    const r = await armForeignTenantPeerControl(
      port([]),
      input([exchange(create, 1), served, probe], probe),
    )
    assert.equal(r.ok ? null : r.reason, 'peer_not_denied')
  })

  test('a safe-read probe never cites a pre-probe control (its controls are verbatim replays)', async () => {
    const pre = {
      ...exchange(read('peer'), 2),
      actorPersona: 'outsider',
      status: 403,
      roleTag: 'control',
    }
    const probe = { ...exchange(read('probe'), 3), actorPersona: 'viewer', rawRequestBody: 'x' }
    const calls: string[] = []
    const r = await armForeignTenantPeerControl(port(calls), input([pre, probe], probe))
    assert.deepEqual(calls, ['outsider'])
    assert.equal(r.ok ? null : r.reason, 'replay_failed')
  })
})

describe('small-domain + delta wiring: CONTROL_FIRST + post-control re-read (untouched kernel)', () => {
  test('pre-probe controls with the owner re-read after them confirm (control_order.first)', async () => {
    const { core, state, claim, counters } = round('control_first')
    const arming = await armCausalTenancyDelta(core, state, claim, STANDALONE)
    assert.equal(arming.kind, 'armed_small_domain', JSON.stringify(arming))
    assert.ok(arming.kind === 'armed_small_domain')
    assert.equal(arming.request.effect.stability.arm, 're-read')
    assert.equal(arming.request.effect.anonControl, 'anon')
    assert.equal(arming.request.effect.outsiderControl, 'peer')
    assert.equal(evaluateCausalProofWithKis(core, arming.request).confirmed, true)
    assert.ok(counters.includes('coding_prove.causal_authz.control_order.first'))
  })

  test('FP guard: pre-probe controls with no owner re-read after them never arm', async () => {
    const { core, state, claim, counters } = round('no_post_control_re_read')
    const arming = await armCausalTenancyDelta(core, state, claim, STANDALONE)
    assert.deepEqual(arming, { kind: 'unarmed', reason: 'post_control_re_read_missing' })
    assert.ok(!counters.some(c => c.startsWith('coding_prove.causal_authz.control_order.')))
  })

  test('Gap 2A H2: post-probe small-domain controls fail closed in the kernel (control_after_probe)', async () => {
    // Verdict-flip: a `small_domain_transition` request cannot tell a victim-canary round from a canary-less one,
    // so the kernel holds every small-domain unsafe denial arm to CONTROL_FIRST.
    const { core, state, claim, counters } = round('control_later')
    const arming = await armCausalTenancyDelta(core, state, claim, STANDALONE)
    assert.ok(arming.kind === 'armed_small_domain', JSON.stringify(arming))
    const verdict = evaluateCausalProofWithKis(core, arming.request)
    assert.equal(verdict.confirmed, false)
    assert.match(JSON.stringify(verdict), /control_after_probe/)
    assert.ok(counters.includes('coding_prove.causal_authz.control_order.later'))
  })

  test('postControlReReadMiss: only the re-read strictly between the last pre-probe control and the probe counts', () => {
    const { state, claim, at } = round('control_first')
    const controls = [at('anon'), at('peer')]
    assert.equal(postControlReReadMiss(state.exchanges, claim, controls), null)
    assert.equal(postControlReReadMiss(state.exchanges, claim, []), null)
    const late = round('no_post_control_re_read')
    const miss = postControlReReadMiss(late.state.exchanges, late.claim, [
      late.at('anon'),
      late.at('peer'),
    ])
    assert.equal(miss, 'post_control_re_read_missing')
  })
})
