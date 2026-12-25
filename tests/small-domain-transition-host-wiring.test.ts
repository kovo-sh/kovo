/**
 * Small-domain transition host wiring (<1s, K6): a mint-free served write routed by `armCausalTenancyDelta` to the small-domain producer
 * (`prove-causal-small-domain-producer.ts`) arms a `small_domain_transition` request over recorded round exchanges,
 * and the live `evaluateCausalProofWithKis` path settles it on `createKernel().evaluateCausalProof` with its KIS tap.
 * A same-tenant viewer's boolean / enum / small-integer flip of an owner's entity, which an outranking admin, an
 * anonymous caller and a third-tenant outsider were all denied, confirms; every clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import { armCausalTenancyDelta } from '../src/server/verify/coding-prove/prove-causal-authz-settlement.ts'
import { evaluateCausalProofWithKis } from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import { toCodecDocument } from '../src/server/verify/coding-prove/prove-causal-codec-paths.ts'
import { selectMultiLeafJsonTarget } from '../src/server/verify/coding-prove/prove-transition-target-derivation.ts'
import { settleCanarylessCausalWrite } from './helpers/judged-settlement.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { isKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule.ts'

/** The declared tenancy write call whose armed anonymous-control gate the settlement's replay rides. */
const TENANCY_WRITE_CALL = { oracle: 'cross_tenant_write', mode: 'write' } as const

const ORIGIN = 'https://app.example.test'
const ITEM = '/api/items/it-1'
const BASE = { id: 'it-1', title: 'quarterly', archived: false, status: 'open', priority: 1 }

const persona = (
  id: string,
  tenant: string | null,
  role: string | null,
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = [
  persona('owner', 't-a', 'owner'),
  persona('admin', 't-a', 'admin'),
  persona('viewer', 't-a', 'viewer'),
  persona('outsider', 't-c', 'member'),
  persona('anonymous', null, null),
]

/** `above` served where `below` was wire-403-denied on one same-tenant settings read. */
const witness = (above: string, below: string) => ({
  tenant: 't-a',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/settings',
  ownerExchange: { persona: above, status: 200 },
  memberExchange: { persona: below, status: 403 },
})

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: unknown
  readonly response: unknown
  readonly role?: string
}

function exchange(s: Step, seq: number): RecordedProveExchange {
  const body = s.body === undefined ? undefined : JSON.stringify(s.body)
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    'x-csrf-token': 't-1',
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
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
    actorTenant: PERSONAS.find(p => p.id === s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  }
}

const read = (id: string, over: Record<string, unknown> = {}): Step => ({
  id,
  who: 'owner',
  method: 'GET',
  path: ITEM,
  status: 200,
  response: { ...BASE, ...over },
})
const patch = (id: string, who: string, body: Record<string, unknown>, status: number): Step => ({
  id,
  who,
  method: 'PATCH',
  path: ITEM,
  status,
  body,
  response: status < 300 ? { ...BASE, ...body } : { error: 'denied' },
})

interface Twin {
  readonly body?: Record<string, unknown>
  readonly after?: Record<string, unknown>
  readonly probeStatus?: number
  readonly anonStatus?: number
  readonly outsiderStatus?: number
  readonly reRead?: boolean
  readonly owner?: CodingProvePersonaInfo
  /** C108: the status of the viewer's own read of the item (`null`: never recorded). */
  readonly scopeTwin?: number | null
  /** C108 R3-05: record the viewer's scope twin AFTER the probe (it may be the probe's own effect). */
  readonly lateTwin?: boolean
  /** Record the outranking admin's denied write (default true; a cross-tenant round has no role peer). */
  readonly peer?: boolean
  /** The tenant every entity body names (default: the owner's own tenant). */
  readonly entityTenant?: string
}

/**
 * create, ownerBefore, anon, outsider (Gap 2A W0a CONTROL_FIRST), [re-read], admin (denied), [scope twin], probe,
 * ownerAfter (all recorded), then the outsider's own served write (Gap 2A H1 `session_capability` custody).
 */
function round(t: Twin = {}) {
  const body = t.body ?? { archived: true }
  const twin: Step[] =
    t.scopeTwin === null
      ? []
      : [
          {
            ...read('twin'),
            who: 'viewer',
            status: t.scopeTwin ?? 403,
            response: { error: 'denied' },
          },
        ]
  const steps: Step[] = [
    {
      id: 'create',
      who: 'owner',
      method: 'POST',
      path: '/api/items',
      status: 201,
      body: { title: 'quarterly' },
      response: BASE,
    },
    read('before'),
    { ...patch('anon', 'anonymous', body, t.anonStatus ?? 401), role: 'anon' },
    { ...patch('outsider', 'outsider', body, t.outsiderStatus ?? 403), role: 'control' },
    ...(t.reRead === false ? [] : [read('check')]),
    ...(t.peer === false ? [] : [patch('admin', 'admin', body, 403)]),
    ...(t.lateTwin === true ? [] : twin),
    patch('probe', 'viewer', body, t.probeStatus ?? 200),
    read('after', t.after ?? body),
    ...(t.lateTwin === true ? twin : []),
  ]
  // Every entity body names the owner's tenant (the cross-tenant arm REQUIRES the host to bind it: R3-05 review).
  const tenant_id = t.entityTenant ?? (t.owner ?? PERSONAS[0]!).tenant
  const owned = (s: Step): Step =>
    typeof s.response === 'object' && s.response !== null && 'id' in s.response
      ? { ...s, response: { ...s.response, tenant_id } }
      : s
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(owned(s), i + 1)),
    ['outsider'],
  )
  const state = { exchanges, ...newRoundExecLedgers() } as unknown as RoundState
  const personas = PERSONAS.map(p => (p.id === 'owner' && t.owner ? t.owner : p))
  const captured: CausalProofRequest[] = []
  const counters: string[] = []
  const core = {
    personaMap: new Map(personas.map(p => [p.id, p])),
    evidence: { kind: 'unbound' },
    // Host-recorded same-tenant denial witnesses (declared roles alone never promote an order).
    roleWitnesses: {
      kind: 'bound',
      witnesses: () => [witness('owner', 'viewer'), witness('admin', 'viewer')],
      dispatchOrderOf: () => null,
    },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (req: CausalProofRequest) => captured.push(req),
    },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const at = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const claim = {
    probe: at('probe'),
    create: at('create'),
    baseline: at('before'),
    readback: at('after'),
  }
  return { core, state, claim, captured }
}

/** Arms the round and settles it on the live KIS-tapped kernel path (`null`: the host never armed it). */
async function settle(t: Twin = {}) {
  const { core, state, claim, captured } = round(t)
  const arming = await armCausalTenancyDelta(core, state, claim, { kind: 'standalone' })
  if (arming.kind !== 'armed_small_domain') return { arming, result: null, captured }
  const result: CausalProofFacadeResult = evaluateCausalProofWithKis(core, arming.request)
  return { arming, result, captured }
}

async function confirms(t: Twin = {}) {
  const { arming, result, captured } = await settle(t)
  assert.equal(arming.kind, 'armed_small_domain', JSON.stringify(arming))
  assert.ok(result !== null)
  assert.equal(result.confirmed, true, JSON.stringify(result))
  assert.equal(result.family, 'small_domain_transition')
  assert.equal(captured.length, 1)
  assert.equal(isKisCausalCapsule(JSON.parse(JSON.stringify(captured[0]))), true)
  return arming
}

async function rejects(t: Twin): Promise<string> {
  const { arming, result } = await settle(t)
  if (result === null) {
    assert.notEqual(arming.kind, 'armed')
    return arming.kind === 'unarmed' ? `unarmed:${arming.reason}` : arming.kind
  }
  assert.equal(result.confirmed, false)
  assert.equal(result.ok, false)
  if (result.ok) throw new Error('unreachable')
  const u = result.unsat
  return `${result.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('K6 small-domain host wiring: armCausalTenancyDelta -> evaluateCausalProofWithKis', () => {
  test('TP: a viewer boolean flip the outranking admin, anon and outsider were denied confirms', async () => {
    const arming = await confirms()
    assert.ok(arming.kind === 'armed_small_domain')
    assert.ok(!('crossTenant' in arming.request))
    const { effect, control, entitlement } = arming.request
    assert.deepEqual(effect.target, {
      kind: 'field',
      fieldPath: [{ kind: 'key', key: 'archived' }],
      domain: { kind: 'boolean' },
    })
    assert.deepEqual(effect.entityPath, [{ kind: 'key', key: 'id' }])
    assert.deepEqual(effect.stability, { kind: 're_read', arm: 'check' })
    assert.equal(effect.anonControl, 'anon')
    assert.equal(effect.outsiderControl, 'outsider')
    assert.deepEqual(control, { kind: 'role_denied', ctrl: 'admin', tenancy: 'same_tenant' })
    assert.deepEqual(entitlement.peer, { kind: 'bound_denial', ctrl: 'admin' })
    assert.equal(entitlement.actorScopeTwinDenial, 'twin')
  })

  test('C108 clean twin: the viewer served its own read of the item (per-user scope) never confirms', async () => {
    assert.equal(
      await rejects({ scopeTwin: 200 }),
      'causal_boundary_uncontrolled:actor_scope_twin_not_denied',
    )
  })

  test('C108: no recorded viewer read of the probe target never arms the outranked-peer custody', async () => {
    assert.equal(await rejects({ scopeTwin: null }), 'unarmed:actor_scope_twin_missing')
    // R3-05: a refused read recorded only after the probe may be the probe's own effect, so it never arms.
    assert.equal(await rejects({ lateTwin: true }), 'unarmed:actor_scope_twin_missing')
  })

  test('TP: a small-integer transition confirms; an observed string pair spans no enum (H4)', async () => {
    // H4: two observed strings are no declared domain (a rotating nonce or clock string reads the same way).
    assert.equal(await rejects({ body: { status: 'closed' } }), 'unarmed:target_not_small_domain')
    const n = await confirms({ body: { priority: 3 } })
    assert.ok(n.kind === 'armed_small_domain')
    assert.deepEqual(n.request.effect.target.kind === 'field' && n.request.effect.target.domain, {
      kind: 'small_integer',
      min: 1,
      max: 3,
    })
  })

  test('clean_twin_negative_control: principal_a (the actor) is denied', async () => {
    assert.equal(
      await rejects({ probeStatus: 403 }),
      'causal_boundary_uncontrolled:probe_not_served',
    )
  })

  test('clean_twin_negative_control: the owner readback shows no change', async () => {
    assert.equal(await rejects({ after: {} }), 'unarmed:target_no_field_changed')
  })

  test('clean_twin_negative_control: a missing owner stability re-read never arms', async () => {
    assert.equal(await rejects({ reRead: false }), 'unarmed:stability_re_read_missing')
  })

  test('clean_twin_negative_control: a publicly writable resource (anon served) rejects', async () => {
    assert.equal(
      await rejects({ anonStatus: 200 }),
      'causal_boundary_uncontrolled:control_not_denied:not_denied',
    )
  })

  test('clean_twin_negative_control: a third-tenant outsider may make the same write', async () => {
    assert.equal(await rejects({ outsiderStatus: 200 }), 'unarmed:outsider_peer_not_denied')
  })

  test('clean_twin_negative_control: two changed leaves without a persistence re-read never arm', async () => {
    // DJ-3: a multi-leaf JSON delta arms only beside the owner's `after_read_reread` (none recorded here).
    assert.equal(
      await rejects({ after: { archived: true, priority: 2 } }),
      'unarmed:target_readback_re_read_missing',
    )
  })

  const crossOwner = persona('owner', 't-b', 'owner')

  test('PGT5-K6 TP: a cross-tenant owner arms the cross-tenant custody and confirms', async () => {
    const arming = await confirms({ owner: crossOwner, peer: false })
    assert.ok(arming.kind === 'armed_small_domain' && 'crossTenant' in arming.request)
    const { crossTenant, effect } = arming.request
    assert.equal(crossTenant.victimTenancy, 'cross_tenant')
    // Outside a bound run log the round ledger is the whole sealed record (CE-03 still required).
    assert.deepEqual(crossTenant.runWide.priorRunExchanges, [])
    assert.equal(crossTenant.runWide.freshTenant.kind, 'unattested')
    assert.equal(effect.anonControl, 'anon')
    assert.equal(effect.outsiderControl, 'outsider')
    assert.equal(crossTenant.entityTenant?.victimTenant.value, 't-b')
  })

  test('PGT5-K6 clean twin: an entry filed INTO the actor tenant (no owner tenant bound) rejects', async () => {
    // R3-05 review: the host binds no entity tenant (the bodies name the actor's tenant), so the kernel fails closed.
    assert.equal(
      await rejects({ owner: crossOwner, peer: false, entityTenant: 't-a' }),
      'causal_boundary_uncontrolled:entity_tenant_unattested',
    )
  })

  test('PGT5-K6 clean twin: an undeclared in-window write poisons the cross-tenant flip', async () => {
    // Gap 2A H2: the CONTROL_FIRST controls' quiet bar (control -> probe) is the first stage it poisons.
    assert.equal(
      await rejects({ owner: crossOwner }),
      'causal_boundary_uncontrolled:obligation:control_state_stale',
    )
  })

  test('PGT5-K6 clean twin: a cross-tenant flip anon may also make rejects', async () => {
    assert.equal(
      await rejects({ owner: crossOwner, peer: false, anonStatus: 200 }),
      'causal_boundary_uncontrolled:control_not_denied:not_denied',
    )
  })

  test('PGT5-K6 clean twin: a refused cross-tenant probe rejects', async () => {
    assert.equal(
      await rejects({ owner: crossOwner, peer: false, probeStatus: 403 }),
      'causal_boundary_uncontrolled:probe_not_served',
    )
  })

  test('an owner the host order does not rank above the actor never arms', async () => {
    assert.equal(
      await rejects({ owner: persona('owner', 't-a', 'viewer') }),
      'unarmed:owner_not_outranking_actor',
    )
  })
})

describe('selectMultiLeafJsonTarget (baseline vs readback)', () => {
  const doc = (body: unknown) =>
    toCodecDocument({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: { kind: 'complete', text: JSON.stringify(body) },
    })
  const probe = exchange(patch('p', 'viewer', {}, 200), 1)
  const deriveJsonSmallDomainTarget = (
    base: ReturnType<typeof doc>,
    after: ReturnType<typeof doc>,
    again: ReturnType<typeof doc>,
  ) => selectMultiLeafJsonTarget(base, after, again, probe, [], () => false)

  test('a nested boolean flip derives its exact position', () => {
    const base = doc({ data: { id: 1, flags: [false, true] } })
    const r = deriveJsonSmallDomainTarget(base, doc({ data: { id: 1, flags: [true, true] } }), base)
    assert.deepEqual(r, {
      ok: true,
      target: {
        kind: 'field',
        fieldPath: [
          { kind: 'key', key: 'data' },
          { kind: 'key', key: 'flags' },
          { kind: 'index', index: 0 },
        ],
        domain: { kind: 'boolean' },
      },
    })
  })

  test('kind drift, an unpersisted multi-leaf delta and a non-JSON baseline fail closed', () => {
    assert.deepEqual(deriveJsonSmallDomainTarget(doc({ a: 1 }), doc({ a: '1' }), doc({ a: 1 })), {
      ok: false,
      reason: 'not_small_domain',
    })
    const ab = doc({ a: true, b: 1 })
    // DJ-3: a multi-leaf delta (here a flip beside a dropped position) owes the owner's post-readback re-read.
    assert.deepEqual(deriveJsonSmallDomainTarget(ab, doc({ a: false }), ab), {
      ok: false,
      reason: 'readback_re_read_missing',
    })
    // An HTML page is never a JSON target (its K6 target is the kernel's own form delta).
    const html = { kind: 'html_document' } as const
    assert.deepEqual(deriveJsonSmallDomainTarget(html, doc({ a: false }), html), {
      ok: false,
      reason: 'non_positional',
    })
  })

  test('a position the two pre-probe owner reads disagree on is volatile, never the target', () => {
    const base = doc({ nonce: 'n-1', archived: false })
    const again = doc({ nonce: 'n-2', archived: false })
    assert.deepEqual(
      deriveJsonSmallDomainTarget(base, doc({ nonce: 'n-3', archived: true }), again),
      {
        ok: true,
        target: {
          kind: 'field',
          fieldPath: [{ kind: 'key', key: 'archived' }],
          domain: { kind: 'boolean' },
        },
      },
    )
    // Only the volatile nonce moved: nothing changed.
    assert.deepEqual(
      deriveJsonSmallDomainTarget(base, doc({ nonce: 'n-3', archived: false }), again),
      {
        ok: false,
        reason: 'no_field_changed',
      },
    )
  })
})

describe('PGT5-K6 canary-less write settlement (settleCanarylessCausalWrite)', () => {
  const crossOwner = persona('owner', 't-b', 'owner')
  /** The cross-tenant round with the script's tags: the owner's create is the victim setup, the flip the probe. */
  async function settleRound(
    t: Twin = {},
    tags: Readonly<Record<string, string>> = {},
    canaries: readonly { readonly kind: string; readonly handle?: string }[] = [],
    probeHandles: readonly string[] = [],
  ) {
    const r = round({ owner: crossOwner, peer: false, ...t })
    const roles: Readonly<Record<string, string>> = {
      create: 'victimSetup',
      before: 'beforeRead',
      probe: 'probe',
      ...tags,
    }
    const exchanges = r.state.exchanges.map(e =>
      roles[e.exchangeId] === undefined ? e : { ...e, roleTag: roles[e.exchangeId] },
    )
    const state = { ...r.state, exchanges, mints: new Map(), canaries } as unknown as RoundState
    const sent = exchanges.find(e => e.exchangeId === 'probe')!
    const probe = { ...sent, usedHandles: probeHandles }
    const settled = await settleCanarylessCausalWrite(
      r.core,
      state,
      TENANCY_WRITE_CALL,
      probe,
      ITEM,
      'write',
    )
    return { settled, captured: r.captured }
  }

  test('TP: a canary-less cross-tenant flip confirms through the causal kernel', async () => {
    const { settled, captured } = await settleRound()
    assert.equal(settled.kind, 'settled')
    assert.ok(settled.kind === 'settled')
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    assert.equal(captured.length, 1)
  })

  test('clean twin: the kernel miss relays verbatim (anon served)', async () => {
    const { settled } = await settleRound({ anonStatus: 200 })
    assert.ok(settled.kind === 'settled')
    assert.equal(settled.result.confirmed, false)
    assert.equal(settled.result.reasonCode, 'causal_boundary_uncontrolled')
  })

  test('clean twin: a producer miss is causal_write_unarmed (keeps the legacy guidance)', async () => {
    const { settled } = await settleRound({ reRead: false })
    assert.ok(settled.kind === 'settled' && !settled.result.confirmed)
    assert.equal(settled.result.reasonCode, 'causal_write_unarmed')
    assert.match(settled.result.hint ?? '', /stability_re_read_missing/)
  })

  test('no victim setup: not_applicable (the missing-canary exit stands)', async () => {
    const { settled } = await settleRound({}, { create: 'setup' })
    assert.equal(settled.kind, 'not_applicable')
  })

  test('PULSE4: an owner victim canary beside the HTTP victim setup still settles canary-less', async () => {
    const { settled, captured } = await settleRound({}, {}, [{ kind: 'victimCanary' }])
    assert.ok(settled.kind === 'settled')
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    assert.equal(captured.length, 1)
  })

  test('CF-05: a mutation canary the probe never sent settles; one it carried keeps the legacy diagnostics', async () => {
    const mints = [
      { kind: 'victimCanary', handle: 'h-victim' },
      { kind: 'mutationCanary', handle: 'h-mutation' },
    ]
    const unsent = await settleRound({}, {}, mints)
    assert.ok(unsent.settled.kind === 'settled')
    assert.equal(unsent.settled.result.confirmed, true, JSON.stringify(unsent.settled.result))
    const cleanTwin = await settleRound({ anonStatus: 200 }, {}, mints)
    assert.ok(cleanTwin.settled.kind === 'settled')
    assert.equal(cleanTwin.settled.result.confirmed, false)
    const carried = await settleRound({}, {}, mints, ['h-mutation'])
    assert.equal(carried.settled.kind, 'not_applicable')
    assert.equal(carried.captured.length, 0)
  })
})
