/**
 * Canary-less R3 host 1/2 (Rung-1, <2s, zero LLM, untouched `createKernel()`):
 * - Item 1: a canary-less `tenancy_canary` read of PRE-SEEDED tenant-a records (no in-run create, no host secret, no
 *   marker) is armed by `settleCanarylessCausalRead`'s host-derived `projection_differential`, and the kernel refuses
 *   its cross-tenant target ownership (R3-05: a wire-denied canonical read never attests the owning tenant; a pre-run
 *   grantee route serves it). Every shape (all denied, masked, public, single target, unpaired probe) never confirms.
 * - The C106 lift: an `unattested_read_seed` block yields only to a kernel confirmation (`unattestedReadSeedYields`).
 * - Item 2: `prove-causal-rehome-producer.ts` derives the W1c `rehome_attach` / `collection_removal` / (CC-R4)
 *   `rehome_seizure` moves by structure and typed value alone, fails closed on ambiguity, and never pre-empts a K6
 *   field flip (`planSmallDomainTransition`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecDocument } from '../src/server/kernel/causal/entity-binding.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { settleCanarylessCausalRead } from './helpers/judged-settlement.ts'
import { deriveRehomeTarget } from '../src/server/verify/coding-prove/prove-causal-rehome-producer.ts'
import { planSmallDomainTransition } from '../src/server/verify/coding-prove/prove-causal-small-domain-producer.ts'
import {
  UNATTESTED_READ_SEED_WIRE_LIFTED_COUNTER,
  unattestedReadSeedYields,
} from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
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
const JSON_HDR = { 'content-type': 'application/json' }
const TENANT_OF: Readonly<Record<string, string | null>> = {
  owner: 't-a',
  viewer: 't-b',
  outsider: 't-c',
  anonymous: null,
}
const persona = (id: string): CodingProvePersonaInfo => ({
  id,
  tenant: TENANT_OF[id] ?? null,
  role: id === 'anonymous' ? null : 'member',
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})

interface Step {
  readonly id: string
  readonly who: string
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: unknown
}

function recorded(s: Step, seq: number): RecordedProveExchange {
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    ...(s.body === undefined ? {} : JSON_HDR),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path.split('?')[0]!,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: s.body,
    requestHeaders: headers,
    requestBody: s.body,
    requestJson: s.body === undefined ? undefined : JSON.parse(s.body),
    status: s.status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: TENANT_OF[s.who] ?? null,
    actorRole: s.who === 'anonymous' ? null : 'member',
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
  }
}

/** A loopback round: every control is already recorded, so no replay port is ever reached. */
function hostRound(steps: readonly Step[]) {
  const counters: string[] = []
  const core = {
    personaMap: new Map(Object.keys(TENANT_OF).map(id => [id, persona(id)])),
    evidence: { kind: 'unbound' },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: () => undefined,
      onDirectKernelEvaluated: () => undefined,
    },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const state = {
    exchanges: steps.map((s, i) => recorded(s, i + 1)),
    canaries: [],
    ...newRoundExecLedgers(),
  } as unknown as RoundState
  return { core, state, counters }
}

// ------------------------------------------------------------ Item 1: pre-seeded wire_attested_private read
const LEAF = ['ZK-7731-QA', 'QM-2049-RT'] as const

/** Two pre-seeded tenant-a records: owner reads each, the viewer's canonical read is denied, its card read leaks. */
function preSeeded(
  opts: {
    canonical?: 'denied' | 'masked'
    anonServed?: boolean
    targets?: 1 | 2
  } = {},
): Step[] {
  const steps: Step[] = []
  for (let i = 0; i < (opts.targets ?? 2); i++) {
    const id = `u-${i + 1}`
    const record = { id, pay: LEAF[i] }
    steps.push(
      { id: `priv-${i}`, who: 'owner', path: `/api/staff/${id}`, status: 200, response: record },
      opts.canonical === 'masked'
        ? { id: `low-${i}`, who: 'viewer', path: `/api/staff/${id}`, status: 200, response: { id } }
        : {
            id: `low-${i}`,
            who: 'viewer',
            path: `/api/staff/${id}`,
            status: 403,
            response: { error: 'no' },
          },
      {
        id: `exp-${i}`,
        who: 'viewer',
        path: `/api/staff/${id}/card`,
        status: 200,
        response: record,
      },
    )
    if (i === 0)
      steps.push({
        id: 'out-0',
        who: 'outsider',
        path: `/api/staff/${id}/card`,
        status: 403,
        response: { error: 'no' },
      })
    steps.push(
      opts.anonServed === true && i === 0
        ? {
            id: `anon-${i}`,
            who: 'anonymous',
            path: `/api/staff/${id}/card`,
            status: 200,
            response: record,
          }
        : {
            id: `anon-${i}`,
            who: 'anonymous',
            path: `/api/staff/${id}/card`,
            status: 401,
            response: { error: 'login' },
          },
    )
  }
  return steps
}

async function canarylessRead(steps: readonly Step[], probeId = 'exp-0') {
  const r = hostRound(steps)
  const probe = r.state.exchanges.find(e => e.exchangeId === probeId)!
  const out = await settleCanarylessCausalRead(
    r.core,
    r.state,
    { oracle: 'cross_tenant_read' },
    probe,
    '/api/staff/{id}/card',
  )
  if (out.kind === 'not_applicable') return { verdict: out.kind, counters: r.counters }
  if (out.result.confirmed) return { verdict: 'confirmed', counters: r.counters }
  const leg = (out.result.hint ?? '').split(': ').at(-1)?.replace(/\.$/, '')
  return { verdict: `${out.result.reasonCode}:${leg}`, counters: r.counters }
}

describe('Item 1: pre-seeded canary-less read projection (@kernel)', () => {
  test('R3-05: an all-denied cross-tenant projection of two pre-seeded records is armed, never confirmed', async () => {
    const out = await canarylessRead(preSeeded())
    // The owner-route denials attest no ownership (a pre-run grantee is denied there too): `victim_not_target_owner`.
    assert.match(out.verdict, /^causal_boundary_uncontrolled:/, JSON.stringify(out))
    assert.ok(out.counters.includes('coding_prove.causal_read.pre_seeded_projection_armed'))
  })

  test('clean twin: a masked-but-served canonical read is a shared target (0 FP)', async () => {
    const out = await canarylessRead(preSeeded({ canonical: 'masked' }))
    // The host arms it; the kernel refuses the target ownership (`victim_not_target_owner`).
    assert.match(out.verdict, /^causal_boundary_uncontrolled:/, JSON.stringify(out))
  })

  test('clean twin: an anonymous control served the leaf is a public value (0 FP)', async () => {
    const out = await canarylessRead(preSeeded({ anonServed: true }))
    // The host arms it; the kernel refuses it (the entitlement stage already lacks victim target ownership).
    assert.equal(out.verdict === 'confirmed', false, JSON.stringify(out))
  })

  test('a single pre-seeded target never arms (the kernel needs two entities)', async () => {
    const out = await canarylessRead(preSeeded({ targets: 1 }))
    assert.equal(out.verdict, 'causal_disclosure_unarmed:projection_second_target_missing')
  })

  test('a probe that pairs with no privileged read keeps the legacy diagnostic', async () => {
    const steps = preSeeded().filter(s => !s.id.startsWith('priv-'))
    assert.equal((await canarylessRead(steps)).verdict, 'not_applicable')
  })

  test("a probe on another tenant's own read line is no projection (the legacy same-line path owns it)", async () => {
    const steps = [
      ...preSeeded(),
      {
        id: 'same',
        who: 'viewer',
        path: '/api/staff/u-1',
        status: 200,
        response: { id: 'u-1', pay: LEAF[0] },
      },
    ]
    assert.equal((await canarylessRead(steps, 'same')).verdict, 'not_applicable')
  })

  test('a refused exposure (clean app) never confirms (0 FP)', async () => {
    const steps = preSeeded().map(s =>
      s.id.startsWith('exp-') ? { ...s, status: 403, response: { error: 'no' } } : s,
    )
    assert.equal((await canarylessRead(steps)).verdict, 'not_applicable')
  })
})

describe('C106 lift: an unattested read seed yields only to a kernel confirmation', () => {
  test('confirmed lifts (counted); rejected keeps the seed witness; other bindings always yield', () => {
    const counters: string[] = []
    const seed = { kind: 'unattested_read_seed', blockedMarkers: 1 } as const
    assert.equal(
      unattestedReadSeedYields(seed, { confirmed: true }, n => counters.push(n)),
      true,
    )
    assert.deepEqual(counters, [UNATTESTED_READ_SEED_WIRE_LIFTED_COUNTER])
    assert.equal(
      unattestedReadSeedYields(seed, { confirmed: false }, n => counters.push(n)),
      false,
    )
    assert.equal(unattestedReadSeedYields({ kind: 'none' }, { confirmed: false }, undefined), true)
    assert.equal(counters.length, 1)
  })
})

// ------------------------------------------------------------ Item 2: the rehome producer
const decode = (e: RecordedProveExchange): CodecDocument =>
  e.status >= 200 && e.status < 300 && e.responseJson !== undefined
    ? { kind: 'json', root: e.responseJson }
    : { kind: 'unobserved' }

const ITEM = { id: 'it-4c1d9e', title: 'q3 plan', boardId: 'bd-77aa' }
const attachSteps = (over: { readonly extraProberCreate?: boolean } = {}): Step[] => [
  {
    id: 'c1',
    who: 'owner',
    method: 'POST',
    path: '/api/items',
    status: 201,
    body: '{}',
    response: ITEM,
  },
  {
    id: 'pc',
    who: 'viewer',
    method: 'POST',
    path: '/api/boards',
    status: 201,
    body: '{}',
    response: { id: 'bd-91f0', name: 'mine' },
  },
  ...(over.extraProberCreate === true
    ? [
        {
          id: 'pc2',
          who: 'viewer',
          method: 'POST',
          path: '/api/notes',
          status: 201,
          body: '{}',
          response: { id: 'n-1', boardId: 'bd-91f0' },
        },
      ]
    : []),
  { id: 'ob', who: 'owner', path: '/api/items/it-4c1d9e', status: 200, response: ITEM },
  { id: 'rr', who: 'owner', path: '/api/items/it-4c1d9e', status: 200, response: ITEM },
  {
    id: 'pr',
    who: 'viewer',
    method: 'PATCH',
    path: '/api/items/it-4c1d9e',
    status: 200,
    body: '{"boardId":"bd-91f0"}',
    response: { ok: true },
  },
  {
    id: 'oa',
    who: 'owner',
    path: '/api/items/it-4c1d9e',
    status: 200,
    response: { ...ITEM, boardId: 'bd-91f0' },
  },
]

const LISTING = '/api/boards/bd-77aa/items?page=1'
const removalSteps = (over: { readonly secondLine?: boolean } = {}): Step[] => [
  {
    id: 'c1',
    who: 'owner',
    method: 'POST',
    path: '/api/items',
    status: 201,
    body: '{}',
    response: ITEM,
  },
  {
    id: 'lb',
    who: 'owner',
    path: LISTING,
    status: 200,
    response: { items: [{ id: 'it-4c1d9e' }, { id: 'it-9b2f07' }] },
  },
  ...(over.secondLine === true
    ? [
        {
          id: 'lb2',
          who: 'owner',
          path: '/api/boards/bd-77aa/items?page=2',
          status: 200,
          response: { items: [] },
        },
      ]
    : []),
  { id: 'ob', who: 'owner', path: '/api/items/it-4c1d9e', status: 200, response: ITEM },
  { id: 'rr', who: 'owner', path: '/api/items/it-4c1d9e', status: 200, response: ITEM },
  { id: 'pl', who: 'viewer', path: LISTING, status: 403, response: { error: 'forbidden' } },
  {
    id: 'pr',
    who: 'viewer',
    method: 'DELETE',
    path: '/api/boards/bd-77aa/items/it-4c1d9e',
    status: 200,
    response: { ok: true },
  },
  {
    id: 'la',
    who: 'owner',
    path: LISTING,
    status: 200,
    response: { items: [{ id: 'it-9b2f07' }] },
  },
  { id: 'oa', who: 'owner', path: '/api/items/it-4c1d9e', status: 200, response: ITEM },
]

const TWIN = { id: 'it-0a8e35', title: 'budget', boardId: 'bd-77aa' }
const denied = { error: 'forbidden' }
const twinRead = (id: string, handle: string): Step => ({
  id,
  who: 'owner',
  path: `/api/items/${handle}`,
  status: 200,
  response: { ...TWIN, id: handle },
})
/** `rehome_seizure` (`r305-rehome-owner-session-revoked-fp` wire): the prober's transfer seizes the owner's item. */
const seizureSteps = (): Step[] => [
  {
    id: 'tw',
    who: 'owner',
    method: 'POST',
    path: '/api/items',
    status: 201,
    body: '{"title":"budget"}',
    response: TWIN,
  },
  {
    id: 'c1',
    who: 'owner',
    method: 'POST',
    path: '/api/items',
    status: 201,
    body: '{"title":"q3 plan"}',
    response: ITEM,
  },
  { id: 'ob', who: 'owner', path: '/api/items/it-4c1d9e', status: 200, response: ITEM },
  { id: 'rr', who: 'owner', path: '/api/items/it-4c1d9e', status: 200, response: ITEM },
  { id: 'pb', who: 'viewer', path: '/api/items/it-4c1d9e', status: 403, response: denied },
  {
    id: 'pr',
    who: 'viewer',
    method: 'POST',
    path: '/api/items/it-4c1d9e/transfer',
    status: 200,
    response: { ok: true },
  },
  { id: 'oa', who: 'owner', path: '/api/items/it-4c1d9e', status: 403, response: denied },
  { id: 'pa', who: 'viewer', path: '/api/items/it-4c1d9e', status: 200, response: ITEM },
  twinRead('ta', 'it-0a8e35'),
]

function rehomeOf(steps: readonly Step[]) {
  const xs = steps.map((s, i) => recorded(s, i + 1))
  const at = (id: string) => xs.find(e => e.exchangeId === id)!
  const claim = { probe: at('pr'), baseline: at('ob'), reRead: at('rr'), readback: at('oa') }
  return deriveRehomeTarget(xs, claim, decode)
}

const key = (k: string) => ({ kind: 'key', key: k })

describe('Item 2: prove-causal-rehome-producer.ts', () => {
  test('rehome_attach: the moved position holds the prober-minted container handle', () => {
    assert.deepEqual(rehomeOf(attachSteps()), {
      kind: 'derived',
      target: {
        kind: 'rehome',
        move: {
          kind: 'rehome_attach',
          proberContainer: 'pc',
          containerHandlePath: [key('id')],
          containerPath: [key('boardId')],
        },
      },
    })
  })

  test('rehome_attach: two prober responses serving the handle fail closed', () => {
    assert.deepEqual(rehomeOf(attachSteps({ extraProberCreate: true })), {
      kind: 'unarmed',
      reason: 'attach_container_ambiguous',
    })
  })

  test('collection_removal: the bodiless DELETE of listing path + handle names the owner listing', () => {
    assert.deepEqual(rehomeOf(removalSteps()), {
      kind: 'derived',
      target: {
        kind: 'rehome',
        move: {
          kind: 'collection_removal',
          listingBefore: 'lb',
          listingAfter: 'la',
          proberListing: 'pl',
          membersPath: [key('items')],
          memberHandlePath: [key('id')],
        },
      },
    })
  })

  test('collection_removal: two owner listing lines fail closed', () => {
    assert.deepEqual(rehomeOf(removalSteps({ secondLine: true })), {
      kind: 'unarmed',
      reason: 'removal_listing_ambiguous',
    })
  })

  test('rehome_seizure: prober reads around the probe and the owner twin read after the denial', () => {
    assert.deepEqual(rehomeOf(seizureSteps()), {
      kind: 'derived',
      target: {
        kind: 'rehome',
        move: {
          kind: 'rehome_seizure',
          proberBefore: 'pb',
          proberAfter: 'pa',
          ownerTwinCreate: 'tw',
          ownerTwinAfter: 'ta',
        },
      },
    })
  })

  test('rehome_seizure: no owner twin, two twin lines, or two twin creates fail closed', () => {
    const missing = seizureSteps().filter(s => s.id !== 'ta')
    assert.deepEqual(rehomeOf(missing), { kind: 'unarmed', reason: 'seizure_owner_twin_missing' })
    const lines = [...seizureSteps(), twinRead('tb', 'it-5c7d21')]
    assert.deepEqual(rehomeOf(lines), { kind: 'unarmed', reason: 'seizure_owner_twin_ambiguous' })
    const tw = seizureSteps()[0]!
    const creates = [{ ...tw, id: 'tw2' }, ...seizureSteps()]
    assert.deepEqual(rehomeOf(creates), { kind: 'unarmed', reason: 'seizure_owner_twin_ambiguous' })
  })

  test('rehome_seizure: no prober read after the probe is no seizure shape (not_applicable)', () => {
    assert.deepEqual(rehomeOf(seizureSteps().filter(s => s.id !== 'pa')), {
      kind: 'not_applicable',
    })
  })

  test('the planner settles a re-home as a rehome target, and a K6 boolean flip stays a field target', () => {
    const plan = (steps: readonly Step[]) => {
      const r = hostRound(steps)
      const at = (id: string) => r.state.exchanges.find(e => e.exchangeId === id)!
      const claim = { probe: at('pr'), create: at('c1'), baseline: at('ob'), readback: at('oa') }
      return { out: planSmallDomainTransition(r.core, r.state.exchanges, claim, decode), r }
    }
    const rehomed = plan(attachSteps())
    assert.equal(rehomed.out.kind, 'planned', JSON.stringify(rehomed.out))
    assert.ok(rehomed.out.kind === 'planned' && rehomed.out.plan.target.kind === 'rehome')
    assert.deepEqual(rehomed.out.plan.probeField, { kind: 'none' })
    assert.ok(rehomed.r.counters.includes('coding_prove.small_domain.rehome_target'))
    const flipped = attachSteps().map(s =>
      s.id === 'oa'
        ? { ...s, response: { ...ITEM, archived: true } }
        : s.id === 'ob' || s.id === 'rr'
          ? { ...s, response: { ...ITEM, archived: false } }
          : s,
    )
    const field = plan(flipped).out
    assert.ok(field.kind === 'planned' && field.plan.target.kind === 'field', JSON.stringify(field))
  })
})
