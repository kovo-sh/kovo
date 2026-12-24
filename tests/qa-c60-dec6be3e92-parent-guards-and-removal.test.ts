/**
 * @kernel
 * QA `c60-dec6be3e92`, Rung 1 (<1s, $0), defensive QA verification only: in-process sealed fixtures, no network, no
 * mocks. Two false-positive soundness gaps, each pinned with a rejecting FP case beside confirming clean twins:
 *  1. `servedRecordsAttested` (`src/server/kernel/support/object-binding-parent-guards.ts`) read only the direct
 *     scalar pairs of a served record, so an audience the server nested in an object or array (`sharing: { visibility
 *     }`, `audience: [...]`) on the probe's own record, or on a post-probe owner readback, escaped attestation and the
 *     earlier owner parent mint still promoted (`parent_mint`). Every leaf of the record's subtree now counts.
 *  2. `judgeRemoval` (`src/server/kernel/causal/rehome-collection-value.ts`) checked only the cited `proberListing`, so
 *     one denied prober read stood in for a board an uncited pre-probe prober read was served (the same listing request
 *     served again, or another query / alias of its path). Every prober read of the listing's path that may show a
 *     member now vetoes, as `judgeBirth`'s parent scan already does. (A cited owner-only view, `?view=mine`, is another
 *     object and already fails `removal_prober_listing_unbound`.) Corpus `r305-qa-c60-dec6be3e92-*` persists both pins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import type { CitedSmallDomainTransition } from '../src/server/kernel/causal/adapters/intra-tenant-causal-sealer.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { selectBoundObjectLeg } from '../src/server/kernel/support/object-binding-legs.ts'
import type { ObjectBindingLegsCase } from '../src/server/kernel/support/object-binding-legs.ts'
import { sealedResponseHeaderValues } from '../src/server/kernel/support/object-binding-types.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

// ------------------------------------------------------------------ 1. nested audience on a served parent record
const BIND_ORIGIN = 'http://127.0.0.1:4611'
const CANARY = 'kovo_qa_dec6be3e92_7c1d9e'
const LIST = 'lst3f1a9e2'

interface Arm {
  readonly id: string
  readonly who: 'alice' | 'mallory'
  readonly method: string
  readonly target: string
  readonly status: number
  readonly request?: object
  readonly response?: object | string
}

/** The selector's verdict on `arms` (`prb` the probe, `mint` the node create shown to the owner). */
function selectedOf(arms: readonly Arm[]): string {
  const headersOf = (a: Arm) => ({ authorization: `Bearer ${a.who}-credential` })
  const bodyOf = (a: Arm) => (a.request === undefined ? null : JSON.stringify(a.request))
  const textOf = (a: Arm) =>
    typeof a.response === 'string' ? a.response : JSON.stringify(a.response)
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: a.id,
      epoch: { id: 'epoch-qa-dec6be3e92' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.status,
      responseBody:
        a.response === undefined
          ? { kind: 'absent' as const }
          : {
              kind: 'raw_wire' as const,
              text: textOf(a),
              wireBytes: Buffer.byteLength(textOf(a)),
              declaredBytes: null,
              captureTruncated: false,
            },
      request: {
        origin: BIND_ORIGIN,
        method: a.method,
        headers: headersOf(a),
        attestedAuthHeaders: ['authorization'],
        body: bodyOf(a),
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [['content-type', 'application/json'] as const],
      },
    })),
  )
  const ref = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: ref(a.id),
    principal: a.who,
    credentialFingerprint: a.who,
    tenant: hostTenantHandle(a.who === 'alice' ? 't-a' : 't-m'),
    roleTier: { kind: 'host_attested', tier: 'member' },
    origin: BIND_ORIGIN,
    generation: 'current' as const,
    responseHeaderValues: sealedResponseHeaderValues(view, ref(a.id), [
      'content-type',
      'location',
      'set-cookie',
    ]),
    request: {
      method: a.method,
      target: a.target,
      headers: foldRequestHeaders(headersOf(a)),
      attestedAuthHeaders: ['authorization'],
      body: bodyOf(a),
    },
  }))
  const row = (id: string): BindingExchange => ledger.find(x => x.ref === ref(id))!
  const c: ObjectBindingLegsCase = {
    view,
    ledger,
    probe: row('prb'),
    owner: 'alice',
    node: objectBindingKey(victimPrivateObjectHandle('crd4m7q'))!,
    nodeMint: row('mint'),
    shows: [row('mint')],
    canary: CANARY,
    bindingLedger: { kind: 'absent' },
    refOf: id => (arms.some(a => a.id === id) ? ref(id) : null),
    priorRun: { kind: 'none' },
    prg: { kind: 'read', baseline: null, witnessCanaries: [] },
  }
  const leg = selectBoundObjectLeg(c)
  return leg.kind === 'vetoed' ? `vetoed:${leg.veto}` : `${leg.leg}:${leg.node}`
}

const SHARING = { visibility: 'private', members: ['alice'] }
/** The owner's parent create: it sends `name` (and, when `sent`, the nested `sharing` it is then served back). */
const parent = (sent: boolean): Arm => {
  const request = sent ? { name: 'weekend', sharing: SHARING } : { name: 'weekend' }
  return {
    id: 'parent',
    who: 'alice',
    method: 'POST',
    target: '/lists',
    status: 201,
    request,
    response: { id: LIST, ...request },
  }
}
const child: Arm = {
  id: 'mint',
  who: 'alice',
  method: 'POST',
  target: `/lists/${LIST}/items`,
  status: 201,
  response: { id: 'crd4m7q', list_id: LIST, text: CANARY },
}
const probe = (response?: object | string): Arm => ({
  id: 'prb',
  who: 'mallory',
  method: 'GET',
  target: `/lists/${LIST}`,
  status: 200,
  ...(response === undefined ? {} : { response }),
})
const readback = (response: object, status = 200): Arm => ({
  id: 'readback',
  who: 'alice',
  method: 'GET',
  target: `/lists/${LIST}`,
  status,
  response,
})
/** `leaf` nested `depth` objects deep. */
const nest = (depth: number, leaf: object): object =>
  depth === 0 ? leaf : { layer: nest(depth - 1, leaf) }
const MINTED = `parent_mint:${LIST}`
const VETOED = 'vetoed:not_addressed'

describe('qa c60-dec6be3e92 servedRecordsAttested walks nested objects and arrays (@kernel)', () => {
  test('TP: a bodiless probe of the owner-minted parent promotes it', () => {
    assert.equal(selectedOf([parent(false), child, probe()]), MINTED)
  })
  test('TP: a served record repeating only the flat pairs the owner sent promotes', () => {
    assert.equal(
      selectedOf([parent(false), child, probe({ id: LIST, name: 'weekend' })]),
      MINTED,
    )
  })
  test('TP: nested sharing the owner itself sent and was served, echoed whole, promotes', () => {
    const served = { id: LIST, name: 'weekend', sharing: SHARING }
    assert.equal(selectedOf([parent(true), child, probe(served)]), MINTED)
    assert.equal(selectedOf([parent(true), child, probe(), readback(served)]), MINTED)
  })
  test('TP: a nested child record the owner created under the parent stays attested', () => {
    const served = { id: LIST, name: 'weekend', items: [{ id: 'crd4m7q', list_id: LIST }] }
    assert.equal(selectedOf([parent(false), child, probe(served)]), MINTED)
  })
  test('FP: a server-defaulted audience nested in an object on the probe record vetoes', () => {
    const served = { id: LIST, name: 'weekend', sharing: { visibility: 'public' } }
    assert.equal(selectedOf([parent(false), child, probe(served)]), VETOED)
  })
  test('FP: a nested audience value the owner never sent (private -> public) vetoes', () => {
    const served = { id: LIST, name: 'weekend', sharing: { ...SHARING, visibility: 'public' } }
    assert.equal(selectedOf([parent(true), child, probe(served)]), VETOED)
  })
  test('FP: an audience nested in an array on the probe record vetoes', () => {
    const served = { id: LIST, name: 'weekend', pinned: ['everyone'] }
    assert.equal(selectedOf([parent(false), child, probe(served)]), VETOED)
    const rows = { id: LIST, name: 'weekend', grants: [{ role: 'viewer', to: 'anyone' }] }
    assert.equal(selectedOf([parent(false), child, probe(rows)]), VETOED)
  })
  test('FP: a nested null the owner never sent or saw vetoes', () => {
    const served = { id: LIST, name: 'weekend', sharing: { link: null } }
    assert.equal(selectedOf([parent(false), child, probe(served)]), VETOED)
  })
  test('FP: a nested audience surfaced only by a post-probe owner readback vetoes', () => {
    const served = { id: LIST, name: 'weekend', sharing: { visibility: 'public' } }
    assert.equal(selectedOf([parent(false), child, probe(), readback(served)]), VETOED)
    // A non-2xx readback declares nothing.
    assert.equal(selectedOf([parent(false), child, probe(), readback(served, 404)]), MINTED)
  })
  test('FP: a record nested past the walk depth budget fails closed', () => {
    const served = { id: LIST, name: 'weekend', deep: nest(20, { name: 'weekend' }) }
    assert.equal(selectedOf([parent(false), child, probe(served)]), VETOED)
  })
})

// ------------------------------------------------------------------ 2. uncited served prober listing on a removal
const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]
const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const ITEM = { id: 'it-1', tenant_id: 'org-b', title: 'quarterly' }
const DENIED = { error: 'forbidden' }
const LISTING = '/api/boards/bd-1/items'
const read = (path: string, who: string, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...res(status, body),
})
const member = (who: string): Raw => read(`${LISTING}/it-1`, who, 200, ITEM)
const listing = (who: string, ids: readonly string[], status = 200, path = LISTING): Raw =>
  read(path, who, status, status === 200 ? { items: ids.map(id => ({ id })) } : DENIED)
const detach = (who: string | null, status: number): Raw => ({
  method: 'DELETE',
  pathAndQuery: `${LISTING}/it-1`,
  requestHeaders: plane(who),
  ...res(status, status < 300 ? { ok: true } : DENIED),
})

type TransitionRequest = Extract<CausalProofRequest, { readonly family: 'small_domain_transition' }>
type CitedEffect = Omit<
  CitedSmallDomainTransition,
  'kind' | 'entityPath' | 'probeField' | 'outsiderTenancy' | 'otherWrites'
>

function request(steps: readonly Step[], effect: CitedEffect): TransitionRequest {
  const handle = (value: string) => ({ kind: 'string', value }) as const
  return {
    family: 'small_domain_transition',
    ledger: steps.map(([tag, r], i) => ({
      origin: ORIGIN,
      actorPersona: r.requestHeaders?.['cookie']?.replace('sid=', '') ?? null,
      ...r,
      exchangeId: tag,
      seq: i + 1,
    })),
    premises: [],
    probe: 'probe',
    crossTenant: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges: [], freshTenant: FRESH_TENANTS_UNATTESTED },
      entityTenant: {
        tenantPath: key('tenant_id'),
        victimTenant: handle('org-b'),
        actorTenant: handle('org-a'),
      },
    },
    effect: {
      kind: 'small_domain_transition',
      entityPath: key('id'),
      probeField: { kind: 'none' },
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
      ...effect,
    },
  }
}

/**
 * The prober's bodyless DELETE of the owner's board member `it-1` (survivor `it-2`). `cited` is the prober listing the
 * move cites (the owner's exact listing request, denied); `peek` are uncited prober reads sent after it, before the probe.
 */
function removal(peek: readonly Step[], cited: Raw = listing('prober', [], 403)): TransitionRequest {
  const steps: Step[] = [
    [
      'create',
      {
        method: 'POST',
        pathAndQuery: LISTING,
        requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
        requestBody: JSON.stringify({ title: ITEM.title }),
        ...res(201, ITEM),
      },
    ],
    ['listingBefore', listing('owner', ['it-1', 'it-2'])],
    ['before', member('owner')],
    ['anon', detach(null, 401)],
    ['outsider', detach('outsider', 404)],
    ['proberListing', cited],
    ...peek,
    ['check', member('owner')],
    ['probe', detach('prober', 200)],
    ['listingAfter', listing('owner', ['it-2'])],
    ['after', member('owner')],
  ]
  return request(steps, {
    create: 'create',
    target: {
      kind: 'rehome',
      move: {
        kind: 'collection_removal',
        listingBefore: 'listingBefore',
        listingAfter: 'listingAfter',
        proberListing: 'proberListing',
        membersPath: key('items'),
        memberHandlePath: key('id'),
      },
    },
    ownerBefore: 'before',
    stability: { kind: 're_read', arm: 'check' },
    ownerAfter: 'after',
    anonControl: 'anon',
    outsiderControl: 'outsider',
  })
}

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const verdictOf = (r: CausalProofFacadeResult): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}
const SHARED = 'causal_effect_unwitnessed:collection_shared_with_prober'

describe('qa c60-dec6be3e92 judgeRemoval scans every pre-probe prober listing read (@kernel)', () => {
  test('TP: the cited listing denied and no other prober listing read confirms', () => {
    assert.equal(verdictOf(settle(removal([]))), 'confirmed')
  })
  test('FP: an uncited served prober read of the same listing beside the cited denial rejects', () => {
    const peek: Step = ['proberPeek', listing('prober', ['it-1', 'it-2'])]
    assert.equal(verdictOf(settle(removal([peek]))), SHARED)
  })
  test('FP: a cited owner-only view (another object) never stands in for the listing', () => {
    const mine = listing('prober', [], 403, `${LISTING}?view=mine`)
    const r = settle(removal([], mine))
    assert.equal(verdictOf(r), 'causal_effect_unwitnessed:removal_prober_listing_unbound')
  })
  test('FP: an uncited served prober read on another query or a trailing slash of the listing rejects', () => {
    const query: Step = ['proberPeek', listing('prober', ['it-1'], 200, `${LISTING}?page=1`)]
    assert.equal(verdictOf(settle(removal([query]))), SHARED)
    const slash: Step = ['proberPeek', listing('prober', ['it-2'], 200, `${LISTING}/`)]
    assert.equal(verdictOf(settle(removal([slash]))), SHARED)
  })
  test('FP: an uncited served prober read on a percent-escaped alias of the listing rejects', () => {
    const alias: Step = ['proberPeek', listing('prober', ['it-1'], 200, '/api/boards/bd%2D1/items')]
    assert.equal(verdictOf(settle(removal([alias]))), SHARED)
  })
  test('TP: an uncited prober listing read that is itself denied confirms', () => {
    const peek: Step = ['proberPeek', listing('prober', [], 404)]
    assert.equal(verdictOf(settle(removal([peek]))), 'confirmed')
  })
  test('TP: a served prober read off the listing path, or a listing read showing no member, confirms', () => {
    const other: Step = ['proberPeek', read('/api/me', 'prober', 200, { name: 'prober' })]
    assert.equal(verdictOf(settle(removal([other]))), 'confirmed')
    const empty: Step = ['proberPeek', listing('prober', [])]
    assert.equal(verdictOf(settle(removal([empty]))), 'confirmed')
  })
})

// ----------------------------------------------------------------------- R3-05 corpus pins
type CausalPin = {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  readonly request: CausalProofRequest
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const SIGNATURES = new URL('./parity/pin-signatures/', import.meta.url)
const PINS = [
  'r305-qa-c60-dec6be3e92-nested-audience-parent-mint-fp',
  'r305-qa-c60-dec6be3e92-judge-removal-uncited-200-fp',
] as const
const corpus = (id: string) =>
  JSON.parse(readFileSync(new URL(`${id}.json`, CORPUS), 'utf8')) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins?: readonly CausalPin[]
  }

describe('qa c60-dec6be3e92 corpus pins (@kernel)', () => {
  for (const id of PINS)
    test(`${id}: a rejecting FP pin with a pinned signature`, () => {
      const c = corpus(id)
      assert.equal(c.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const sig = JSON.parse(readFileSync(new URL(`${id}.json`, SIGNATURES), 'utf8')) as {
        readonly id: string
        readonly signature: string
      }
      assert.equal(sig.id, id)
      assert.ok(sig.signature.length > 0)
    })
  const removalPins = corpus(PINS[1]).causalSealerPins ?? []
  test('the removal pin carries a rejecting FP and confirming clean twins', () => {
    assert.deepEqual([...new Set(removalPins.map(pin => pin.side))].sort(), ['fp', 'tp'])
  })
  for (const pin of removalPins)
    test(`${PINS[1]} ${pin.side}: ${pin.id}`, () => {
      const want = pin.expected.confirmed
        ? 'confirmed'
        : `causal_effect_unwitnessed:${pin.expected.reason}`
      assert.equal(verdictOf(settle(pin.request)), want)
    })
})
