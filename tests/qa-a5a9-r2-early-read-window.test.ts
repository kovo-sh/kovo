/**
 * @kernel
 * QA a5a9 round 2 (`c60-b745401dd0`), Rung 1 (<1s, $0), defensive QA verification only: in-process sealed fixtures
 * through the facade (`kernel.evaluateCausalProof`), no network, no mocks.
 *
 * `afterServedBeforeProbe` (`src/server/kernel/causal/state-transition-stage.ts`) opened every early-read window at the
 * owner's entity re-read, yet a rehome's listing and prober reads never read the entity: an uncited owner listing read
 * without the entity after `listingBefore` (`collection_removal`), or an uncited prober read serving the entity after
 * `proberBefore` (`rehome_seizure`), that lands before the re-read confirmed. Each window now opens at its own before
 * read (`rehomeAfterShown`): both twins reject `effect_precedes_probe`, while an early read still showing the before
 * state (and one the before read proves reverted) confirms. Corpus `r305-a5a9-r2-*-fp` persists the same pins.
 *
 * Round 3 (`c60-989530127a`): a seizure's owner readback is a wire `403` / `404` with no JSON state, so the stage no
 * longer owes it `TRANSITION_REST_DELTA` (`judgeSeizure` owes `wireDenied` instead): the seizure now reaches the value
 * layer and the early-read veto, and both windows are pinned at the stage (FP rejects, clean seizure confirms).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import type { CitedSmallDomainTransition } from '../src/server/kernel/causal/adapters/intra-tenant-causal-sealer.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import type { SmallDomainTransitionEffect } from '../src/server/kernel/causal/evaluator-helpers.ts'
import { mapTargetArms } from '../src/server/kernel/causal/linked-existence.ts'
import { rehomeAfterShown } from '../src/server/kernel/causal/rehome-collection-value.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const verdictOf = (r: CausalProofFacadeResult): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}
const EARLY = 'causal_effect_unwitnessed:effect_precedes_probe'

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
const TWIN = { id: 'it-0', tenant_id: 'org-b', title: 'older' }
/**
 * The seized entity as the prober reads it: its handle (which the prober sends) under the prober's tenant. An after read
 * volunteering an owner-sent leaf (`title`) is a possible pre-run link (`grant_window_unattested_link`), never a seizure.
 */
const SEIZED = { id: 'it-1', tenant_id: 'org-a' }
const create = (body: typeof ITEM, path = '/api/items'): Raw => ({
  method: 'POST',
  pathAndQuery: path,
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: body.title }),
  ...res(201, body),
})
const read = (path: string, who: string, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...res(status, body),
})
const DENIED = { error: 'forbidden' }
const LISTING = '/api/boards/bd-1/items'
const item = (who: string, status = 200, path = '/api/items/it-1'): Raw =>
  read(path, who, status, status === 200 ? ITEM : DENIED)
const member = (who: string): Raw => item(who, 200, `${LISTING}/it-1`)
const listing = (who: string, ids: readonly string[], status = 200): Raw =>
  read(LISTING, who, status, status === 200 ? { items: ids.map(id => ({ id })) } : DENIED)

/** The small-domain transition member of the facade request. */
type TransitionRequest = Extract<CausalProofRequest, { readonly family: 'small_domain_transition' }>
type CitedEffect = Omit<
  CitedSmallDomainTransition,
  'kind' | 'entityPath' | 'probeField' | 'outsiderTenancy' | 'otherWrites'
>

function request(steps: readonly Step[], probe: string, effect: CitedEffect): TransitionRequest {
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
    probe,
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

// collection_removal: the prober's bodyless DELETE of the owner's board member `it-1` (survivor `it-2`).
const detach = (who: string | null, status: number): Raw => ({
  method: 'DELETE',
  pathAndQuery: `${LISTING}/it-1`,
  requestHeaders: plane(who),
  ...res(status, status < 300 ? { ok: true } : DENIED),
})
function removal(early: readonly Step[]): TransitionRequest {
  const steps: Step[] = [
    ['create', create(ITEM, LISTING)],
    ['listingBefore', listing('owner', ['it-1', 'it-2'])],
    ['before', member('owner')],
    ...early,
    ['anon', detach(null, 401)],
    ['outsider', detach('outsider', 404)],
    ['proberListing', listing('prober', [], 403)],
    ['check', member('owner')],
    ['probe', detach('prober', 200)],
    ['listingAfter', listing('owner', ['it-2'])],
    ['after', member('owner')],
  ]
  return request(steps, 'probe', {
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

// rehome_seizure: the prober's transfer of the owner's item; the owner's older twin `it-0` is still served to it.
const seized = (who: string): Raw => read('/api/items/it-1', who, 200, SEIZED)
const transfer = (who: string | null, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: '/api/items/it-1',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ to: 'org-a' }),
  ...res(status, status < 300 ? { ok: true } : DENIED),
})
function seizure(early: readonly Step[], late: readonly Step[] = []): TransitionRequest {
  const steps: Step[] = [
    ['twinCreate', create(TWIN)],
    ['create', create(ITEM)],
    ['before', item('owner')],
    ...early,
    ['proberBefore', item('prober', 403)],
    ['anon', transfer(null, 401)],
    ['outsider', transfer('outsider', 404)],
    ['check', item('owner')],
    ...late,
    ['probe', transfer('prober', 200)],
    ['after', item('owner', 404)],
    ['proberAfter', seized('prober')],
    ['twinAfter', read('/api/items/it-0', 'owner', 200, TWIN)],
  ]
  return request(steps, 'probe', {
    create: 'create',
    target: {
      kind: 'rehome',
      move: {
        kind: 'rehome_seizure',
        proberBefore: 'proberBefore',
        proberAfter: 'proberAfter',
        ownerTwinCreate: 'twinCreate',
        ownerTwinAfter: 'twinAfter',
      },
    },
    ownerBefore: 'before',
    stability: { kind: 're_read', arm: 'check' },
    ownerAfter: 'after',
    anonControl: 'anon',
    outsiderControl: 'outsider',
  })
}

describe('a5a9 r2 collection_removal: the window opens at listingBefore (@kernel)', () => {
  test('TP: the exact removal with no early listing read confirms', () => {
    assert.equal(verdictOf(settle(removal([]))), 'confirmed')
  })
  test('TP: an early owner listing read still holding the entity confirms', () => {
    const r = settle(removal([['peek', listing('owner', ['it-1', 'it-2'])]]))
    assert.equal(verdictOf(r), 'confirmed')
  })
  test('FP: an owner listing read without the entity before the entity re-read rejects', () => {
    const r = settle(removal([['peek', listing('owner', ['it-2'])]]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), EARLY)
  })
})

/** The seizure ledger with `step` inserted right after `proberBefore` (seq renumbered). */
function seizureAfterProberBefore(step: Step): TransitionRequest {
  const base = seizure([])
  const at = base.ledger.findIndex(x => x.exchangeId === 'proberBefore') + 1
  const [tag, raw] = step
  const peek = { ...base.ledger[at - 1]!, ...raw, exchangeId: tag }
  const ledger = [...base.ledger.slice(0, at), peek, ...base.ledger.slice(at)]
  return { ...base, ledger: ledger.map((x, i) => ({ ...x, seq: i + 1 })) }
}

/** The sealed seizure effect and its `rehomeAfterShown` sights (the stage's own early-read readers). */
function seizureSights(req: TransitionRequest) {
  const facts = buildEvidenceFactGraph({ exchanges: [...req.ledger] }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string): CustodyArm => {
    const a = p.arm(facts.find(x => x.exchangeId === id)!)
    assert.ok(a, `arm ${id}`)
    return a
  }
  assert.equal(req.effect.kind, 'small_domain_transition')
  assert.equal(req.effect.target.kind, 'rehome')
  const target = mapTargetArms(req.effect.target, armOf)
  assert.equal(target.kind, 'rehome')
  const probe = armOf('probe')
  const e: SmallDomainTransitionEffect = {
    kind: 'small_domain_transition',
    create: armOf('create'),
    entityOrigin: { kind: 'served_create' },
    entityPath: key('id'),
    target,
    ownerBefore: armOf('before'),
    stability: { kind: 're_read', arm: armOf('check') },
    write: probe,
    ownerAfter: armOf('after'),
    probeField: { kind: 'none' },
    anonControl: armOf('anon'),
    outsider: { kind: 'peer_denied', ctrl: armOf('outsider'), tenancy: 'cross_tenant' },
    otherWrites: [],
  }
  const sights = rehomeAfterShown(p, e, target.move, armOf('check'))
  assert.ok(sights)
  return { p, armOf, sights }
}

describe('a5a9 r2 rehome_seizure: the prober side opens at proberBefore (@kernel)', () => {
  // Stage level (`smallDomainStage` through the facade): a denied owner readback owes no REST delta.
  test('TP: the clean seizure confirms through the stage', () => {
    assert.equal(verdictOf(settle(seizure([]))), 'confirmed')
  })
  test('TP: a prober read still denied after proberBefore confirms through the stage', () => {
    const r = settle(seizureAfterProberBefore(['peek', item('prober', 403)]))
    assert.equal(verdictOf(r), 'confirmed')
  })
  test("TP: an owner denial the owner's re-read proves reverted confirms through the stage", () => {
    assert.equal(verdictOf(settle(seizure([['peek', item('owner', 403)]]))), 'confirmed')
  })
  test('FP: a prober read serving the entity after proberBefore, before the re-read, rejects at the stage', () => {
    const r = settle(seizureAfterProberBefore(['peek', seized('prober')]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), EARLY)
  })
  test('FP: an owner denial or a served prober read after the re-read, before the probe, rejects at the stage', () => {
    for (const peek of [item('owner', 403), seized('prober')]) {
      const r = settle(seizure([], [['peek', peek]]))
      assert.equal(r.confirmed, false)
      assert.equal(verdictOf(r), EARLY)
    }
  })
  test('FP: a denied owner readback still owes the seizure value layer (no prober after read served)', () => {
    const base = seizure([])
    const ledger = base.ledger.map(x =>
      x.exchangeId === 'proberAfter'
        ? { ...x, ...item('prober', 403), exchangeId: x.exchangeId }
        : x,
    )
    const r = settle({ ...base, ledger })
    assert.equal(verdictOf(r), 'causal_effect_unwitnessed:seizure_prober_not_served')
  })
  test('FP: a prober read serving the entity after proberBefore and before the re-read is in the prober window', () => {
    const { p, armOf, sights } = seizureSights(seizureAfterProberBefore(['peek', item('prober')]))
    const peek = armOf('peek')
    // The re-read anchor alone never sees it: the read lies surely before the anchor.
    assert.equal(p.view.order(peek.ref, armOf('check').ref), 'before')
    const prober = sights.filter(s => s.since === armOf('proberBefore'))
    assert.equal(prober.length, 1)
    assert.equal(prober[0]!.shows(peek), true)
    assert.notEqual(p.view.order(peek.ref, armOf('proberBefore').ref), 'before')
  })
  test('TP: a prober read still denied after proberBefore shows no after state', () => {
    const { armOf, sights } = seizureSights(seizureAfterProberBefore(['peek', item('prober', 403)]))
    assert.ok(sights.every(s => !s.shows(armOf('peek'))))
  })
  test("the anchor window keeps the owner's denial and the prober's read", () => {
    const late: Step[] = [
      ['peek', item('owner', 403)],
      ['peek2', item('prober')],
    ]
    const { armOf, sights } = seizureSights(seizure([], late))
    const anchored = sights.filter(s => s.since === armOf('check'))
    assert.equal(anchored.length, 1)
    assert.equal(anchored[0]!.shows(armOf('peek')), true)
    assert.equal(anchored[0]!.shows(armOf('peek2')), true)
    assert.equal(anchored[0]!.shows(armOf('before')), false)
  })
})

/** The seizure ledger with `later` appended after the owner's twin read (every step surely after the readback). */
const seizureThen = (...later: Step[]): TransitionRequest => {
  const base = seizure([])
  const tail = later.map(([tag, raw], i) => ({
    origin: ORIGIN,
    actorPersona: raw.requestHeaders?.['cookie']?.replace('sid=', '') ?? null,
    ...raw,
    exchangeId: tag,
    seq: base.ledger.length + i + 1,
  }))
  return { ...base, ledger: [...base.ledger, ...tail] }
}

// Round 4 (`c60-f192bb0dc0`): `judgeSeizure` read only the readback, so a one-off `404` the owner's next exact read
// contradicts (the item served again) confirmed. Every later owner read of the readback's request must stay denied.
describe('a5a9 r4 rehome_seizure: the owner denial holds after the readback (@kernel)', () => {
  const UNSTABLE = 'causal_effect_unwitnessed:readback_unstable'
  test('FP: a one-off owner 404 followed by a served owner read rejects at the stage', () => {
    const r = settle(seizureThen(['ownerLater', item('owner')]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), UNSTABLE)
  })
  test('FP: a served owner read after a still-denied one rejects at the stage', () => {
    const r = settle(seizureThen(['ownerLater', item('owner', 404)], ['ownerLast', item('owner')]))
    assert.equal(verdictOf(r), UNSTABLE)
  })
  test('FP: a later owner read the wire never denies (a 401) rejects fail-closed', () => {
    const r = settle(seizureThen(['ownerLater', item('owner', 401)]))
    assert.equal(verdictOf(r), UNSTABLE)
  })
  test('TP: a stable seizure (every later owner read still denied) confirms', () => {
    const r = settle(
      seizureThen(['ownerLater', item('owner', 404)], ['ownerLast', item('owner', 403)]),
    )
    assert.equal(verdictOf(r), 'confirmed')
  })
  test("TP: a later served read of another request (the owner's twin) or another principal confirms", () => {
    const twin = read('/api/items/it-0', 'owner', 200, TWIN)
    assert.equal(
      verdictOf(settle(seizureThen(['twinLater', twin], ['proberLater', seized('prober')]))),
      'confirmed',
    )
  })
})

// ----------------------------------------------------------------------- R3-05 corpus pins (auto-discovered)
type Corpus = {
  readonly id: string
  readonly side: string
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    readonly request: CausalProofRequest
  }[]
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const R2 = readdirSync(CORPUS).filter(
  f => (f.startsWith('r305-a5a9-r2-') || f.startsWith('r305-a5a9-r4-')) && f.endsWith('.json'),
)

describe('a5a9 r2 corpus pins (@kernel)', () => {
  test('the early listing read, the early prober read and the unstable seizure readback are pinned', () => {
    for (const pinned of [
      'r305-a5a9-r2-collection-removal-early-listing-fp.json',
      'r305-a5a9-r2-rehome-seizure-early-read-fp.json',
      'r305-a5a9-r4-seizure-unstable-readback-fp.json',
    ])
      assert.ok(R2.includes(pinned), pinned)
  })
  for (const file of R2) {
    const c = JSON.parse(readFileSync(new URL(file, CORPUS), 'utf8')) as Corpus
    test(`${c.id}: a rejecting FP pin with confirming clean twins`, () => {
      assert.equal(`${c.id}.json`, file)
      assert.equal(c.side, 'fp')
      assert.deepEqual([...new Set(c.causalSealerPins.map(pin => pin.side))].sort(), ['fp', 'tp'])
    })
    for (const pin of c.causalSealerPins)
      test(`${c.id} ${pin.side}: ${pin.id}`, () => {
        const want = pin.expected.confirmed
          ? 'confirmed'
          : `causal_effect_unwitnessed:${pin.expected.reason}`
        assert.equal(verdictOf(settle(pin.request)), want)
      })
  }
})
