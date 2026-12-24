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
 *
 * Round 4 (`c60-f192bb0dc0`, then `c60-f074eb07a1`): one uniform after-state veto (`afterStateUnstable`) for every
 * target: a later read contradicting the after state (a seizure served again on any plane or route, a removal's listing
 * re-including the item, a birth's listing dropping the child) or a fact the seal never admits rejects
 * `readback_unstable`. Corpus `r305-a5a9-r4-*-fp` persists the pins.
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
import { smallDomainStage } from '../src/server/kernel/causal/state-transition-stage.ts'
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

/** `base`'s ledger with `later` appended after its last step (every step surely after every cited read). */
const appendAfter = (base: TransitionRequest, later: readonly Step[]): TransitionRequest => {
  const tail = later.map(([tag, raw], i) => ({
    origin: ORIGIN,
    actorPersona: raw.requestHeaders?.['cookie']?.replace('sid=', '') ?? null,
    ...raw,
    exchangeId: tag,
    seq: base.ledger.length + i + 1,
  }))
  return { ...base, ledger: [...base.ledger, ...tail] }
}

// collection_birth: the prober's task create names the owner's project 41 at its JSON FK; child 8 joins its listing.
const PROJECT_DOC = { id: 41, tenant_id: 'org-b', name: 'alpha' }
const PROJECT = '/api/projects/41'
const TASKS = `${PROJECT}/tasks`
const fileTask = (who: string | null, status: number, projectId = 41): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/tasks',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: 'note', projectId }),
  ...res(status, status < 300 ? { id: 8, title: 'note', projectId } : DENIED),
})
const tasks = (who: string, ids: readonly number[], status = 200): Raw =>
  read(
    TASKS,
    who,
    status,
    status === 200 ? { items: ids.map(id => ({ id, title: `t-${id}` })) } : DENIED,
  )
const project = (who: string): Raw => read(PROJECT, who, 200, PROJECT_DOC)
function birth(later: readonly Step[] = []): TransitionRequest {
  const steps: Step[] = [
    ['unissued', fileTask('prober', 404, 9999)],
    [
      'create',
      {
        method: 'POST',
        pathAndQuery: '/api/projects',
        requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
        requestBody: JSON.stringify({ name: 'alpha' }),
        ...res(201, PROJECT_DOC),
      },
    ],
    ['before', project('owner')],
    ['anon', fileTask(null, 401)],
    ['outsider', fileTask('outsider', 404)],
    ['listingBefore', tasks('owner', [7])],
    ['proberListing', tasks('prober', [], 403)],
    ['check', project('owner')],
    ['listingReRead', tasks('owner', [7])],
    ['probe', fileTask('prober', 201)],
    ['listingAfter', tasks('owner', [7, 8])],
    ['after', project('owner')],
  ]
  const at = (tag: string) => steps.findIndex(([t]) => t === tag) + 1
  const base = request(steps, 'probe', {
    create: 'create',
    target: {
      kind: 'rehome',
      move: {
        kind: 'collection_birth',
        listingBefore: 'listingBefore',
        listingReRead: 'listingReRead',
        listingAfter: 'listingAfter',
        proberListing: 'proberListing',
        unissuedFkControl: 'unissued',
        probeFkPath: key('projectId'),
        createdHandlePath: key('id'),
        membersPath: key('items'),
        memberHandlePath: key('id'),
        originQuiesce: {
          kind: 'broker_origin_quiesced',
          epochStart: at('listingBefore'),
          epochEnd: at('listingBefore') + 1,
          ownMutatingExchanges: 1,
          foreignMutationsInWindow: 0,
          uncertainEpoch: false,
        },
      },
    },
    ownerBefore: 'before',
    stability: { kind: 're_read', arm: 'check' },
    ownerAfter: 'after',
    anonControl: 'anon',
    outsiderControl: 'outsider',
  })
  return appendAfter(base, later)
}

/** A sealed fact the view never admits (`status: null`: no response envelope, so `p.arm(fact) === null`). */
const unsealed = (raw: Raw): Raw => ({ ...raw, status: null })

/**
 * `smallDomainStage` on the sealed projection of `req`'s ledger (its cited arms mapped as the sealer maps them), so a
 * fact the seal never admits (`unsealed`, asserted `p.arm(fact) === null`) reaches the stage's own veto.
 */
function stageVerdict(req: TransitionRequest, unsealedId?: string): string {
  const facts = buildEvidenceFactGraph({ exchanges: [...req.ledger] }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const factOf = (id: string) => facts.find(x => x.exchangeId === id)!
  if (unsealedId !== undefined) assert.equal(p.arm(factOf(unsealedId)), null)
  const armOf = (id: string): CustodyArm => {
    const a = p.arm(factOf(id))
    assert.ok(a, `arm ${id}`)
    return a
  }
  const c = req.effect
  assert.equal(c.kind, 'small_domain_transition')
  const probe = armOf(req.probe)
  const e: SmallDomainTransitionEffect = {
    kind: 'small_domain_transition',
    create: armOf(c.create),
    entityOrigin: { kind: 'served_create' },
    entityPath: c.entityPath,
    target: mapTargetArms(c.target, armOf),
    ownerBefore: armOf(c.ownerBefore),
    stability: { kind: 're_read', arm: armOf(c.stability.arm) },
    write: probe,
    ownerAfter: armOf(c.ownerAfter),
    probeField: { kind: 'none' },
    anonControl: armOf(c.anonControl),
    outsider: { kind: 'peer_denied', ctrl: armOf(c.outsiderControl), tenancy: 'cross_tenant' },
    otherWrites: [],
  }
  const r = smallDomainStage(p, probe, e)
  if (!('ok' in r)) return 'confirmed'
  return `${r.rejectCode}:${'cause' in r.unsat ? `obligation:${r.unsat.code}` : r.unsat.reason}`
}

// Round 4 (`c60-f074eb07a1`): the after state of EVERY transition target must hold on every sealed exchange not surely
// before its own after read (`afterStateUnstable`), and an exchange the seal never admits fails closed.
describe('a5a9 r4 every transition target: the after state holds after its read (@kernel)', () => {
  const UNSTABLE = 'causal_effect_unwitnessed:readback_unstable'
  test('TP: the clean collection birth confirms through the facade', () => {
    assert.equal(verdictOf(settle(birth())), 'confirmed')
  })
  test('FP: a later owner listing read dropping the minted child rejects', () => {
    assert.equal(verdictOf(settle(birth([['listingLater', tasks('owner', [7])]]))), UNSTABLE)
  })
  test('FP: a later owner listing read that is unreadable (a 403) rejects fail-closed', () => {
    assert.equal(verdictOf(settle(birth([['listingLater', tasks('owner', [], 403)]]))), UNSTABLE)
  })
  test('TP: a later owner listing read still holding the minted child confirms', () => {
    assert.equal(verdictOf(settle(birth([['listingLater', tasks('owner', [7, 8])]]))), 'confirmed')
  })
  test("TP: a later owner read of another project's listing (another object) never vetoes", () => {
    const other: Step = ['otherLater', read('/api/projects/42/tasks', 'owner', 200, { items: [] })]
    assert.equal(verdictOf(settle(birth([other]))), 'confirmed')
  })
  test('FP: a later owner listing read re-including the removed item rejects', () => {
    const r = settle(
      appendAfter(removal([]), [['listingLater', listing('owner', ['it-1', 'it-2'])]]),
    )
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), UNSTABLE)
  })
  test('FP: a later owner listing read on another header plane re-including the item rejects', () => {
    const raw = listing('owner', ['it-1', 'it-2'])
    const other = { ...raw, requestHeaders: { ...raw.requestHeaders, accept: '*/*' } }
    assert.equal(verdictOf(settle(appendAfter(removal([]), [['listingLater', other]]))), UNSTABLE)
  })
  test('FP: a later owner entity read no longer serving the removed member rejects', () => {
    const later: Step = ['afterLater', item('owner', 404, `${LISTING}/it-1`)]
    assert.equal(verdictOf(settle(appendAfter(removal([]), [later]))), UNSTABLE)
  })
  test('TP: a later owner listing read still excluding the removed item confirms', () => {
    const r = settle(appendAfter(removal([]), [['listingLater', listing('owner', ['it-2'])]]))
    assert.equal(verdictOf(r), 'confirmed')
  })
  test('FP: a later owner read of the seized item on another header plane serving it rejects', () => {
    const raw = item('owner')
    const other = { ...raw, requestHeaders: { ...raw.requestHeaders, accept: '*/*' } }
    assert.equal(verdictOf(settle(seizureThen(['ownerLater', other]))), UNSTABLE)
  })
  test('FP: a later owner read on an alternate route serving the seized item rejects', () => {
    const alt = item('owner', 200, '/api/v2/items/it-1')
    assert.equal(verdictOf(settle(seizureThen(['ownerLater', alt]))), UNSTABLE)
  })
  test("FP: a later read of the prober's after request no longer binding the item rejects", () => {
    assert.equal(verdictOf(settle(seizureThen(['proberLater', item('prober', 403)]))), UNSTABLE)
  })
  test('TP: a later owner read on an alternate route still denied confirms', () => {
    const alt = item('owner', 404, '/api/v2/items/it-1')
    assert.equal(verdictOf(settle(seizureThen(['ownerLater', alt]))), 'confirmed')
  })
  test('FP: an exchange the seal never admits after the readback rejects fail-closed (every target)', () => {
    // A birth's own window check already refuses any fact the seal never admits (`birthWindowIntruded`), as does a
    // removal's prober-listing scan (QA `c60-dec6be3e92`: an unsealed fact may be a served prober listing read).
    const SHARED = 'causal_effect_unwitnessed:collection_shared_with_prober'
    const cases: readonly [TransitionRequest, Raw, string][] = [
      [seizure([]), item('owner'), UNSTABLE],
      [removal([]), listing('owner', ['it-2']), SHARED],
      [birth(), tasks('owner', [7, 8]), 'causal_effect_unwitnessed:birth_window_intruded'],
    ]
    for (const [base, raw, want] of cases) {
      assert.equal(verdictOf(settle(base)), 'confirmed')
      assert.equal(stageVerdict(base), 'confirmed')
      // The facade refuses an unsealed ledger outright; the stage owes the same fail-closed veto on its own.
      const ledger = appendAfter(base, [['unsealedLater', unsealed(raw)]])
      assert.equal(verdictOf(settle(ledger)), 'causal_spec_malformed:ledger_unsealed')
      assert.equal(stageVerdict(ledger, 'unsealedLater'), want)
    }
  })
})

describe('a5a9 r5 an undecidable early read of the after request fails closed (@kernel)', () => {
  test('FP: an early refreshed-session owner listing read without the entity rejects', () => {
    const r = settle(ownerJar(removal([['peek', refreshed(listing('owner', ['it-2']))]])))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), EARLY)
  })
  test('TP: an early same-jar owner listing read still holding the entity confirms', () => {
    const r = settle(ownerJar(removal([['peek', listing('owner', ['it-1', 'it-2'])]])))
    assert.equal(verdictOf(r), 'confirmed')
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
  f => ['r2', 'r4', 'r5'].some(r => f.startsWith(`r305-a5a9-${r}-`)) && f.endsWith('.json'),
)

describe('a5a9 r2 corpus pins (@kernel)', () => {
  test('the early listing read, the early prober read and the unstable seizure readback are pinned', () => {
    for (const pinned of [
      'r305-a5a9-r2-collection-removal-early-listing-fp.json',
      'r305-a5a9-r2-rehome-seizure-early-read-fp.json',
      'r305-a5a9-r4-seizure-unstable-readback-fp.json',
      'r305-a5a9-r4-collection-removal-unstable-listing-fp.json',
      'r305-a5a9-r4-collection-birth-unstable-listing-fp.json',
      'r305-a5a9-r5-undecidable-cookie-refresh-fp.json',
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

// Round 5 (`c60-cc20b2bce6`): `relates()` collapsed the sealed binding to a boolean, so a later read whose binding to the
// after read is undecidable (a refreshed session sharing a device cookie value with the owner, an unrecorded or
// repeated header plane) was skipped as unrelated. Undecidable now fails closed; only a contradicted binding skips.
const OWNER_JAR = 'sid=s1; device=d1'
/** `base` with every owner wire carrying the two-atom jar `sid=s1; device=d1` (a session plus a device cookie). */
const ownerJar = (base: TransitionRequest): TransitionRequest => ({
  ...base,
  ledger: base.ledger.map(x =>
    x.requestHeaders?.['cookie'] === 'sid=owner'
      ? { ...x, requestHeaders: { ...x.requestHeaders, cookie: OWNER_JAR } }
      : x,
  ),
})
const withHeaders = (raw: Raw, requestHeaders: Raw['requestHeaders']): Raw => ({
  ...raw,
  requestHeaders,
})
/** The owner's session refreshed (`sid=s2`) while the device cookie value stays shared: the principal is undecidable. */
const refreshed = (raw: Raw): Raw =>
  withHeaders(raw, { ...raw.requestHeaders, cookie: 'sid=s2; device=d1' })
const sameJar = (raw: Raw): Raw => withHeaders(raw, { ...raw.requestHeaders, cookie: OWNER_JAR })
/** The owner's wire repeating a header name once lowercased (`Accept` + `accept`): no binding reads it. */
const repeated = (raw: Raw): Raw =>
  withHeaders(raw, { ...raw.requestHeaders, cookie: OWNER_JAR, Accept: '*/*' })
const unrecorded = (raw: Raw): Raw => withHeaders(raw, null)

describe('a5a9 r5 undecidable binding fails closed in every after-state veto (@kernel)', () => {
  const UNSTABLE = 'causal_effect_unwitnessed:readback_unstable'
  /** Per target: the clean base, a later read contradicting its after state, and one consistent with it. */
  const targets: readonly (readonly [string, TransitionRequest, Raw, Raw])[] = [
    ['rehome_seizure', seizure([]), item('owner'), item('owner', 404)],
    [
      'collection_removal',
      removal([]),
      listing('owner', ['it-1', 'it-2']),
      listing('owner', ['it-2']),
    ],
    ['collection_birth', birth(), tasks('owner', [7]), tasks('owner', [7, 8])],
  ]
  for (const [name, plain, contradicts, holds] of targets) {
    const base = ownerJar(plain)
    test(`${name} TP: a later owner read on the same jar, consistent with the after state, confirms`, () => {
      assert.equal(verdictOf(settle(base)), 'confirmed')
      assert.equal(verdictOf(settle(appendAfter(base, [['later', sameJar(holds)]]))), 'confirmed')
    })
    test(`${name} FP: a later owner read on the same jar contradicting the after state rejects`, () => {
      const r = settle(appendAfter(base, [['later', sameJar(contradicts)]]))
      assert.equal(verdictOf(r), UNSTABLE)
    })
    test(`${name} FP: a later read after a session refresh sharing the device cookie fails closed`, () => {
      for (const raw of [contradicts, holds]) {
        const r = settle(appendAfter(base, [['later', refreshed(raw)]]))
        assert.equal(r.confirmed, false)
        assert.equal(verdictOf(r), UNSTABLE)
      }
    })
    test(`${name} FP: a later read on an unrecorded header plane fails closed`, () => {
      for (const raw of [contradicts, holds]) {
        const r = settle(appendAfter(base, [['later', unrecorded(raw)]]))
        assert.equal(r.confirmed, false)
        assert.equal(verdictOf(r), UNSTABLE)
      }
    })
    test(`${name} FP: a later read repeating a header name is refused before the stage`, () => {
      // The raw wire repeats `Accept` / `accept`: the seal refuses the ledger (the fact graph alone folds the pair).
      for (const raw of [contradicts, holds]) {
        const req = appendAfter(base, [['later', repeated(raw)]])
        assert.equal(verdictOf(settle(req)), 'causal_spec_malformed:ledger_unsealed')
      }
    })
    test(`${name} TP: a later read on another principal or another object stays unrelated`, () => {
      const other = withHeaders(contradicts, { ...contradicts.requestHeaders, cookie: 'sid=s9' })
      const elsewhere = {
        ...refreshed(read('/api/unrelated/x-1', 'owner', 200, { id: 'x-1' })),
        method: contradicts.method,
      }
      for (const raw of [other, elsewhere])
        assert.equal(verdictOf(settle(appendAfter(base, [['later', raw]]))), 'confirmed')
    })
  }
})
