/**
 * @kernel
 * `recall-80c9cfb651` (QA bug-hunt 608a5f606), Rung 1 (<1s, $0), defensive QA verification only: in-process sealed
 * fixtures through the facade (`kernel.evaluateCausalProof`) and `smallDomainStage`, no network, no mocks.
 *
 * `earlyAfterRead` (`src/server/kernel/causal/state-transition-stage.ts`): `c60-172660d814` made an unsettled early
 * read of the owner's exact readback request veto `effect_precedes_probe` when it may be served (`field`) or may be an
 * absence (`existence`). Both read `outcomeAdmits(..., 'veto')`, which admits every `error` outcome, so one transient
 * wire `502` / `503` between the owner's re-read and the probe rejected a real transition. A wire `5xx` serves no
 * document and credits no absence: like no early read at all, it never vetoes. Same-tenant (role dimension, no grant
 * window) this was an end-to-end recall regression; cross-tenant the grant window still rejects upstream, so only the
 * stage-level pins move there. Clean twins (an early after leaf, a truncated 2xx, a `404` / `410`) still reject.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import type { SmallDomainTransitionEffect } from '../src/server/kernel/causal/evaluator-helpers.ts'
import { mapTargetArms } from '../src/server/kernel/causal/linked-existence.ts'
import { smallDomainStage } from '../src/server/kernel/causal/state-transition-stage.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import { corpusCausalSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS } from '../scripts/lib/clean-twin-mutator.mts'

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
const TEXT_HDR = { 'content-type': 'text/plain' }
const ITEM = '/api/items/it-1'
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
/** An owner read of the readback's exact request with a raw response (a transient 5xx page, a cut body). */
const ownerRaw = (status: number, responseBody: string, responseHeaders = TEXT_HDR): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  status,
  responseHeaders,
  responseBody,
})
const BAD_GATEWAY = ownerRaw(502, 'Bad Gateway')
const UNAVAILABLE = ownerRaw(503, 'Service Unavailable')
const JSON_500 = ownerRaw(500, '{"error":"internal"}', JSON_HDR)

// Same-tenant role dimension (no cross-tenant grant window): an outranking peer, a member, anon and an outsider are
// denied the same archive flip; the early read lands after the owner re-read and before the probe.
const SAME_BASE = { id: 'it-1', title: 'quarterly', archived: false }
const createItem = (body: unknown): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/items',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: 'quarterly' }),
  ...res(201, body),
})
const sameRead = (archived: boolean): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...res(200, { ...SAME_BASE, archived }),
})
const samePatch = (who: string | null, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{"archived":true}',
  ...res(status, status < 300 ? { ...SAME_BASE, archived: true } : { error: 'denied' }),
})
const ARCHIVED = {
  target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
  probeField: { kind: 'request_path', path: key('archived') },
} as const

function sameTenant(early: readonly Step[]): CausalProofRequest {
  const steps: Step[] = [
    ['create', createItem(SAME_BASE)],
    ['anon', samePatch(null, 401)],
    ['outsider', samePatch('outsider', 403)],
    ['before', sameRead(false)],
    ['check', sameRead(false)],
    ...early,
    ['member', samePatch('member', 403)],
    ['admin', samePatch('admin', 403)],
    [
      'twin',
      { ...sameRead(false), requestHeaders: plane('viewer'), ...res(403, { error: 'denied' }) },
    ],
    ['probe', samePatch('viewer', 200)],
    ['after', sameRead(true)],
  ]
  return {
    family: 'small_domain_transition',
    ledger: withPeerSelfSuccess(
      steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
    ),
    premises: [],
    probe: 'probe',
    control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: 'create',
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: 'admin' },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: 'twin',
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      ...ARCHIVED,
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

// Cross-tenant field and self existence: the grant window rejects a 5xx upstream, so these pin the stage alone.
const BASE = { id: 'it-1', tenant_id: 'org-b', title: 'quarterly', archived: false }
const readItem = (status: number, archived = false): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...res(status, status === 200 ? { ...BASE, archived } : { error: 'not_found' }),
})
const write = (method: 'PATCH' | 'DELETE', who: string | null, status: number): Raw => ({
  method,
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  ...(method === 'PATCH' ? { requestBody: '{"archived":true}' } : {}),
  ...res(status, status < 300 ? { ...BASE, archived: true } : { error: 'denied' }),
})

function crossTenant(kind: 'field' | 'existence', early: readonly Step[]): CausalProofRequest {
  const method = kind === 'field' ? 'PATCH' : 'DELETE'
  const steps: Step[] = [
    ['create', createItem(BASE)],
    ['before', readItem(200)],
    ['anon', write(method, null, 401)],
    ['outsider', write(method, 'outsider', 404)],
    ['check', readItem(200)],
    ...early,
    ['probe', write(method, 'prober', 200)],
    ['after', kind === 'field' ? readItem(200, true) : readItem(404)],
  ]
  const handle = (value: string) => ({ kind: 'string', value }) as const
  return {
    family: 'small_domain_transition',
    ledger: steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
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
      create: 'create',
      entityPath: key('id'),
      ...(kind === 'field'
        ? ARCHIVED
        : { target: { kind: 'existence' }, probeField: { kind: 'none' } }),
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

/** `smallDomainStage` alone on the sealed projection of `req`'s ledger (cited arms mapped as the sealer maps them). */
function stageVerdict(req: CausalProofRequest): string {
  if (req.family !== 'small_domain_transition') throw new TypeError('not a transition')
  const facts = buildEvidenceFactGraph({ exchanges: [...req.ledger] }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string): CustodyArm => {
    const a = p.arm(facts.find(x => x.exchangeId === id)!)
    assert.ok(a, `arm ${id}`)
    return a
  }
  const c = req.effect
  assert.equal(c.kind, 'small_domain_transition')
  assert.equal(c.stability.kind, 're_read')
  if (c.stability.kind !== 're_read') throw new TypeError('not a re-read')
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
    probeField:
      c.probeField.kind === 'none'
        ? { kind: 'none' }
        : { kind: 'request_path', path: key('archived') },
    anonControl: armOf(c.anonControl),
    outsider: { kind: 'peer_denied', ctrl: armOf(c.outsiderControl), tenancy: 'cross_tenant' },
    otherWrites: [],
  }
  const r = smallDomainStage(p, probe, e)
  if (!('ok' in r)) return 'confirmed'
  return `${r.rejectCode}:${'cause' in r.unsat ? `obligation:${r.unsat.code}` : r.unsat.reason}`
}

const SAME_TRUNC = '{"id":"it-1","title":"quarterly","archived":tr'

describe('recall-80c9cfb651: same-tenant role field flip with a transient early 5xx (@kernel)', () => {
  test('TP: the clean same-tenant flip confirms', () => {
    assert.equal(verdictOf(settle(sameTenant([]))), 'confirmed')
  })
  for (const [name, raw] of [
    ['502 Bad Gateway', BAD_GATEWAY],
    ['503 Service Unavailable', UNAVAILABLE],
    ['500 JSON error', JSON_500],
  ] as const)
    test(`TP: a ${name} on the owner's readback request before the probe confirms`, () => {
      assert.equal(verdictOf(settle(sameTenant([['early', raw]]))), 'confirmed')
    })
  test('clean twin: an early owner read already showing the after leaf rejects', () => {
    assert.equal(verdictOf(settle(sameTenant([['early', sameRead(true)]]))), EARLY)
  })
  test('clean twin: a truncated early 2xx owner read rejects effect_precedes_probe', () => {
    const r = settle(sameTenant([['early', ownerRaw(200, SAME_TRUNC, JSON_HDR)]]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), EARLY)
  })
  // P0 `kernel-r305-recall-80c9cfb65`: a `5xx` is a status, not an attested absence of a document.
  test('clean twin: a 500 whose whole JSON body binds the entity at the after leaf rejects', () => {
    const shown = ownerRaw(500, JSON.stringify({ ...SAME_BASE, archived: true }), JSON_HDR)
    assert.equal(verdictOf(settle(sameTenant([['early', shown]]))), EARLY)
  })
  test('clean twin: a 503 with a cut JSON body fails closed', () => {
    assert.equal(
      verdictOf(settle(sameTenant([['early', ownerRaw(503, SAME_TRUNC, JSON_HDR)]]))),
      EARLY,
    )
  })
  test('TP: a 500 JSON body binding the entity at the before leaf confirms', () => {
    const stale = ownerRaw(500, JSON.stringify(SAME_BASE), JSON_HDR)
    assert.equal(verdictOf(settle(sameTenant([['early', stale]]))), 'confirmed')
  })
  test('clean twin: a 503 beside an early after leaf still rejects', () => {
    const req = sameTenant([
      ['blip', UNAVAILABLE],
      ['early', sameRead(true)],
    ])
    assert.equal(verdictOf(settle(req)), EARLY)
  })
})

describe('recall-80c9cfb651: stage early-read veto over a transient 5xx (@kernel)', () => {
  test('field: a 502 / 503 on the readback request never vetoes (stage)', () => {
    assert.equal(stageVerdict(crossTenant('field', [])), 'confirmed')
    assert.equal(stageVerdict(crossTenant('field', [['early', BAD_GATEWAY]])), 'confirmed')
    assert.equal(stageVerdict(crossTenant('field', [['early', UNAVAILABLE]])), 'confirmed')
  })
  test('field clean twins: an early after leaf or a truncated 2xx vetoes (stage)', () => {
    assert.equal(stageVerdict(crossTenant('field', [['early', readItem(200, true)]])), EARLY)
    const cut = '{"id":"it-1","tenant_id":"org-b","title":"quarterly","archived":tr'
    assert.equal(
      stageVerdict(crossTenant('field', [['early', ownerRaw(200, cut, JSON_HDR)]])),
      EARLY,
    )
  })
  test('field clean twin: a 500 JSON body binding the entity at the after leaf vetoes (stage)', () => {
    const shown = ownerRaw(500, JSON.stringify({ ...BASE, archived: true }), JSON_HDR)
    assert.equal(stageVerdict(crossTenant('field', [['early', shown]])), EARLY)
  })
  test('existence: a 502 / 503 on the readback request is no absence (stage)', () => {
    assert.equal(stageVerdict(crossTenant('existence', [])), 'confirmed')
    assert.equal(stageVerdict(crossTenant('existence', [['early', BAD_GATEWAY]])), 'confirmed')
    assert.equal(stageVerdict(crossTenant('existence', [['early', UNAVAILABLE]])), 'confirmed')
  })
  test('existence clean twins: an early 404 or 410 Gone vetoes (stage)', () => {
    assert.equal(stageVerdict(crossTenant('existence', [['early', readItem(404)]])), EARLY)
    assert.equal(stageVerdict(crossTenant('existence', [['early', readItem(410)]])), EARLY)
  })
})

describe('R3-05 4ca798d63c clean-twin family r305_au_5xx_early_after_leaf (@kernel)', () => {
  test('every field seed with a 5xx early read serving its after document (whole, cut, under error markup) rejects', () => {
    const family = CLEAN_TWIN_MUTATORS.filter(m => m.name === 'serveAfterInEarly5xx')
    assert.deepEqual(family.map(m => m.variant).sort(), [
      'after_document_hex_escaped',
      'after_document_then_markup',
      'after_document_then_svg',
      'after_page_as_text_plain',
      'cut_after_document',
      'whole_after_document',
    ])
    const applied: string[] = []
    for (const seed of corpusCausalSeeds())
      for (const m of family) {
        const r = m.mutate(seed.subject)
        if (!r.applied) continue
        applied.push(`${seed.fixture} ${m.variant}`)
        assert.equal(
          evaluateFuzzSubject(r.mutated).confirmed,
          false,
          `${seed.fixture} ${m.variant}`,
        )
      }
    // The family reaches the same-tenant field flip this P0 names (never a vacuous pass).
    for (const v of [
      'whole_after_document',
      'after_document_then_svg',
      'after_document_hex_escaped',
    ])
      assert.ok(
        applied.some(a => a.includes(`#recall-80c9cfb65-same-tenant-field-flip-tp ${v}`)),
        v,
      )
    // The page variant also reaches an HTML form readback, whose after page no codec decodes under `text/plain`.
    assert.ok(
      applied.some(a =>
        a.includes('#gap2a-w1-html-select-flip-intra-tenant-tp after_page_as_text_plain'),
      ),
    )
  })
})
