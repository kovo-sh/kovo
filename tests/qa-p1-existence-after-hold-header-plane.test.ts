/**
 * @kernel
 * `c60-9b94ed87dd` (class `after-state-veto-plane-gap`), Rung 1 (<1s, $0), defensive QA verification only: in-process
 * sealed fixtures through the facade (`kernel.evaluateCausalProof`) and `smallDomainStage`, no network, no mocks.
 *
 * `afterHolds` (`src/server/kernel/causal/state-transition-stage.ts`) bound the `field`, `html_dom_text`, `existence`
 * and `rehome_attach` holds on `ROUND_REQUEST` (incl. the header plane), while the seizure and listing holds veto on any
 * header plane. A later owner read of the same object that differs only in a non-credential header (`accept: *\/*`) and
 * serves the old state again now rejects `readback_unstable` for every target; one that still shows the after state
 * confirms. Corpus: `v007-fp-state-transition-header-plane-fp` (one TP / FP pair per target).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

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
const UNSTABLE = 'causal_effect_unwitnessed:readback_unstable'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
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
const BASE = { id: 'it-1', tenant_id: 'org-b', title: 'quarterly', archived: false }
const readItem = (status: number, archived = false): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...res(status, status === 200 ? { ...BASE, archived } : { error: 'not_found' }),
})
/** The same owner read on another (non-credential) header plane. */
const otherPlane = (raw: Raw): Raw => ({
  ...raw,
  requestHeaders: { ...raw.requestHeaders, accept: '*/*' },
})
const write = (method: 'PATCH' | 'DELETE', who: string | null, status: number): Raw => ({
  method,
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  ...(method === 'PATCH' ? { requestBody: '{"archived":true}' } : {}),
  ...res(status, status < 300 ? { ...BASE, archived: true } : { error: 'denied' }),
})
const ARCHIVED = {
  target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
  probeField: { kind: 'request_path', path: key('archived') },
} as const

function crossTenant(kind: 'field' | 'existence', late: readonly Step[]): CausalProofRequest {
  const method = kind === 'field' ? 'PATCH' : 'DELETE'
  const steps: Step[] = [
    ['create', { ...readItem(201), method: 'POST', pathAndQuery: '/api/items', ...res(201, BASE) }],
    ['before', readItem(200)],
    ['anon', write(method, null, 401)],
    ['outsider', write(method, 'outsider', 404)],
    ['check', readItem(200)],
    ['probe', write(method, 'prober', 200)],
    ['after', kind === 'field' ? readItem(200, true) : readItem(404)],
    ...late,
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

describe('P1-13 existence after-state hold binds every header plane (@kernel)', () => {
  test('TP: the clean cross-tenant delete confirms (facade and stage)', () => {
    assert.equal(verdictOf(settle(crossTenant('existence', []))), 'confirmed')
    assert.equal(stageVerdict(crossTenant('existence', [])), 'confirmed')
  })
  test('TP: a later owner read on another header plane still 404 confirms', () => {
    const req = crossTenant('existence', [['later', otherPlane(readItem(404))]])
    assert.equal(verdictOf(settle(req)), 'confirmed')
  })
  test('control: a later owner read on the exact request serving it again rejects', () => {
    const req = crossTenant('existence', [['later', readItem(200)]])
    assert.equal(verdictOf(settle(req)), UNSTABLE)
  })
  test('FP: a later owner read on another header plane serving the item again rejects', () => {
    const req = crossTenant('existence', [['later', otherPlane(readItem(200))]])
    assert.equal(verdictOf(settle(req)), UNSTABLE)
    assert.equal(stageVerdict(req), UNSTABLE)
  })
})

describe('P1-13 field after-state hold binds every header plane (@kernel)', () => {
  test('TP: the clean cross-tenant flip confirms', () => {
    assert.equal(verdictOf(settle(crossTenant('field', []))), 'confirmed')
  })
  test('TP: a later owner read on another header plane still flipped confirms', () => {
    const req = crossTenant('field', [['later', otherPlane(readItem(200, true))]])
    assert.equal(verdictOf(settle(req)), 'confirmed')
    assert.equal(stageVerdict(req), 'confirmed')
  })
  test('FP: a later owner read on another header plane reverting the leaf rejects', () => {
    const req = crossTenant('field', [['later', otherPlane(readItem(200, false))]])
    assert.equal(verdictOf(settle(req)), UNSTABLE)
    assert.equal(stageVerdict(req), UNSTABLE)
  })
})

type Pin = {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  readonly request: CausalProofRequest
}
const CASE = 'v007-fp-state-transition-header-plane-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as { readonly causalSealerPins: readonly Pin[] }

describe(`every after-state target holds on any header plane: ${CASE} (@kernel)`, () => {
  test('each target pins a held TP beside its reverted FP', () => {
    const ids = corpus.causalSealerPins.map(pin => pin.id).sort()
    const targets = ['existence', 'field', 'html-dom-text', 'rehome-attach']
    assert.deepEqual(
      ids,
      targets.flatMap(t => [`header-plane-${t}-held-tp`, `header-plane-${t}-reverted-fp`]),
    )
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side}: ${pin.id}`, () => {
      assert.equal(pin.expected.confirmed, pin.side === 'tp')
      assert.equal(verdictOf(settle(pin.request)), pin.side === 'tp' ? 'confirmed' : UNSTABLE)
    })
})
