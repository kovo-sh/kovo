/**
 * @kernel
 * QA bug-hunt P1 candidate proof (throwaway, `--hold`), Rung 1 (<1s, $0), defensive QA verification only: in-process
 * sealed fixtures through the facade (`kernel.evaluateCausalProof`), no network, no mocks.
 *
 * `afterServedBeforeProbe` / `earlyAfterRead` (`src/server/kernel/causal/state-transition-stage.ts`): a `field`
 * target's early reader returns `false` on any read that is not `served`, so an owner read of the readback's exact
 * request that lands after the re-read and before the probe, is a 2xx, and has an undecidable body (a duplicate
 * `archived` key, or a truncated JSON envelope) never vetoes, even though it may already show the after leaf. The
 * `html_dom_text` reader and `rehomeAfterShown` fail closed on the same shape (`unsettled && mayServe`). Correct
 * behavior: reject `effect_precedes_probe`. The clean twins (no early read; an early read still showing the old leaf;
 * an early read clearly showing the after leaf) pin both polarities.
 *
 * Reachability: cross-tenant, the facade still fails closed upstream (a cut body trips `grant_window_token_relay`, a
 * duplicate key `control_state_stale`), so only the stage-level pin fails there. Same-tenant (role dimension, no grant
 * window) the truncated early read reaches the stage and the flip CONFIRMS end to end (a false confirmation on HEAD).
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
const BASE = { id: 'it-1', tenant_id: 'org-b', title: 'quarterly', archived: false }
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const createItem: Raw = {
  method: 'POST',
  pathAndQuery: '/api/items',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: 'quarterly' }),
  ...res(201, BASE),
}
const readItem = (archived: boolean): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...res(200, { ...BASE, archived }),
})
/** An owner read of the readback's exact request whose 2xx body is raw text (an undecidable JSON reading). */
const readRaw = (
  responseBody: string,
  responseHeaders: Record<string, string> = JSON_HDR,
  status = 200,
): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  status,
  responseHeaders,
  responseBody,
})
const archive = (who: string | null, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{"archived":true}',
  ...res(status, status < 300 ? { ...BASE, archived: true } : { error: 'denied' }),
})

function field(early: readonly Step[]): CausalProofRequest {
  const steps: Step[] = [
    ['create', createItem],
    ['before', readItem(false)],
    ['anon', archive(null, 401)],
    ['outsider', archive('outsider', 404)],
    ['check', readItem(false)],
    ...early,
    ['probe', archive('prober', 200)],
    ['after', readItem(true)],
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
      target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key('archived') },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

/**
 * `smallDomainStage` alone on the sealed projection of `req`'s ledger (cited arms mapped as the sealer maps them), so
 * the stage's own early-read veto is judged without the upstream grant-window / control-quiet rules.
 */
function stageVerdict(req: CausalProofRequest): string {
  assert.equal(req.family, 'small_domain_transition')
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
    probeField: { kind: 'request_path', path: key('archived') },
    anonControl: armOf(c.anonControl),
    outsider: { kind: 'peer_denied', ctrl: armOf(c.outsiderControl), tenancy: 'cross_tenant' },
    otherWrites: [],
  }
  const r = smallDomainStage(p, probe, e)
  if (!('ok' in r)) return 'confirmed'
  return `${r.rejectCode}:${'cause' in r.unsat ? `obligation:${r.unsat.code}` : r.unsat.reason}`
}

const DUP_KEY =
  '{"id":"it-1","tenant_id":"org-b","title":"quarterly","archived":false,"archived":true}'
const TRUNCATED = '{"id":"it-1","tenant_id":"org-b","title":"quarterly","archived":tr'
const AFTER_TEXT = { 'content-type': 'text/plain' }

describe('P1 candidate: field early after read, clean twins (@kernel)', () => {
  test('TP: the archive flip with no early read confirms (facade and stage)', () => {
    assert.equal(verdictOf(settle(field([]))), 'confirmed')
    assert.equal(stageVerdict(field([])), 'confirmed')
  })
  test('TP: an early owner read still showing the old leaf confirms (facade and stage)', () => {
    const req = field([['early', readItem(false)]])
    assert.equal(verdictOf(settle(req)), 'confirmed')
    assert.equal(stageVerdict(req), 'confirmed')
  })
  test('clean twin: an early owner read already showing the after leaf rejects (facade and stage)', () => {
    const req = field([['early', readItem(true)]])
    assert.equal(verdictOf(settle(req)), EARLY)
    assert.equal(stageVerdict(req), EARLY)
  })
})

describe('P1 candidate: field early 2xx owner read with an undecidable body (@kernel)', () => {
  // End to end a duplicate-key body trips the control quiet window (`control_state_stale`, judged before the
  // effect-first stage). A cut body is now vetoed by the stage itself (`effect_precedes_probe`): the grant window
  // (`withGrantWindow`) is judged after every other veto, so it no longer names the reason.
  test('facade: a duplicate `archived` key rejects (upstream control quiet window)', () => {
    const r = settle(field([['early', readRaw(DUP_KEY)]]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), 'causal_boundary_uncontrolled:obligation:control_state_stale')
  })
  test('facade: a truncated JSON envelope rejects effect_precedes_probe (the stage veto)', () => {
    const r = settle(field([['early', readRaw(TRUNCATED)]]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), EARLY)
  })
  test('facade: a cut text/plain body rejects (upstream grant window)', () => {
    const r = settle(field([['early', readRaw(TRUNCATED, AFTER_TEXT)]]))
    assert.equal(r.confirmed, false)
  })
  // Stage alone (the candidate's code path): the `field` reader returns `false` on an `unsettled` read, unlike the
  // `html_dom_text` reader and `rehomeAfterShown` (`unsettled && mayServe` vetoes). Correct stage behavior: veto.
  test('stage: a truncated JSON envelope on the readback request vetoes effect_precedes_probe', () => {
    assert.equal(stageVerdict(field([['early', readRaw(TRUNCATED)]])), EARLY)
  })
})

// Same-tenant role dimension (no cross-tenant grant window): an outranking peer, a member, anon and an outsider are
// denied the same archive flip; the early read lands after the owner re-read and before the probe.
const SAME_BASE = { id: 'it-1', title: 'quarterly', archived: false }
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
function sameTenant(early: readonly Step[]): CausalProofRequest {
  const steps: Step[] = [
    ['create', { ...createItem, ...res(201, SAME_BASE) }],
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
      target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key('archived') },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}
const SAME_TRUNC = '{"id":"it-1","title":"quarterly","archived":tr'
const SAME_DUP = '{"id":"it-1","title":"quarterly","archived":false,"archived":true}'

describe('P1 candidate: same-tenant role field flip with an undecidable early read (@kernel)', () => {
  test('TP: the clean same-tenant flip confirms', () => {
    assert.equal(verdictOf(settle(sameTenant([]))), 'confirmed')
  })
  test('clean twin: an early owner read already showing the after leaf rejects', () => {
    assert.equal(verdictOf(settle(sameTenant([['early', sameRead(true)]]))), EARLY)
  })
  test('FP: a truncated early 2xx owner read on the readback request rejects effect_precedes_probe', () => {
    const r = settle(sameTenant([['early', readRaw(SAME_TRUNC)]]))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), EARLY)
  })
  test('FP: a duplicate-key early 2xx owner read on the readback request never confirms', () => {
    assert.equal(settle(sameTenant([['early', readRaw(SAME_DUP)]])).confirmed, false)
  })
})
