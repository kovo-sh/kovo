/**
 * @kernel
 * Gap 2A/2B re-sign-off Gap 1 (Move 6 host -> kernel bridge, <5s, `$0`): the host producer
 * (`planSmallDomainTransition` -> `buildSmallDomainTransitionRequest`) cites an HTML action-button probe's owner
 * calibration cycle as a typed `CalibratedSubmitterField` of recorded exchange ids, and the real kernel facade
 * (`createKernel().evaluateCausalProof`) judges it. A synthetic app-a review page holds a self-posting decide form of
 * `approve` / `reject` buttons beside an edit form (request id + `status` select); a same-tenant viewer POSTs
 * `action=approve` (the body never names `status`) on the owner's request after the owner calibrated `approve` on an independent request.
 *  - TP: the owner-calibrated `pending -> approved` flip confirms end to end;
 *  - wrong direction: the victim moved `pending -> rejected` under an `approve` probe: the kernel rejects
 *    (`calibration_value_mismatch`);
 *  - clean twins: an unchanged victim never arms a request (the host target derivation names the miss), and an inert
 *    calibration (the owner's `approve` changed nothing) rejects in the kernel (`calibration_no_transition`).
 * Every non-TP round rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { otherLedgerWrites } from '../src/server/verify/coding-prove/prove-causal-authz-settlement.ts'
import { sealedOf } from '../src/server/verify/coding-prove/prove-causal-seed-anchor.ts'
import { toCodecDocument } from '../src/server/verify/coding-prove/prove-causal-codec-paths.ts'
import {
  buildSmallDomainTransitionRequest,
  planSmallDomainTransition,
} from '../src/server/verify/coding-prove/prove-causal-small-domain-producer.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'https://app-a.example.test'
const FORM_CT = 'application/x-www-form-urlencoded'
const HTML = 'text/html; charset=utf-8'
const DECIDE = '["POST",null]'
const EDIT = '["POST","?edit"]'
const STATUSES = ['pending', 'approved', 'rejected'] as const
const key = (k: string) => ({ kind: 'key', key: k }) as const
const ENTITY_PATH: CodecPath = [key(EDIT), key('id')]

const option = (v: string, cur: string): string =>
  `<option value="${v}"${v === cur ? ' selected' : ''}>${v}</option>`

/**
 * A request page: a self-posting decide form of action buttons (addressed by its URL alone) beside an edit form holding
 * the request id and the status select (the submitter sits outside the field's own form).
 */
const page = (id: string, status = 'pending'): string =>
  '<!DOCTYPE html><html><head><title>Request</title></head><body><h1>quarterly</h1>' +
  '<form method="post"><button name="action" value="approve">Approve</button>' +
  '<button name="action" value="reject">Reject</button></form>' +
  `<form method="post" action="?edit"><input type="hidden" name="id" value="${id}">` +
  `<select name="status">${STATUSES.map(v => option(v, status)).join('')}</select>` +
  '<button type="submit">Save</button></form></body></html>'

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
  persona('outsider', 't-b', 'member'),
  persona('anonymous', null, null),
]

interface Step {
  readonly id: string
  readonly who: string
  readonly method: 'GET' | 'POST'
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: string
  readonly responseType?: string
}

function recorded(s: Step, seq: number): RecordedProveExchange {
  const headers: Record<string, string> = {
    accept: 'text/html',
    origin: ORIGIN,
    ...(s.body === undefined ? {} : { 'content-type': FORM_CT }),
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
    rawRequestBody: s.body,
    requestHeaders: headers,
    requestBody: s.body,
    requestJson: undefined,
    status: s.status,
    responseHeaders: { 'content-type': s.responseType ?? HTML },
    responseBody: s.response,
    responseJson: undefined,
    actorPersona: s.who,
    actorTenant: PERSONAS.find(p => p.id === s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
  }
}

const ledgerOf = (exchanges: readonly RecordedProveExchange[]): RawFactExchangeInput[] =>
  exchanges.map(e => ({
    exchangeId: e.exchangeId,
    seq: e.seq,
    origin: e.origin,
    method: e.method,
    pathAndQuery: e.pathAndQuery,
    actorPersona: e.actorPersona,
    status: e.status,
    requestHeaders: e.requestHeaders,
    ...(e.requestBody === undefined ? {} : { requestBody: e.requestBody }),
    responseHeaders: e.responseHeaders,
    responseBody: e.responseBody,
    sentOrder: null,
    doneOrder: null,
    wireAuthCustody: { kind: 'unprojected', reason: 'fact_log_unbound' },
  }))

/** One round's deviations from the confirming owner-calibrated approve. */
interface Round {
  /** The victim's status after the probe (default `approved`). */
  readonly after?: string
  /** The calibration's status after the owner's `approve` (default `approved`). */
  readonly calAfter?: string
}

/** The decide form's browser-shaped submission (the activated `approve` button; the URL addresses the request). */
const PROBE_BODY = 'action=approve'

function exchangesOf(r: Round): RecordedProveExchange[] {
  const get = (id: string, who: string, path: string, response: string, status = 200): Step => ({
    id,
    who,
    method: 'GET',
    path,
    status,
    response,
  })
  const write = (id: string, who: string, status: number, response = '<p>forbidden</p>'): Step => ({
    id,
    who,
    method: 'POST',
    path: '/requests/rq-1',
    status,
    body: PROBE_BODY,
    response,
  })
  const created = (id: string, title: string, entity: string): Step => ({
    id,
    who: 'owner',
    method: 'POST',
    path: '/requests',
    status: 201,
    body: `title=${title}`,
    response: page(entity),
  })
  const after = r.after ?? 'approved'
  const calAfter = r.calAfter ?? 'approved'
  const steps: Step[] = [
    // The owner's calibration cycle on an independent request, before the victim's create (every window stays quiet).
    created('cal-create', 'calibration', 'rq-9'),
    get('cal-before', 'owner', '/requests/rq-9', page('rq-9')),
    {
      id: 'cal-submit',
      who: 'owner',
      method: 'POST',
      path: '/requests/rq-9',
      status: 200,
      body: PROBE_BODY,
      response: page('rq-9', calAfter),
    },
    get('cal-after', 'owner', '/requests/rq-9', page('rq-9', calAfter)),
    created('create', 'quarterly', 'rq-1'),
    get('before', 'owner', '/requests/rq-1', page('rq-1')),
    write('anon', 'anonymous', 401),
    write('outsider', 'outsider', 403),
    get('check', 'owner', '/requests/rq-1', page('rq-1')),
    write('admin', 'admin', 403),
    get('twin', 'viewer', '/requests/rq-1', '<p>forbidden</p>', 403),
    write('probe', 'viewer', 200, page('rq-1', after)),
    get('after', 'owner', '/requests/rq-1', page('rq-1', after)),
    get('after-again', 'owner', '/requests/rq-1', page('rq-1', after)),
    // Gap 2A H1: each control principal's own served write (`session_capability` custody).
    ...['outsider', 'admin'].map(who => ({
      id: `zz-own-${who}`,
      who,
      method: 'POST' as const,
      path: '/requests/peer-own-1',
      status: 200,
      body: PROBE_BODY,
      response: '{"id":"peer-own-1"}',
      responseType: 'application/json',
    })),
  ]
  return steps.map((s, i) => recorded(s, i + 1))
}

/** Host-recorded denial witnesses: the owner and the admin were each served where the viewer was denied. */
const witnesses = ['owner', 'admin'].map(superior => ({
  tenant: 't-a',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/requests/rq-1',
  ownerExchange: { persona: superior },
  memberExchange: { persona: 'viewer', status: 403 },
}))

function settle(r: Round) {
  const counters: string[] = []
  const core = {
    personaMap: new Map(PERSONAS.map(p => [p.id, p])),
    roleWitnesses: { kind: 'bound', witnesses: () => witnesses, dispatchOrderOf: () => null },
    onCounter: (name: string) => void counters.push(name),
  } as unknown as ProveHostCore
  const exchanges = exchangesOf(r)
  const byId = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const claim = {
    probe: byId('probe'),
    create: byId('create'),
    baseline: byId('before'),
    readback: byId('after'),
  }
  const planned = planSmallDomainTransition(core, exchanges, claim, e =>
    toCodecDocument(sealedOf(e)),
  )
  if (planned.kind !== 'planned') return { planned, counters } as const
  const { plan } = planned
  assert.equal(plan.custody.kind, 'outranked_peer')
  if (plan.custody.kind !== 'outranked_peer') throw new Error('unreachable')
  const ledger = ledgerOf(exchanges)
  const { peer, scopeTwin } = plan.custody
  const named = new Set(
    [claim.create, claim.baseline, plan.reRead, peer, scopeTwin, claim.probe, claim.readback]
      .map(e => e.exchangeId)
      .concat(['anon', 'outsider']),
  )
  const armed = {
    create: claim.create.exchangeId,
    entityPath: ENTITY_PATH,
    anon: 'anon',
    outsider: { kind: 'peer_denied', exchangeId: 'outsider', tenancy: 'cross_tenant' } as const,
    ledger,
    otherWrites: otherLedgerWrites(ledger, named),
  }
  const request = buildSmallDomainTransitionRequest(plan, armed, plan.custody)
  const result = createKernel().evaluateCausalProof(request)
  return { planned, counters, request, result } as const
}

function outcome(r: Round): string {
  const s = settle(r)
  if (s.planned.kind !== 'planned') return `host:${s.planned.kind}`
  const v = s.result!
  if (v.ok) return 'confirmed'
  const u = v.unsat
  return `${v.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('Gap 1 Move 6 host -> kernel bridge: planSmallDomainTransition -> evaluateCausalProof', () => {
  test('TP: the host cites the owner calibration cycle as a CalibratedSubmitterField and the kernel confirms', () => {
    const s = settle({})
    assert.equal(s.planned.kind, 'planned', JSON.stringify(s.planned))
    assert.deepEqual(s.request?.effect.probeField, {
      kind: 'calibrated_submitter',
      formKey: DECIDE,
      submitterName: 'action',
      submitterValue: 'approve',
      calibration: {
        create: 'cal-create',
        before: 'cal-before',
        submission: 'cal-submit',
        after: 'cal-after',
      },
      afterAgain: 'after-again',
    })
    // The calibration writes stay in the effect's write group (every quiet window vetoes one inside it).
    for (const id of ['cal-create', 'cal-submit'])
      assert.ok(s.request?.effect.otherWrites.includes(id), id)
    assert.ok(s.counters.includes('coding_prove.small_domain.calibrated_submitter_custody'))
    assert.equal(s.result?.ok, true, JSON.stringify(s.result))
    assert.equal(s.result?.family, 'small_domain_transition')
  })

  const rejecting: readonly {
    readonly id: string
    readonly round: Round
    readonly want: string
  }[] = [
    {
      id: 'wrong direction: an approve probe claimed as pending -> rejected',
      round: { after: 'rejected' },
      want: 'causal_effect_unwitnessed:calibration_value_mismatch',
    },
    {
      id: 'clean twin: the victim never changed (the host arms no request)',
      round: { after: 'pending' },
      want: 'host:unarmed',
    },
    {
      id: "clean twin: the owner's calibration approve changed nothing",
      round: { calAfter: 'pending' },
      want: 'causal_effect_unwitnessed:calibration_no_transition',
    },
  ]
  for (const { id, round, want } of rejecting)
    test(`rejects (0 FP): ${id}`, () => {
      assert.equal(outcome(round), want)
      assert.notEqual(want, 'confirmed')
    })

  test('the unchanged-victim clean twin names the host target miss', () => {
    const s = settle({ after: 'pending' })
    assert.deepEqual(s.planned, { kind: 'unarmed', reason: 'target_no_field_changed' })
  })
})
