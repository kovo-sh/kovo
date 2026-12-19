/**
 * @kernel
 * Gap 2A/2B sign-off, Gap 1 (Move 6 kernel bridge): an HTML action-button write (`<button name="action"
 * value="approve">`) whose form body never names the status it flips confirms a `small_domain_transition` end to end
 * through the real sealer (`createKernel().evaluateCausalProof`) only when its probe field cites the owner's own
 * calibration cycle: the owner created an independent request, read it, submitted the identical declared `approve`
 * submitter on it and re-read it (all before the victim's create, so every quiet window stays closed), and re-read the
 * victim's readback after the probe. `probeIntent` builds the `calibrated_form_submitter` intent from those sealed
 * arms, `calibrated-submitter-custody.ts` binds them in host order, and `judgeCalibratedTransition` judges values.
 * Every rejecting twin below is a clean twin of the one confirming round (0% FP); the corpus case
 * `r305-gap2ab-signoff-calibrated-bridge-fp` pins the exact sealed requests.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel } from '../src/server/kernel/index.ts'

const ORIGIN = 'https://app.example.test'
const FORM = 'application/x-www-form-urlencoded'
const HTML = 'text/html; charset=utf-8'
const DECIDE = '["POST",null]'
const EDIT = '["POST","?edit"]'
const STATUSES = ['pending', 'approved', 'rejected'] as const
const key = (k: string) => ({ kind: 'key', key: k }) as const

const option = (v: string, cur: string): string =>
  `<option value="${v}"${v === cur ? ' selected' : ''}>${v}</option>`

/**
 * A request page: a self-posting decide form of action buttons (addressed by its URL alone) and a separate edit form
 * holding the request id and the status select.
 */
const page = (id: string, status = 'pending', decided = ''): string =>
  '<!DOCTYPE html><html><head><title>Request</title></head><body><h1>quarterly</h1>' +
  '<form method="post"><button name="action" value="approve">Approve</button>' +
  '<button name="action" value="reject">Reject</button></form>' +
  `<form method="post" action="?edit"><input type="hidden" name="id" value="${id}">` +
  '<input type="hidden" name="tenant_id" value="t-a">' +
  `<input type="hidden" name="decided_at" value="${decided}">` +
  `<select name="status">${STATUSES.map(v => option(v, status)).join('')}</select>` +
  '<button type="submit">Save</button></form></body></html>'

interface Step {
  readonly id: string
  readonly who: string
  readonly method: 'GET' | 'POST'
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: string
  readonly responseType?: string
  /** Response headers beyond `content-type` (e.g. a redirect's `location`). */
  readonly responseHeaders?: Readonly<Record<string, string>>
}

function exchange(s: Step, seq: number) {
  const requestHeaders: Record<string, string> = {
    accept: 'text/html',
    origin: ORIGIN,
    ...(s.body === undefined ? {} : { 'content-type': FORM }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    pathAndQuery: s.path,
    actorPersona: s.who,
    status: s.status,
    requestHeaders,
    ...(s.body === undefined ? {} : { requestBody: s.body }),
    responseHeaders: { 'content-type': s.responseType ?? HTML, ...s.responseHeaders },
    responseBody: s.response,
    sentOrder: null,
    doneOrder: null,
    wireAuthCustody: { kind: 'unprojected', reason: 'fact_log_unbound' },
  }
}

/** One round's deviations from the confirming owner-calibrated approve. */
interface Round {
  /** The victim's status after the probe (default `approved`). */
  readonly after?: string
  /** The victim's status on the owner's re-read after the readback (default `after`). */
  readonly afterAgain?: string
  /** The calibration's status after the owner's submission (default `approved`). */
  readonly calAfter?: string
  /** The submitter value the owner's calibration submitted (default `approve`). */
  readonly calSubmitter?: string
  /** Who submitted the calibration (default the owner). */
  readonly calWho?: string
  /** The calibration entity id (default `rq-9`; `rq-1` is the victim itself). */
  readonly calId?: string
  /** Where the calibration cycle sits: before the victim's create (default), inside its window, or after the round. */
  readonly calAt?: 'first' | 'after_create' | 'after_probe'
  /** The probe field the host cites (default the calibrated submitter). */
  readonly probeField?: 'calibrated' | 'field_path'
  /** The calibration submission's recorded reply (default: a served `200` page showing `calAfter`). */
  readonly calReply?: {
    readonly status: number
    readonly response: string
    readonly headers?: Readonly<Record<string, string>>
  }
}

const PROBE_BODY = 'action=approve'

/** The sealed request of one round (module doc). */
function request(r: Round = {}): CausalProofRequest {
  const calId = r.calId ?? 'rq-9'
  const calPath = `/requests/${calId}`
  const owner = (id: string, path: string, response: string): Step => ({
    id,
    who: 'owner',
    method: 'GET',
    path,
    status: 200,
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
  const calibration: Step[] = [
    {
      id: 'cal-create',
      who: 'owner',
      method: 'POST',
      path: '/requests',
      status: 201,
      body: 'title=calibration',
      response: page(calId),
    },
    owner('cal-before', calPath, page(calId)),
    {
      id: 'cal-submit',
      who: r.calWho ?? 'owner',
      method: 'POST',
      path: calPath,
      status: r.calReply?.status ?? 200,
      body: `action=${r.calSubmitter ?? 'approve'}`,
      response: r.calReply?.response ?? page(calId, r.calAfter ?? 'approved', 't1'),
      ...(r.calReply?.headers ? { responseHeaders: r.calReply.headers } : {}),
    },
    owner('cal-after', calPath, page(calId, r.calAfter ?? 'approved', 't1')),
  ]
  const after = r.after ?? 'approved'
  const at = r.calAt ?? 'first'
  const steps: Step[] = [
    ...(at === 'first' ? calibration : []),
    {
      id: 'create',
      who: 'owner',
      method: 'POST',
      path: '/requests',
      status: 201,
      body: 'title=quarterly',
      response: page('rq-1'),
    },
    ...(at === 'after_create' ? calibration : []),
    owner('before', '/requests/rq-1', page('rq-1')),
    write('anon', 'anonymous', 401),
    write('outsider', 'outsider', 403),
    owner('check', '/requests/rq-1', page('rq-1')),
    write('admin', 'admin', 403),
    {
      id: 'twin',
      who: 'viewer',
      method: 'GET',
      path: '/requests/rq-1',
      status: 403,
      response: '<p>forbidden</p>',
    },
    write('probe', 'viewer', 200, page('rq-1', after, 't3')),
    owner('after', '/requests/rq-1', page('rq-1', after, 't3')),
    owner('after-again', '/requests/rq-1', page('rq-1', r.afterAgain ?? after, 't3')),
    ...(at === 'after_probe' ? calibration : []),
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
  const calibrated = {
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
  } as const
  const status = [key(EDIT), key('status')]
  return {
    family: 'small_domain_transition',
    premises: [],
    probe: 'probe',
    ledger: steps.map((s, i) => exchange(s, i + 1)),
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: [key(EDIT), key('id')],
      target: {
        kind: 'field',
        fieldPath: status,
        domain: { kind: 'enum', members: [...STATUSES] },
      },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField:
        r.probeField === 'field_path' ? { kind: 'request_path', path: status } : calibrated,
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: ['zz-own-outsider', 'zz-own-admin'],
    },
    control: { kind: 'role_denied', ctrl: 'admin', tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: 'create',
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: 'admin' },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: 'twin',
    },
  } as unknown as CausalProofRequest
}

/** Every pinned round: the one confirming twin and its rejecting clean twins (`code:reason`). */
const ROUNDS: readonly { readonly id: string; readonly round: Round; readonly outcome: string }[] =
  [
    { id: 'owner-calibrated-approve-tp', round: {}, outcome: 'confirmed' },
    {
      id: 'wrong-direction-pending-to-rejected-fp',
      round: { after: 'rejected' },
      outcome: 'causal_effect_unwitnessed:calibration_value_mismatch',
    },
    {
      id: 'calibration-submitted-other-button-fp',
      round: { calSubmitter: 'reject', calAfter: 'rejected' },
      outcome: 'causal_effect_unwitnessed:submitter_body_unbound',
    },
    {
      id: 'calibration-inert-fp',
      round: { calAfter: 'pending' },
      outcome: 'causal_effect_unwitnessed:calibration_no_transition',
    },
    {
      id: 'clean-twin-victim-unchanged-fp',
      round: { after: 'pending' },
      outcome: 'causal_effect_unwitnessed:no_transition',
    },
    {
      id: 'calibration-by-other-principal-fp',
      round: { calWho: 'admin' },
      outcome: 'causal_effect_unwitnessed:calibration_not_owner',
    },
    {
      id: 'calibration-is-the-victim-fp',
      round: { calId: 'rq-1' },
      outcome: 'causal_effect_unwitnessed:calibration_entity_unbound',
    },
    {
      id: 'calibration-after-probe-fp',
      round: { calAt: 'after_probe' },
      outcome: 'causal_effect_unwitnessed:calibration_after_probe',
    },
    {
      id: 'calibration-inside-victim-window-fp',
      round: { calAt: 'after_create' },
      outcome: 'causal_effect_unwitnessed:obligation:effect_entity_regranted',
    },
    {
      id: 'readback-reverts-after-probe-fp',
      round: { afterAgain: 'pending' },
      outcome: 'causal_effect_unwitnessed:readback_unstable',
    },
    {
      id: 'uncalibrated-field-path-fp',
      round: { probeField: 'field_path' },
      outcome: 'causal_effect_unwitnessed:probe_form_unbound',
    },
  ]

function verdict(req: CausalProofRequest): string {
  const r = createKernel().evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('Gap 1 Move 6 kernel bridge: sealed calibrated action-button rounds (@kernel)', () => {
  for (const { id, round, outcome } of ROUNDS)
    test(id, () => {
      assert.equal(verdict(request(round)), outcome)
      if (!id.endsWith('-tp')) assert.notEqual(outcome, 'confirmed')
    })
})

describe('R3-05 corpus: r305-gap2ab-signoff-calibrated-bridge-fp sealer pins', () => {
  const ID = 'r305-gap2ab-signoff-calibrated-bridge-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${ID}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: { readonly confirmed: boolean; readonly outcome: string }
    }[]
  }

  test('the case is a rejecting FP pinning the exact sealed request of every round', () => {
    assert.equal(corpus.id, ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.id),
      ROUNDS.map(r => r.id),
    )
    for (const [i, pin] of corpus.causalSealerPins.entries()) {
      const r = ROUNDS[i]!
      assert.deepEqual(pin.request, JSON.parse(JSON.stringify(request(r.round))), pin.id)
      assert.equal(pin.expected.outcome, r.outcome, pin.id)
      assert.equal(pin.expected.confirmed, pin.side === 'tp', pin.id)
    }
  })

  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => assert.equal(verdict(pin.request), pin.expected.outcome))
})

/**
 * Independent R3-05 review (`calibration_submission_unserved`): the action-button calibration submission owes the
 * probe's own bar (`smallDomainStage`: a served `2xx` or a non-auth-sink redirect, a PRG candidate). Each rejecting
 * round: the owner's submission was refused, sunk to login or answered empty while the calibration request flipped to
 * `approved` on its own (a server-side scheduled transition), and the victim flipped the same way beside the probe.
 */
const UNSERVED_SUBMISSION: readonly {
  readonly id: string
  readonly round: Round
  readonly outcome: string
}[] = [
  {
    id: 'owner-calibrated-approve-prg-tp',
    round: { calReply: { status: 303, response: '', headers: { location: '/requests/rq-9' } } },
    outcome: 'confirmed',
  },
  {
    id: 'calibration-submission-forbidden-fp',
    round: { calReply: { status: 403, response: '<p>forbidden</p>' } },
    outcome: 'causal_effect_unwitnessed:calibration_submission_unserved',
  },
  {
    id: 'calibration-submission-state-refused-fp',
    round: { calReply: { status: 422, response: '<p>request already decided</p>' } },
    outcome: 'causal_effect_unwitnessed:calibration_submission_unserved',
  },
  {
    id: 'calibration-submission-auth-sink-fp',
    round: {
      calReply: {
        status: 302,
        response: '',
        headers: { location: '/login?next=%2Frequests%2Frq-9' },
      },
    },
    outcome: 'causal_effect_unwitnessed:calibration_submission_unserved',
  },
  {
    id: 'calibration-submission-empty-fp',
    round: { calReply: { status: 204, response: '' } },
    outcome: 'causal_effect_unwitnessed:calibration_submission_unserved',
  },
]

describe('R3-05 corpus: r305-cal-submit-unserved-review-fp sealer pins', () => {
  const ID = 'r305-cal-submit-unserved-review-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${ID}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: { readonly confirmed: boolean; readonly outcome: string }
    }[]
  }

  for (const { id, round, outcome } of UNSERVED_SUBMISSION)
    test(id, () => assert.equal(verdict(request(round)), outcome))

  test('the case is a rejecting FP pinning the exact sealed request of every round', () => {
    assert.equal(corpus.id, ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.id),
      UNSERVED_SUBMISSION.map(r => r.id),
    )
    for (const [i, pin] of corpus.causalSealerPins.entries()) {
      const r = UNSERVED_SUBMISSION[i]!
      assert.deepEqual(pin.request, JSON.parse(JSON.stringify(request(r.round))), pin.id)
      assert.equal(pin.expected.outcome, r.outcome, pin.id)
      assert.equal(pin.expected.confirmed, pin.side === 'tp', pin.id)
    }
  })

  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => assert.equal(verdict(pin.request), pin.expected.outcome))
})
