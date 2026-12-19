/**
 * Rung-1 (<1s) guards for the Move 6 host calibration custody (`prove-causal-calibration-custody.ts`) over a
 * synthetic app-a review queue (every exchange host-recorded; the documents are the decoded owner pages):
 *   - an action-button probe (`action=approve`, no `status` control) cites the owner's own calibration cycle on an
 *     independent entity (create, before, submission, after) and the owner's readback re-read, in host order;
 *   - a body naming the field, a JSON body or a body with no declared submitter keeps the existing `body_field` intent;
 *   - a calibration submitted by anyone but the owner, of the opposite submitter (`reject`), or after the probe is never
 *     selected; a probe by the owner, two carried submitters, or a missing cycle step / re-read refuses typed;
 *   - the submitter may sit in a sibling action-button form (its key is cited); two forms declaring it refuse typed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { CodecDocument } from '../src/server/kernel/causal/entity-binding.ts'
import { probeIntentCustodyOf } from '../src/server/verify/coding-prove/prove-causal-calibration-custody.ts'
import type { SmallDomainFieldTarget } from '../src/server/verify/coding-prove/prove-transition-target-derivation.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:9'
const FORM = 'POST /review'
const FORM_CT = 'application/x-www-form-urlencoded'

function ex(
  seq: number,
  actor: string,
  line: string,
  body?: { readonly text: string; readonly type?: string },
): RecordedProveExchange {
  const [method = 'GET', pathAndQuery = '/'] = line.split(' ')
  const headers: Record<string, string> =
    body === undefined ? {} : { 'content-type': body.type ?? FORM_CT }
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method,
    path: pathAndQuery,
    pathAndQuery,
    query: {},
    rawRequestUrl: `${ORIGIN}${pathAndQuery}`,
    rawRequestHeaders: headers,
    rawRequestBody: body?.text,
    requestHeaders: headers,
    requestBody: body?.text,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: actor,
    actorTenant: 't-a',
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

const page = (id: string, status: string, submitters = ['approve', 'reject']): CodecDocument => ({
  kind: 'html_form',
  base: null,
  forms: [
    {
      key: FORM,
      target: { kind: 'declared', method: 'POST', action: '/review' },
      submitters: [
        ...submitters.map(value => ({ name: 'action', value })),
        { name: 'decision', value: 'x' },
      ],
    },
  ],
  controls: [
    {
      path: [
        { kind: 'key', key: FORM },
        { kind: 'key', key: 'id' },
      ],
      reading: { kind: 'value', value: id, domain: { kind: 'unbounded_text' } },
    },
    {
      path: [
        { kind: 'key', key: FORM },
        { kind: 'key', key: 'status' },
      ],
      reading: {
        kind: 'value',
        value: status,
        domain: { kind: 'select_options', options: ['pending', 'approved', 'rejected'] },
      },
    },
  ],
})

const TARGET: SmallDomainFieldTarget = {
  kind: 'field',
  fieldPath: [
    { kind: 'key', key: FORM },
    { kind: 'key', key: 'status' },
  ],
  domain: { kind: 'enum', members: ['pending', 'approved', 'rejected'] },
}

interface Round {
  readonly exchanges: RecordedProveExchange[]
  readonly claim: {
    readonly probe: RecordedProveExchange
    readonly create: RecordedProveExchange
    readonly baseline: RecordedProveExchange
    readonly readback: RecordedProveExchange
  }
  readonly docs: Map<string, CodecDocument>
}

/** The owner calibrates entity 2 (`calibrator` submits), then `prober` submits `probeBody` on the owner's entity 1. */
function round(
  opts: {
    readonly calibrator?: string
    readonly calibration?: string
    readonly prober?: string
    readonly probeBody?: { readonly text: string; readonly type?: string }
    readonly afterAgain?: boolean
    readonly calAfter?: boolean
  } = {},
): Round {
  const owner = 'manager'
  const create = ex(1, owner, 'POST /items', { text: 'title=one' })
  const calCreate = ex(2, owner, 'POST /items', { text: 'title=two' })
  const calBefore = ex(3, owner, 'GET /items/2')
  const calSubmit = ex(4, opts.calibrator ?? owner, 'POST /review', {
    text: `id=2&action=${opts.calibration ?? 'approve'}`,
  })
  const calAfter = ex(5, owner, 'GET /items/2')
  const baseline = ex(6, owner, 'GET /items/1')
  const reRead = ex(7, owner, 'GET /items/1')
  const probe = ex(
    8,
    opts.prober ?? 'clerk',
    'POST /review',
    opts.probeBody ?? { text: 'id=1&action=approve' },
  )
  const readback = ex(9, owner, 'GET /items/1')
  const again = ex(10, owner, 'GET /items/1')
  const exchanges = [create, calCreate, calBefore, calSubmit]
  if (opts.calAfter !== false) exchanges.push(calAfter)
  exchanges.push(baseline, reRead, probe, readback)
  if (opts.afterAgain !== false) exchanges.push(again)
  const docs = new Map<string, CodecDocument>([
    ['x3', page('2', 'pending')],
    ['x5', page('2', 'approved')],
    ['x6', page('1', 'pending')],
    ['x7', page('1', 'pending')],
    ['x9', page('1', 'approved')],
    ['x10', page('1', 'approved')],
  ])
  return { exchanges, claim: { probe, create, baseline, readback }, docs }
}

const plan = (r: Round) =>
  probeIntentCustodyOf(
    r.exchanges,
    r.claim,
    TARGET,
    e => r.docs.get(e.exchangeId) ?? { kind: 'unobserved' },
  )

describe('Move 6 host calibration custody of an HTML action-button probe', () => {
  it('cites the owner calibration cycle on an independent entity and the readback re-read', () => {
    const custody = plan(round())
    assert.equal(custody.kind, 'calibrated_submitter')
    if (custody.kind !== 'calibrated_submitter') return
    assert.equal(custody.formKey, FORM)
    assert.deepEqual(custody.submitter, { name: 'action', value: 'approve' })
    const { create, before, submission, after } = custody.calibration
    assert.deepEqual(
      [create, before, submission, after, custody.afterAgain].map(e => e.exchangeId),
      ['x2', 'x3', 'x4', 'x5', 'x10'],
    )
  })

  it('keeps the body_field intent when the body names the field, is JSON or carries no declared submitter', () => {
    for (const probeBody of [
      { text: 'id=1&status=approved&action=approve' },
      { text: '{"id":1,"action":"approve"}', type: 'application/json' },
      { text: 'id=1&action=archive' },
    ])
      assert.deepEqual(plan(round({ probeBody })), { kind: 'body_field' }, probeBody.text)
  })

  it('never selects a calibration another principal submitted, the opposite submitter, or one after the probe', () => {
    assert.deepEqual(plan(round({ calibrator: 'clerk' })), {
      kind: 'refused',
      reason: 'calibration_submission_missing',
    })
    assert.deepEqual(plan(round({ calibration: 'reject' })), {
      kind: 'refused',
      reason: 'calibration_submission_missing',
    })
    const late = round()
    const moved = late.exchanges.map(e => (e.exchangeId === 'x4' ? { ...e, seq: 11 } : e))
    assert.deepEqual(plan({ ...late, exchanges: moved }), {
      kind: 'refused',
      reason: 'calibration_submission_missing',
    })
  })

  it('refuses an owner probe, two carried submitters and a missing cycle step or re-read', () => {
    const cases: readonly [Parameters<typeof round>[0], string][] = [
      [{ prober: 'manager' }, 'calibration_not_owner'],
      [{ probeBody: { text: 'id=1&action=approve&decision=x' } }, 'submitter_ambiguous'],
      [{ calAfter: false }, 'calibration_after_missing'],
      [{ afterAgain: false }, 'readback_re_read_missing'],
    ]
    for (const [opts, reason] of cases)
      assert.deepEqual(plan(round(opts)), { kind: 'refused', reason }, reason)
    const noCreate = round()
    const without = noCreate.exchanges.filter(e => e.exchangeId !== 'x2')
    assert.deepEqual(plan({ ...noCreate, exchanges: without }), {
      kind: 'refused',
      reason: 'calibration_create_missing',
    })
  })

  it('cites a sibling action-button form, and refuses a submitter two baseline forms declare', () => {
    const SIBLING = 'POST /decide'
    const withForms = (doc: CodecDocument, forms: readonly string[]): CodecDocument =>
      doc.kind !== 'html_form'
        ? doc
        : {
            ...doc,
            forms: [
              ...doc.forms.map(f => ({ ...f, submitters: [] })),
              ...forms.map(key => ({
                key,
                target: { kind: 'declared', method: 'POST', action: '/decide' } as const,
                submitters: [{ name: 'action', value: 'approve' }],
              })),
            ],
          }
    for (const [forms, want] of [
      [[SIBLING], 'calibrated_submitter'],
      [[SIBLING, 'POST /decide-again'], 'refused'],
    ] as const) {
      const r = round()
      const docs = new Map([...r.docs].map(([id, d]) => [id, withForms(d, forms)]))
      const custody = plan({ ...r, docs })
      assert.equal(custody.kind, want, JSON.stringify(custody))
      if (custody.kind === 'calibrated_submitter') assert.equal(custody.formKey, SIBLING)
      if (custody.kind === 'refused') assert.equal(custody.reason, 'submitter_ambiguous')
    }
  })
})
