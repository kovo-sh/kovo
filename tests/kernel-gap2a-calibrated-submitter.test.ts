/**
 * @kernel
 * Gap 2A W2 (`GAP2A-W2-CALIBRATED-SUBMITTER`, Move 6): an HTML action-button form write (`<button name="action"
 * value="approve">`) whose body never names the field it flips confirms a small-domain transition only through the
 * owner's own calibration of the identical declared form key and submitter on an independent owner-created entity,
 * with an exact directional match (`after_target === v_cal`), an inert post-control re-read and `after === after'`.
 * Every scenario below is a pin of the R3-05 corpus case `r305-gap2a-calibrated-submitter-fp` (`calibratedSubmitterPins`):
 * each rejecting pin is a clean twin of the one confirming pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateSmallDomainTransition,
  type SmallDomainOwnerRead,
  type SmallDomainProbeIntent,
  type SmallDomainTransitionWitness,
} from '../src/server/kernel/causal/transition-value.ts'
import type { CodecDocument, CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { decodeHtmlFormDocument } from '../src/server/kernel/causal/html-form-document.ts'

const CASE_ID = 'r305-gap2a-calibrated-submitter-fp'
const DECIDE = '["POST",null]'
const EDIT = '["POST","?edit"]'
const at = (form: string, name: string): CodecPath => [
  { kind: 'key', key: form },
  { kind: 'key', key: name },
]
const opt = (v: string, cur: string): string =>
  `<option value="${v}"${v === cur ? ' selected' : ''}>${v}</option>`

interface Page {
  readonly id: string
  readonly status?: string
  readonly priority?: string
  readonly decided?: string
  /** Extra attributes on the `approve` button (a `formaction` / `formmethod` override). */
  readonly approveAttrs?: string
  /** Drop the `approve` button from the decide form (declared only on the edit form instead). */
  readonly approveOnEdit?: boolean
  /** The decide form's raw `action` attribute (absent: the page's own URL). */
  readonly decideAction?: string
}

/** A request page: a self-posting decide form of action buttons and a separate edit form holding the status select. */
const page = (o: Page): string => {
  const approve = `<button name="action" value="approve"${o.approveAttrs ?? ''}>Approve</button>`
  const action = o.decideAction === undefined ? '' : ` action="${o.decideAction}"`
  return (
    `<!DOCTYPE html><form method="post"${action}><input type="hidden" name="id" value="${o.id}">` +
    `${o.approveOnEdit ? '' : approve}<button name="action" value="reject">Reject</button></form>` +
    `<form method="post" action="?edit"><input type="hidden" name="decided_at" value="${o.decided ?? ''}">` +
    `<select name="status">${['pending', 'approved', 'rejected'].map(v => opt(v, o.status ?? 'pending')).join('')}</select>` +
    (o.priority === undefined
      ? ''
      : `<select name="priority">${opt('low', o.priority)}${opt('high', o.priority)}</select>`) +
    `${o.approveOnEdit ? approve : ''}<button type="submit">Save</button></form>`
  )
}
const doc = (o: Page): CodecDocument => {
  const d = decodeHtmlFormDocument(page(o))
  assert.equal(d.kind, 'html_form', page(o))
  return d
}
const served = (o: Page, url = `/requests/${o.id}`): SmallDomainOwnerRead => ({
  kind: 'served',
  url,
  document: doc(o),
})
const T = { id: 'rq-7' } as const
const C = { id: 'rq-9' } as const
const FORM = { kind: 'form_urlencoded' } as const

type CalibratedIntent = Extract<
  SmallDomainProbeIntent,
  { readonly kind: 'calibrated_form_submitter' }
>

/** The confirming twin: the owner's `approve` on rq-9 reads `approved`; the probe's `approve` on rq-7 reads `approved`. */
function confirming(): SmallDomainTransitionWitness {
  const intent: CalibratedIntent = {
    kind: 'calibrated_form_submitter',
    body: { codec: FORM, text: 'id=rq-7&action=approve' },
    formKey: DECIDE,
    submitterName: 'action',
    submitterValue: 'approve',
    calibration: {
      principals: {
        targetOwner: 'usr-owner',
        calibrationCreator: 'usr-owner',
        calibrationSubmitter: 'usr-owner',
      },
      createResponse: doc(C),
      before: served(C),
      submission: { origin: 'http://app.test', method: 'POST', pathAndQuery: '/requests/rq-9' },
      body: { codec: FORM, text: 'id=rq-9&action=approve' },
      after: served({ ...C, status: 'approved', decided: 't2' }),
    },
    afterAgain: served({ ...T, status: 'approved', decided: 't3' }),
  }
  return {
    createResponse: doc(T),
    entityPath: at(DECIDE, 'id'),
    target: {
      kind: 'field',
      fieldPath: at(EDIT, 'status'),
      domain: { kind: 'enum', members: ['pending', 'approved', 'rejected'] },
    },
    ownerBefore: served(T),
    stability: { kind: 're_read', read: served(T) },
    ownerAfter: served({ ...T, status: 'approved', decided: 't3' }),
    postReads: [],
    intent,
    submission: {
      origin: 'http://app.test',
      method: 'POST',
      pathAndQuery: '/requests/rq-7',
      actorIds: ['usr-attacker'],
    },
  }
}

const withIntent = (
  w: SmallDomainTransitionWitness,
  patch: (i: CalibratedIntent) => CalibratedIntent,
): SmallDomainTransitionWitness => {
  assert.equal(w.intent.kind, 'calibrated_form_submitter')
  return { ...w, intent: patch(w.intent as CalibratedIntent) }
}
const withCal = (
  w: SmallDomainTransitionWitness,
  patch: Partial<CalibratedIntent['calibration']>,
): SmallDomainTransitionWitness =>
  withIntent(w, i => ({ ...i, calibration: { ...i.calibration, ...patch } }))
const withBody = (w: SmallDomainTransitionWitness, text: string): SmallDomainTransitionWitness =>
  withIntent(w, i => ({ ...i, body: { codec: FORM, text } }))

/** Every corpus scenario, as a mutation of the confirming twin. */
const SCENARIOS: Readonly<Record<string, () => SmallDomainTransitionWitness>> = {
  owner_calibrated_approve: confirming,
  wrong_direction_flip: () => {
    const w = confirming()
    const after = served({ ...T, status: 'rejected', decided: 't3' })
    return withIntent({ ...w, ownerAfter: after }, i => ({ ...i, afterAgain: after }))
  },
  undeclared_submitter_value: () =>
    withIntent(withBody(confirming(), 'id=rq-7&action=escalate'), i => ({
      ...i,
      submitterValue: 'escalate',
      calibration: { ...i.calibration, body: { codec: FORM, text: 'id=rq-9&action=escalate' } },
    })),
  submitter_declared_on_other_form: () => {
    const w = confirming()
    const moved = (o: Page): SmallDomainOwnerRead => served({ ...o, approveOnEdit: true })
    return withIntent(
      { ...w, ownerBefore: moved(T), stability: { kind: 're_read', read: moved(T) } },
      i => i,
    )
  },
  submitter_formaction_override: () => {
    const w = confirming()
    const over = served({ ...T, approveAttrs: ' formaction="/requests/rq-7/approve"' })
    return { ...w, ownerBefore: over, stability: { kind: 're_read', read: over } }
  },
  submitter_formmethod_override: () => {
    const w = confirming()
    const over = served({ ...T, approveAttrs: ' formmethod="get"' })
    return { ...w, ownerBefore: over, stability: { kind: 're_read', read: over } }
  },
  probe_line_not_submitter_target: () => {
    const w = confirming()
    return { ...w, submission: { ...w.submission, pathAndQuery: '/requests/rq-7/approve' } }
  },
  probe_method_not_submitter_method: () => {
    const w = confirming()
    return { ...w, submission: { ...w.submission, method: 'PUT' } }
  },
  intent_form_key_mismatch: () => withIntent(confirming(), i => ({ ...i, formKey: EDIT })),
  repeated_submitter_key: () => withBody(confirming(), 'id=rq-7&action=approve&action=approve'),
  conflicting_submitter_keys: () => withBody(confirming(), 'id=rq-7&action=reject&action=approve'),
  calibration_before_mismatch: () =>
    withCal(confirming(), { before: served({ ...C, status: 'rejected' }) }),
  calibration_not_owner_created: () =>
    withIntent(confirming(), i => ({
      ...i,
      calibration: {
        ...i.calibration,
        principals: { ...i.calibration.principals, calibrationCreator: 'usr-other' },
      },
    })),
  calibration_submitted_by_prober: () =>
    withIntent(confirming(), i => ({
      ...i,
      calibration: {
        ...i.calibration,
        principals: { ...i.calibration.principals, calibrationSubmitter: 'usr-attacker' },
      },
    })),
  calibration_is_target_entity: () =>
    withCal(confirming(), {
      createResponse: doc(T),
      before: served(T),
      after: served({ ...T, status: 'approved' }),
      submission: { origin: 'http://app.test', method: 'POST', pathAndQuery: '/requests/rq-7' },
      body: { codec: FORM, text: 'id=rq-7&action=approve' },
    }),
  calibration_no_transition: () => withCal(confirming(), { after: served(C) }),
  calibration_second_closed_flip: () =>
    withCal(confirming(), {
      before: served({ ...C, priority: 'low' }),
      after: served({ ...C, status: 'approved', priority: 'high' }),
    }),
  calibration_other_declared_form_key: () => {
    // An absolute action keys the decide form by its literal path: never identical across the two entities.
    const w = confirming()
    const abs = (o: Page): SmallDomainOwnerRead =>
      served({ ...o, decideAction: `/requests/${o.id}` })
    return withCal(w, { before: abs(C), after: abs({ ...C, status: 'approved' }) })
  },
  probe_body_selects_other_entity: () => withBody(confirming(), 'id=rq-9&action=approve'),
  control_not_inert: () => {
    const w = confirming()
    return {
      ...w,
      ownerBefore: served({ ...T, priority: 'low' }),
      stability: { kind: 're_read', read: served({ ...T, priority: 'high' }) },
      ownerAfter: served({ ...T, priority: 'high', status: 'approved' }),
    }
  },
  control_re_read_missing: () => ({ ...confirming(), stability: { kind: 'single_read' } }),
  unstable_after_again: () =>
    withIntent(confirming(), i => ({ ...i, afterAgain: served({ ...T, status: 'pending' }) })),
  target_second_closed_flip: () => {
    const w = confirming()
    const after = served({ ...T, status: 'approved', priority: 'high' })
    return withIntent(
      {
        ...w,
        ownerBefore: served({ ...T, priority: 'low' }),
        stability: { kind: 're_read', read: served({ ...T, priority: 'low' }) },
        ownerAfter: after,
      },
      i => ({ ...i, afterAgain: after }),
    )
  },
  json_probe_body: () =>
    withIntent(
      confirming(),
      i =>
        ({
          ...i,
          body: { codec: { kind: 'json' }, text: '{"id":"rq-7","action":"approve"}' },
        }) as unknown as CalibratedIntent,
    ),
  json_text_under_form_codec: () => withBody(confirming(), '{"id":"rq-7","action":"approve"}'),
  json_owner_reads: () => {
    const w = confirming()
    const json = (status: string): SmallDomainOwnerRead => ({
      kind: 'served',
      url: '/requests/rq-7',
      document: { kind: 'json', root: { id: 'rq-7', status } },
    })
    return {
      ...w,
      createResponse: { kind: 'json', root: { id: 'rq-7' } },
      entityPath: [{ kind: 'key', key: 'id' }],
      target: {
        ...w.target,
        fieldPath: [{ kind: 'key', key: 'status' }],
      } as SmallDomainTransitionWitness['target'],
      ownerBefore: json('pending'),
      stability: { kind: 're_read', read: json('pending') },
      ownerAfter: json('approved'),
    }
  },
}

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly scenario: string
  readonly expected:
    | { readonly confirmed: true }
    | { readonly confirmed: false; readonly reject: string }
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly calibratedSubmitterPins: readonly Pin[]
}

describe('Gap 2A W2: owner-calibrated HTML action-button submitter witness', () => {
  test('the corpus case is a rejecting FP with a confirming twin and every scenario resolvable', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    const tp = corpus.calibratedSubmitterPins.filter(p => p.side === 'tp')
    assert.deepEqual(
      tp.map(p => p.scenario),
      ['owner_calibrated_approve'],
    )
    for (const p of corpus.calibratedSubmitterPins) {
      assert.ok(p.scenario in SCENARIOS, `${p.id}: unknown scenario ${p.scenario}`)
      assert.equal(p.side === 'tp', p.expected.confirmed, p.id)
    }
    assert.deepEqual(
      new Set(corpus.calibratedSubmitterPins.map(p => p.scenario)),
      new Set(Object.keys(SCENARIOS)),
    )
  })
  for (const pin of corpus.calibratedSubmitterPins) {
    test(`${pin.side} ${pin.id}`, () => {
      const r = evaluateSmallDomainTransition(SCENARIOS[pin.scenario]!())
      assert.deepEqual(
        r,
        pin.expected.confirmed
          ? { ok: true, target: 'field' }
          : { ok: false, reject: pin.expected.reject },
      )
    })
  }
  test('decoder: enabled named submitters are declared on their own form; disabled / unlabeled ones are not', () => {
    const d = decodeHtmlFormDocument(
      '<form method="post"><button name="a" value="x">X</button><button name="a">E</button>' +
        '<button name="a" value="d" disabled>D</button><button type="button" name="a" value="b">B</button>' +
        '<input type="submit" name="s" value="go"><input type="submit" name="u"><button value="n">N</button></form>',
    )
    assert.equal(d.kind, 'html_form')
    if (d.kind !== 'html_form') return
    assert.deepEqual(d.forms[0]?.submitters, [
      { name: 'a', value: 'x' },
      { name: 'a', value: '' },
      { name: 's', value: 'go' },
    ])
    assert.deepEqual(d.controls, [])
  })
  test('a shared absolute action confirms only when its body names each cycle’s own entity handle', () => {
    const w = confirming()
    const abs = (o: Page): SmallDomainOwnerRead => served({ ...o, decideAction: '/decide' })
    const KEY = '["POST","/decide"]'
    const shared: SmallDomainTransitionWitness = withIntent(
      {
        ...w,
        createResponse: doc({ ...T, decideAction: '/decide' }),
        entityPath: at(KEY, 'id'),
        ownerBefore: abs(T),
        stability: { kind: 're_read', read: abs(T) },
        ownerAfter: abs({ ...T, status: 'approved' }),
        submission: { ...w.submission, pathAndQuery: '/decide' },
      },
      i => ({
        ...i,
        formKey: KEY,
        afterAgain: abs({ ...T, status: 'approved' }),
        calibration: {
          ...i.calibration,
          createResponse: doc({ ...C, decideAction: '/decide' }),
          before: abs(C),
          after: abs({ ...C, status: 'approved' }),
          submission: { ...i.calibration.submission, pathAndQuery: '/decide' },
        },
      }),
    )
    assert.deepEqual(evaluateSmallDomainTransition(shared), { ok: true, target: 'field' })
    assert.deepEqual(evaluateSmallDomainTransition(withBody(shared, 'action=approve')), {
      ok: false,
      reject: 'probe_entity_unbound',
    })
    assert.deepEqual(
      evaluateSmallDomainTransition(
        withIntent(shared, i => ({
          ...i,
          calibration: { ...i.calibration, body: { codec: FORM, text: 'id=rq-7&action=approve' } },
        })),
      ),
      { ok: false, reject: 'calibration_entity_unbound' },
    )
  })
  test('the confirming twin still confirms when the field sits in the submitted form itself', () => {
    const one = (o: Page): string =>
      `<!DOCTYPE html><form method="post"><input type="hidden" name="id" value="${o.id}">` +
      `<select name="status">${['pending', 'approved'].map(v => opt(v, o.status ?? 'pending')).join('')}</select>` +
      '<button name="action" value="approve">A</button></form>'
    const read = (o: Page): SmallDomainOwnerRead => ({
      kind: 'served',
      url: `/requests/${o.id}`,
      document: decodeHtmlFormDocument(one(o)),
    })
    const w = confirming()
    const after = read({ ...T, status: 'approved' })
    const x = withIntent(
      {
        ...w,
        createResponse:
          read(T).kind === 'served'
            ? (read(T) as { document: CodecDocument }).document
            : w.createResponse,
        target: {
          kind: 'field',
          fieldPath: at(DECIDE, 'status'),
          domain: { kind: 'enum', members: ['pending', 'approved'] },
        },
        ownerBefore: read(T),
        stability: { kind: 're_read', read: read(T) },
        ownerAfter: after,
      },
      i => ({
        ...i,
        body: { codec: FORM, text: 'id=rq-7&status=pending&action=approve' },
        afterAgain: after,
        calibration: {
          ...i.calibration,
          createResponse: (read(C) as { document: CodecDocument }).document,
          before: read(C),
          after: read({ ...C, status: 'approved' }),
          body: { codec: FORM, text: 'id=rq-9&status=pending&action=approve' },
        },
      }),
    )
    assert.deepEqual(evaluateSmallDomainTransition(x), { ok: true, target: 'field' })
  })
})
