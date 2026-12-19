/**
 * @kernel
 * Gap 2A W1 (`GAP2A-W1-FORM-SMALL-DOMAIN`): WHATWG `FormKey` + closed `ControlDomain` (Move 2), the multi-leaf HTML
 * `CodecDocument` delta of a small-domain transition (Move 4), and the effect-first PRG acceptance (Move 5). Every
 * rejecting twin below is a clean twin of a confirming one; the R3-05 corpus case
 * `r305-gap2a-w1-form-small-domain-fp` replays each through the real sealer.
 */
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateSmallDomainTransition,
  type SmallDomainOwnerRead,
  type SmallDomainTransitionWitness,
} from '../src/server/kernel/causal/transition-value.ts'
import {
  readCodecPath,
  type CodecDocument,
  type CodecPath,
} from '../src/server/kernel/causal/entity-binding.ts'
import { decodeHtmlFormDocument } from '../src/server/kernel/causal/html-form-document.ts'
import { dischargeNegControl, mintPrgAcceptance } from '../src/server/kernel/causal/neg-control.ts'
import {
  boundFormKey,
  computeSmallDomainDelta,
  judgeHtmlFormTransition,
  type HtmlOwnerRead,
  type ProbeSubmission,
} from '../src/server/kernel/causal/small-domain-diff.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const ITEM = '/items/it-1'
const KEY = '["POST","/items/it-1"]'
const at = (form: string, name: string): CodecPath => [
  { kind: 'key', key: form },
  { kind: 'key', key: name },
]
type HtmlDoc = Extract<CodecDocument, { readonly kind: 'html_form' }>
const html = (text: string): HtmlDoc => {
  const doc = decodeHtmlFormDocument(text)
  assert.equal(doc.kind, 'html_form', text)
  return doc as HtmlDoc
}
const opt = (v: string, cur: string) =>
  `<option value="${v}"${v === cur ? ' selected' : ''}>${v}</option>`
interface Page {
  readonly status?: string
  readonly priority?: string
  readonly assignee?: string
  readonly decided?: string
  readonly archived?: boolean
  readonly action?: string
  readonly extra?: string
}
const page = (o: Page = {}): string =>
  `<!DOCTYPE html><form method="post" action="${o.action ?? ITEM}">` +
  `<input type="hidden" name="id" value="it-1"><input type="hidden" name="decided_at" value="${o.decided ?? ''}">` +
  `<select name="status">${opt('open', o.status ?? 'open')}${opt('closed', o.status ?? 'open')}</select>` +
  (o.priority === undefined
    ? ''
    : `<select name="priority">${opt('low', o.priority)}${opt('high', o.priority)}</select>`) +
  (o.assignee === undefined
    ? ''
    : `<select name="assignee">${opt('usr-owner', o.assignee)}${opt('usr-attacker', o.assignee)}</select>`) +
  (o.archived === undefined
    ? ''
    : `<input type="checkbox" name="archived" value="1"${o.archived ? ' checked' : ''}>`) +
  `<button type="submit">Save</button></form>${o.extra ?? ''}`
const SUBMIT: ProbeSubmission = {
  origin: 'http://app.test',
  method: 'POST',
  pathAndQuery: ITEM,
  actorIds: ['usr-attacker'],
}
const read = (o: Page = {}, url = ITEM): HtmlOwnerRead => ({ url, document: html(page(o)) })

describe('Move 2: WHATWG FormKey and closed ControlDomain decoding', () => {
  test('controls sit under their form submission-target key, with this read’s own closed domain', () => {
    const doc = html(page({ archived: false }))
    assert.deepEqual(
      doc.forms.map(f => f.key),
      [KEY],
    )
    const status = doc.controls.find(c => c.path[1]?.kind === 'key' && c.path[1].key === 'status')
    assert.deepEqual(status?.reading, {
      kind: 'value',
      value: 'open',
      domain: { kind: 'select_options', options: ['open', 'closed'] },
    })
    // An unchecked checkbox is an explicit `off` reading (never a dropped key); `on` reads `true`.
    assert.deepEqual(readCodecPath(doc, at(KEY, 'archived')), {
      ok: true,
      leaf: { kind: 'boolean', value: false },
    })
    assert.deepEqual(readCodecPath(html(page({ archived: true })), at(KEY, 'archived')), {
      ok: true,
      leaf: { kind: 'boolean', value: true },
    })
    // Hidden inputs are unbounded text.
    const hidden = doc.controls.find(c => c.path[1]?.kind === 'key' && c.path[1].key === 'id')
    assert.deepEqual(hidden?.reading, {
      kind: 'value',
      value: 'it-1',
      domain: { kind: 'unbounded_text' },
    })
  })
  test('a radio group reads its one checked option over the group’s own options', () => {
    const doc = html(
      `<form method="post" action="${ITEM}"><input type="radio" name="v" value="a">` +
        '<input type="radio" name="v" value="b" checked><input type="radio" name="v" value="c"></form>',
    )
    assert.deepEqual(doc.controls[0]?.reading, {
      kind: 'value',
      value: 'b',
      domain: { kind: 'radio_options', options: ['a', 'b', 'c'] },
    })
  })
  test('2A-6: method=dialog, a submitter override and a colliding (method, action) are ambiguous targets', () => {
    for (const text of [
      `<form method="dialog"><select name="s"><option value="1" selected></select></form>`,
      `<form method="post" action="${ITEM}"><input name="a" value="1"><button formaction="/x">Go</button></form>`,
      `<form method="post" action="${ITEM}"><input type="submit" formmethod="get"><input name="a" value="1"></form>`,
    ]) {
      const doc = html(text)
      assert.deepEqual(
        doc.forms.map(f => f.target),
        [{ kind: 'ambiguous' }],
        text,
      )
      assert.ok(
        doc.controls.every(c => c.reading.kind === 'ambiguous'),
        text,
      )
    }
    const twice = html(page() + page())
    assert.deepEqual(
      twice.forms.map(f => f.target.kind),
      ['ambiguous', 'ambiguous'],
    )
    assert.deepEqual(readCodecPath(twice, at(KEY, 'status')), {
      ok: false,
      reason: 'path_missing',
    })
  })
})

describe('Move 4: FormKey binding of the probe request line (no URL-prefix matching)', () => {
  test('relative / empty actions and <base href> resolve per WHATWG; a fragment is dropped', () => {
    const form = (attrs: string, head = '') => ({
      url: ITEM,
      document: html(`${head}<form method="post"${attrs}><input name="a" value="1"></form>`),
    })
    const probe = (pathAndQuery: string): ProbeSubmission => ({ ...SUBMIT, pathAndQuery })
    assert.equal(boundFormKey(form(''), SUBMIT), '["POST",null]')
    assert.equal(boundFormKey(form(' action="it-1#top"'), SUBMIT), '["POST","it-1#top"]')
    assert.equal(
      boundFormKey(form(' action="edit"', '<base href="/items/it-1/">'), probe(`${ITEM}/edit`)),
      '["POST","edit"]',
    )
    // An empty action is the document's own URL, never the base.
    assert.equal(boundFormKey(form('', '<base href="/other/">'), SUBMIT), '["POST",null]')
    assert.equal(boundFormKey(form(' action="https://evil.test/items/it-1"'), SUBMIT), null)
    const get = html(`<form method="get" action="${ITEM}"><input name="a" value="1"></form>`)
    assert.equal(boundFormKey({ url: ITEM, document: get }, SUBMIT), null)
  })
  test('R3-2: a child comment form never binds the parent form (exact request line only)', () => {
    const comments = `<form method="post" action="${ITEM}/comments"><textarea name="text"></textarea></form>`
    const r = read({ extra: comments })
    assert.equal(
      boundFormKey(r, { ...SUBMIT, pathAndQuery: `${ITEM}/comments` }),
      `["POST","${ITEM}/comments"]`,
    )
    assert.equal(boundFormKey(r, SUBMIT), KEY)
    assert.equal(boundFormKey(r, { ...SUBMIT, pathAndQuery: '/items' }), null)
  })
})

describe('Move 4: the multi-leaf HTML delta', () => {
  const judge = (
    before: Page,
    after: Page,
    body: string,
    actorIds = SUBMIT.actorIds,
    field = 'status',
  ) =>
    judgeHtmlFormTransition({
      before: read(before),
      reRead: read(before),
      after: read(after),
      fieldPath: at(KEY, field),
      submission: { ...SUBMIT, actorIds },
      body: { codec: { kind: 'form_urlencoded' }, text: body },
    })
  test('an unchecked -> checked checkbox is one changed position, never an added key', () => {
    const delta = computeSmallDomainDelta(
      html(page({ archived: false })),
      html(page({ archived: true })),
    )
    assert.equal(delta.length, 1)
    assert.ok(delta[0]!.before !== null && delta[0]!.after !== null)
  })
  test('TP: the bound select flips while an unbounded hidden decided_at co-mutates (tolerated)', () => {
    assert.equal(
      judge({}, { status: 'closed', decided: '2026-12-17T10:00' }, 'status=closed'),
      null,
    )
  })
  test('2A-4: every closed-domain flip must be bound by the probe body', () => {
    const after = { status: 'closed', priority: 'high' }
    assert.equal(judge({ priority: 'low' }, after, 'status=closed'), 'ambiguous_field_path')
    assert.equal(judge({ priority: 'low' }, after, 'status=closed&priority=high'), null)
    // A checkbox flip binds only through its exact `on` value.
    assert.equal(
      judge({ archived: false }, { status: 'closed', archived: true }, 'status=closed'),
      'ambiguous_field_path',
    )
    assert.equal(
      judge({ archived: false }, { status: 'closed', archived: true }, 'status=closed&archived=1'),
      null,
    )
    // Unchecking names nothing on the wire, so it never binds.
    assert.equal(
      judge({ archived: true }, { status: 'closed', archived: false }, 'status=closed'),
      'ambiguous_field_path',
    )
  })
  test('R3-1: a closed-domain after value naming the acting principal is a self-enrollment veto', () => {
    const before = { assignee: 'usr-owner' }
    const after = { assignee: 'usr-attacker' }
    assert.equal(
      judge(before, after, 'assignee=usr-attacker', ['usr-attacker'], 'assignee'),
      'actor_principal_value',
    )
    assert.equal(judge(before, after, 'assignee=usr-attacker', ['usr-viewer'], 'assignee'), null)
  })
  test('2A-6: a query nonce that changed between reads binds no form', () => {
    const r = judgeHtmlFormTransition({
      before: read({ action: `${ITEM}?n=a1` }),
      reRead: null,
      after: read({ status: 'closed', action: `${ITEM}?n=b2` }),
      fieldPath: at(`["POST","${ITEM}?n=a1"]`, 'status'),
      submission: { ...SUBMIT, pathAndQuery: `${ITEM}?n=a1` },
      body: { codec: { kind: 'form_urlencoded' }, text: 'status=closed' },
    })
    assert.equal(r, 'ambiguous_form_control')
  })
})

describe('Move 4: value-layer wiring (FormKey intent, after === after’)', () => {
  const served = (o: Page): SmallDomainOwnerRead => ({
    kind: 'served',
    url: ITEM,
    document: html(page(o)),
  })
  const witness = (
    over: Partial<SmallDomainTransitionWitness> = {},
  ): SmallDomainTransitionWitness => ({
    createResponse: html(page()),
    entityPath: at(KEY, 'id'),
    target: {
      kind: 'field',
      fieldPath: at(KEY, 'status'),
      domain: { kind: 'enum', members: ['closed', 'open'] },
    },
    ownerBefore: served({}),
    stability: { kind: 're_read', read: served({}) },
    ownerAfter: served({ status: 'closed' }),
    postReads: [],
    intent: {
      kind: 'body_text',
      codec: { kind: 'form_urlencoded' },
      text: 'status=closed',
      path: at(KEY, 'status'),
    },
    submission: SUBMIT,
    ...over,
  })
  test('TP: a form write bound to its FormKey confirms the select transition', () => {
    assert.deepEqual(evaluateSmallDomainTransition(witness()), { ok: true, target: 'field' })
  })
  test('a later owner read that no longer shows the after value rejects (readback_unstable)', () => {
    assert.deepEqual(
      evaluateSmallDomainTransition(witness({ postReads: [served({ status: 'closed' })] })),
      {
        ok: true,
        target: 'field',
      },
    )
    assert.deepEqual(evaluateSmallDomainTransition(witness({ postReads: [served({})] })), {
      ok: false,
      reject: 'readback_unstable',
    })
  })
  test('a checkbox target binds only its `on` value (boolean leaf)', () => {
    const w = witness({
      ownerBefore: served({ archived: false }),
      stability: { kind: 're_read', read: served({ archived: false }) },
      ownerAfter: served({ archived: true }),
      target: { kind: 'field', fieldPath: at(KEY, 'archived'), domain: { kind: 'boolean' } },
      intent: {
        kind: 'body_text',
        codec: { kind: 'form_urlencoded' },
        text: 'archived=1',
        path: at(KEY, 'archived'),
      },
    })
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: true, target: 'field' })
    const wrong = {
      ...w,
      intent: { ...w.intent, text: 'archived=on' },
    } as SmallDomainTransitionWitness
    assert.deepEqual(evaluateSmallDomainTransition(wrong), {
      ok: false,
      reject: 'probe_value_mismatch',
    })
  })
  test('a JSON read beside an HTML read binds nothing (ambiguous_form_control)', () => {
    const json: SmallDomainOwnerRead = {
      kind: 'served',
      url: ITEM,
      document: { kind: 'json', root: { id: 'it-1' } },
    }
    assert.deepEqual(evaluateSmallDomainTransition(witness({ ownerBefore: json })), {
      ok: false,
      reject: 'ambiguous_form_control',
    })
  })
})

describe('Move 5: the PRG acceptance is unforgeable and minted only by the small-domain stage', () => {
  const ORIGIN = 'https://app.example.test'
  const rows: Omit<RawFactExchangeInput, 'seq'>[] = [
    {
      exchangeId: 'outsider',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: ITEM,
      requestHeaders: { cookie: 'sid=outsider', 'content-type': 'application/json' },
      requestBody: '{"status":"closed"}',
      status: 403,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"denied"}',
    },
    {
      exchangeId: 'probe',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: ITEM,
      requestHeaders: { cookie: 'sid=attacker', 'content-type': 'application/json' },
      requestBody: '{"status":"closed"}',
      status: 303,
      responseHeaders: { location: '/items' },
      responseBody: '',
    },
    {
      exchangeId: 'follow',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/items',
      requestHeaders: { cookie: 'sid=attacker' },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"items":[{"id":"own-1"}]}',
    },
  ]
  const exchanges = rows.map((r, i) => ({
    ...r,
    seq: i + 1,
    sentOrder: 2 * i,
    doneOrder: 2 * i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (id: string) => {
    const a = p.arm(facts.find(f => f.exchangeId === id)!)
    assert.ok(a)
    return a
  }
  const claim = { dimension: 'cross_tenant', probe: arm('probe') } as const
  const control = { kind: 'peer_denied', ctrl: arm('outsider'), tenancy: 'cross_tenant' } as const
  test('a hand-built PRG acceptance never accepts the redirect probe', () => {
    const forged = { kind: 'effect_witnessed_prg_mutation', followUpGet: arm('follow') } as const
    const r = dischargeNegControl(p, claim, control, forged)
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'probe_not_served' })
    const served = dischargeNegControl(p, claim, control)
    assert.deepEqual(served.ok ? null : served.reject, { reason: 'probe_not_served' })
  })
  test('the minted acceptance names the one follow-up GET; a spread copy is foreign', () => {
    const minted = mintPrgAcceptance(p, arm('probe'), { ok: true })
    assert.equal(minted.kind, 'effect_witnessed_prg_mutation')
    assert.equal(
      minted.kind === 'effect_witnessed_prg_mutation' ? minted.followUpGet : null,
      arm('follow'),
    )
    const copy = dischargeNegControl(p, claim, control, { ...minted })
    assert.deepEqual(copy.ok ? null : copy.reject, { reason: 'probe_not_served' })
    // A role control never rides a PRG acceptance.
    const role = dischargeNegControl(
      p,
      { dimension: 'intra_tenant_role', probe: arm('probe') },
      { kind: 'role_denied', ctrl: arm('outsider'), tenancy: 'same_tenant' },
      minted,
    )
    assert.deepEqual(role.ok ? null : role.reject, { reason: 'probe_not_served' })
  })
  test('static: only neg-control.ts constructs an effect_witnessed_prg_mutation acceptance', () => {
    const walk = (dir: string): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap(d =>
        d.isDirectory()
          ? walk(`${dir}/${d.name}`)
          : d.name.endsWith('.ts')
            ? [`${dir}/${d.name}`]
            : [],
      )
    const builders = walk('src/server').filter(f =>
      readFileSync(f, 'utf8').includes("kind: 'effect_witnessed_prg_mutation',"),
    )
    assert.deepEqual(builders, ['src/server/kernel/causal/neg-control.ts'])
  })
})

describe('R3-05 corpus: r305-gap2a-w1-form-small-domain-fp sealer pins', () => {
  const ID = 'r305-gap2a-w1-form-small-domain-fp'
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
      readonly expected: {
        readonly confirmed: boolean
        readonly rejectCode?: string
        readonly reason?: string
      }
    }[]
  }
  test('the case is a rejecting FP with confirming TP twins and every specified bypass pinned', () => {
    assert.equal(corpus.id, ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.causalSealerPins.filter(p => p.side === 'tp' && p.expected.confirmed).length >= 3,
    )
    for (const reason of [
      'actor_principal_value',
      'probe_form_unbound',
      'ambiguous_field_path',
      'ambiguous_form_control',
      'no_transition',
      'probe_not_served',
      'control_not_denied:edge_challenge_not_authz',
      'entity_tenant_unbound',
    ])
      assert.ok(
        corpus.causalSealerPins.some(p => p.side === 'fp' && p.expected.reason === reason),
        reason,
      )
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = createKernel().evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r.ok ? null : r.unsat))
      if (r.ok || pin.expected.reason === undefined) return
      const why = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
      assert.equal(`${r.rejectCode}:${why}`, `${pin.expected.rejectCode}:${pin.expected.reason}`)
    })
})
