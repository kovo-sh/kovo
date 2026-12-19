/**
 * @kernel
 * CC-R3 Kernel 2/4 (Canary-Less R3 Item 8), Rung 1 (<1s, $0), defensive QA verification only: in-process sealed
 * fixtures, no network.
 *
 * 1. `htmlDomTextById` (`core/http/html-wire-codec.ts`): the text of the ONE live element whose `id` is named, read only
 *    on explicit opt-in; duplicate, non-leaf, void, unterminated or undecodable elements read nothing.
 * 2. The opt-in `html_dom_text` small-domain target, end to end (`kernel.evaluateCausalProof`): a JSON write the owner's
 *    HTML page shows in one element's text confirms; every clean twin (duplicate id, outside the members, unchanged,
 *    mismatched or repeated intent, reverted later read, served outsider, a non-opted-in field over the same pages)
 *    stays unconfirmed; a probe on another resource key (the entity's comments sub-resource) never binds the page.
 * 3. `OWN_TARGET_DELTA` lifted off the `rest_resource` bar: a REST delete whose owner readback is a wire-credited `404`
 *    now confirms; the twin whose probe addresses another object of the entity, a served outsider and a body-bearing
 *    delete stay unconfirmed, and a REST field transition still owes the exact JSON delta.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { htmlDomTextById } from '../src/server/core/http/html-wire-codec.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const ITEM = '/api/items/it-1'
const PAGE = '/items/it-1'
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
const readItem = (status = 200, body: unknown = BASE, path = ITEM): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane('owner'),
  ...res(status, status === 200 ? body : { error: 'not_found' }),
})
const write = (
  method: string,
  who: string | null,
  status: number,
  body: unknown | null,
  path = ITEM,
): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: {
    ...plane(who),
    ...(body === null ? {} : { 'content-type': 'application/json' }),
  },
  ...(body === null ? {} : { requestBody: JSON.stringify(body) }),
  ...res(status, status < 300 ? { ok: true, id: 'it-1' } : { error: 'denied' }),
})

const ledgerOf = (steps: readonly Step[]): RawFactExchangeInput[] =>
  steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 }))

type Effect = Extract<
  Extract<CausalProofRequest, { readonly family: 'small_domain_transition' }>['effect'],
  { readonly kind: 'small_domain_transition' }
>

function request(steps: readonly Step[], effect: Partial<Effect>): CausalProofRequest {
  const handle = (value: string) => ({ kind: 'string', value }) as const
  return {
    family: 'small_domain_transition',
    ledger: ledgerOf(steps),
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
      target: { kind: 'existence' },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'none' },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
      ...effect,
    },
  }
}

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const verdictOf = (r: CausalProofFacadeResult): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('htmlDomTextById (opt-in DOM text codec)', () => {
  const read = (html: string, id = 'state') => htmlDomTextById(html, id)
  test('reads the one leaf element, decoding exact character references and trimming ASCII space', () => {
    assert.deepEqual(read('<p>x</p><span id="state">\n  open  </span>'), {
      kind: 'text',
      value: 'open',
    })
    assert.deepEqual(read('<b id=state>a &amp; b</b>'), { kind: 'text', value: 'a & b' })
    assert.deepEqual(read('<b id="st&#97;te">on</b>'), { kind: 'text', value: 'on' })
    assert.deepEqual(read('<b id=state>&copy; open&nbsp;</b>'), {
      kind: 'text',
      value: '\u00a9 open\u00a0',
    })
  })
  test('absent: no live element carries the id (inert template content never answers)', () => {
    assert.deepEqual(read('<span id="other">open</span>'), { kind: 'absent' })
    assert.deepEqual(read('<template><span id="state">open</span></template>'), {
      kind: 'absent',
    })
    assert.deepEqual(read('<span>state</span> open'), { kind: 'absent' })
  })
  test('ambiguous: duplicate, nested, void, self-closing, raw-text, unterminated or undecodable', () => {
    const cases = [
      '<span id="state">open</span><i id="state">closed</i>',
      '<span id="state"><b>open</b></span>',
      '<span id="state">open<!-- x --></span>',
      '<input id="state">open</input>',
      '<span id="state"/>open</span>',
      '<textarea id="state">open</textarea>',
      '<span id="state">open',
      '<span id="state">open &#0;</span>',
      '<span id="state">open &Amp;</span>',
      '<span id="state">open &amp;lt;</span>',
      '<span id="state">open</span><a href="x',
    ]
    for (const html of cases) assert.deepEqual(read(html), { kind: 'ambiguous' }, html)
    assert.deepEqual(read('<span id="">x</span>', ''), { kind: 'ambiguous' })
  })
})

// The intra-tenant HTML select-flip TP pin (`gap2a-w1-...-tp`, same-tenant RBAC entitlement and denials), re-rendered so
// the owner pages show the item's state only as text (`<span id="state">`): no form control reads it any more.
const FORM_CORPUS = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-gap2a-w1-form-small-domain-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly causalSealerPins: readonly { readonly id: string; readonly request: unknown }[] }
type Ledgered = Extract<CausalProofRequest, { readonly family: 'small_domain_transition' }> & {
  readonly ledger: readonly RawFactExchangeInput[]
}
const FORM_TP = FORM_CORPUS.causalSealerPins.find(
  p => p.id === 'gap2a-w1-html-select-flip-intra-tenant-tp',
)!.request as Ledgered
const option = (v: string, on: string) =>
  `<option value="${v}"${v === on ? ' selected' : ''}>${v}</option>`
const select = (on: string) =>
  `<select name="status">${option('open', on)}${option('closed', on)}</select>`
const H1 = '<h1>quarterly</h1>'
/** The page with its status `<select>` dropped and the state shown as `<span id="state">` text instead. */
const asTextPage = (html: string): string => {
  const state = html.includes(select('closed')) ? 'closed' : 'open'
  const page = html.replace(select('open'), '').replace(select('closed'), '')
  return page.replace(H1, `${H1}<span id="state">${state}</span>`)
}
const PAGES = new Set(['create', 'before', 'check', 'after'])
const DOM_TARGET = { kind: 'html_dom_text', id: 'state', members: ['open', 'closed'] } as const
const DOM_ENUM = { kind: 'enum', members: ['open', 'closed'] } as const

interface DomShape {
  /** Rewrites one owner page (after its select became text). */
  readonly pages?: Readonly<Record<string, (html: string) => string>>
  readonly probeBody?: string
  readonly outsiderStatus?: number
  /** A later owner read of the readback's request, rendered from the readback with this rewrite. */
  readonly later?: (html: string) => string
  readonly target?: Effect['target']
}

function domRequest(s: DomShape = {}): CausalProofRequest {
  const ledger = FORM_TP.ledger.map(x => {
    const page = PAGES.has(x.exchangeId) ? asTextPage(String(x.responseBody)) : x.responseBody
    const edit = s.pages?.[x.exchangeId]
    return {
      ...x,
      responseBody: edit === undefined ? page : edit(String(page)),
      ...(x.exchangeId === 'probe' && s.probeBody !== undefined
        ? { requestBody: s.probeBody }
        : {}),
      ...(x.exchangeId === 'outsider' && s.outsiderStatus !== undefined
        ? { status: s.outsiderStatus }
        : {}),
    }
  })
  const after = ledger.find(x => x.exchangeId === 'after')!
  const later =
    s.later === undefined
      ? []
      : [
          {
            ...after,
            exchangeId: 'later',
            seq: ledger.length + 1,
            sentOrder: 2 * ledger.length + 2,
            doneOrder: 2 * ledger.length + 3,
            responseBody: s.later(String(after.responseBody)),
          },
        ]
  const effect = FORM_TP.effect as Effect
  return {
    ...FORM_TP,
    ledger: [...ledger, ...later],
    effect: {
      ...effect,
      target: s.target ?? DOM_TARGET,
      probeField: { kind: 'request_path', path: key('status') },
    },
  } as CausalProofRequest
}

const swap = (from: string, to: string) => (html: string) => html.replace(from, to)
const SPAN_CLOSED = '<span id="state">closed</span>'

describe('CC-R3 Item 8: opt-in html_dom_text target (@kernel)', () => {
  test('control: the source pin still confirms its select flip', () => {
    assert.equal(verdictOf(settle(FORM_TP)), 'confirmed')
  })
  test('TP: a form write the owner page shows in its one #state element confirms', () => {
    assert.equal(verdictOf(settle(domRequest())), 'confirmed')
  })
  test('TP: a later owner read that still shows the after value keeps the verdict', () => {
    assert.equal(verdictOf(settle(domRequest({ later: html => html }))), 'confirmed')
  })

  const twins: readonly (readonly [string, DomShape, string])[] = [
    [
      'duplicate id on the readback',
      { pages: { after: swap(SPAN_CLOSED, `${SPAN_CLOSED}<b id="state">open</b>`) } },
      'after_field_unread',
    ],
    [
      'nested markup in the element',
      { pages: { after: swap(SPAN_CLOSED, '<span id="state"><b>closed</b></span>') } },
      'after_field_unread',
    ],
    [
      'after text outside the members',
      { pages: { after: swap(SPAN_CLOSED, '<span id="state">archived</span>') } },
      'after_outside_domain',
    ],
    [
      'nothing changed',
      { pages: { after: swap(SPAN_CLOSED, '<span id="state">open</span>') } },
      'no_transition',
    ],
    ['probe writes another member', { probeBody: 'status=open' }, 'probe_value_mismatch'],
    ['probe body never names the field', { probeBody: 'state=closed' }, 'probe_value_unread'],
    [
      'a later owner read reverted',
      { later: swap(SPAN_CLOSED, '<span id="state">open</span>') },
      'readback_unstable',
    ],
    [
      'the element is missing before',
      { pages: { before: swap('<span id="state">open</span>', '<span>open</span>') } },
      'before_field_unread',
    ],
    [
      'the re-read drifted',
      { pages: { check: swap('<span id="state">open</span>', '<span id="state">closed</span>') } },
      'stability_drift',
    ],
    [
      'degenerate members',
      { target: { ...DOM_TARGET, members: ['closed', 'closed'] } },
      'degenerate_domain',
    ],
  ]
  for (const [name, shape, reason] of twins)
    test(`clean twin: ${name} never confirms (${reason})`, () => {
      const r = settle(domRequest(shape))
      assert.equal(r.confirmed, false)
      assert.equal(verdictOf(r), `causal_effect_unwitnessed:${reason}`)
    })

  test('clean twin: a probe naming the field twice is a contradicted request', () => {
    const r = settle(domRequest({ probeBody: 'status=closed&status=closed' }))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), 'causal_boundary_uncontrolled:probe_not_served')
  })
  test('clean twin: a served third-tenant write is no boundary', () => {
    const r = settle(domRequest({ outsiderStatus: 200 }))
    assert.equal(r.confirmed, false)
    assert.match(verdictOf(r), /^causal_boundary_uncontrolled:/)
  })
  test('opt-in only: a field target over the same text pages reads no page text', () => {
    const fieldPath = (FORM_TP.effect as Effect & { target: { fieldPath: CodecPath } }).target
      .fieldPath
    const r = settle(domRequest({ target: { kind: 'field', fieldPath, domain: DOM_ENUM } }))
    assert.equal(r.confirmed, false)
  })
  test('cross-tenant: HTML owner pages stay blind issuers to the grant window (fail closed)', () => {
    const steps: Step[] = [
      ['create', createItem],
      ['before', textRead('open')],
      ['anon', write('PATCH', null, 401, { status: 'closed' }, PAGE)],
      ['outsider', write('PATCH', 'outsider', 404, { status: 'closed' }, PAGE)],
      ['check', textRead('open')],
      ['probe', write('PATCH', 'prober', 200, { status: 'closed' }, PAGE)],
      ['after', textRead('closed')],
    ]
    const r = settle(
      request(steps, {
        target: DOM_TARGET,
        probeField: { kind: 'request_path', path: key('status') },
      }),
    )
    assert.equal(verdictOf(r), 'causal_effect_unwitnessed:grant_window_token_relay')
  })
})

// R3-05 post-merge P0 (`-89fa4e1091bf-fp`): page text names no request target, so a DOM text read binds the probe only
// through its byte-exact resource key; a write to the entity's comments sub-resource never binds the item page. The
// independent review twin (`-sibling-route-fp`) pins the near-miss sibling routes (a trailing slash, an added query pair).
type BindingCorpus = {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    readonly request: CausalProofRequest
  }[]
}
const bindingCorpus = (id: string): BindingCorpus =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as BindingCorpus

for (const id of [
  'r305-cc-r3-html-dom-text-subresource-89fa4e1091bf-fp',
  'r305-cc-r3-html-dom-text-sibling-route-fp',
])
  describe(`CC-R3 html_dom_text binds the probe request target: ${id} (@kernel)`, () => {
    const corpus = bindingCorpus(id)
    test('the corpus case pins a same-object TP and its unbound twins', () => {
      const sides = new Set(corpus.causalSealerPins.map(pin => pin.side))
      assert.deepEqual([...sides].sort(), ['fp', 'tp'])
    })
    for (const pin of corpus.causalSealerPins)
      test(`${pin.side}: ${pin.id}`, () => {
        const r = settle(pin.request)
        assert.equal(r.confirmed, pin.expected.confirmed)
        const want = pin.expected.confirmed
          ? 'confirmed'
          : `causal_effect_unwitnessed:${pin.expected.reason}`
        assert.equal(verdictOf(r), want)
      })
  })

const textRead = (state: string): Raw => ({
  method: 'GET',
  pathAndQuery: PAGE,
  requestHeaders: { ...plane('owner'), accept: 'text/html' },
  status: 200,
  responseHeaders: HTML_HDR,
  responseBody: `<!doctype html><main>${H1}<span id="state">${state}</span></main>`,
})

interface RestShape {
  readonly probe?: Raw
  readonly outsiderStatus?: number
}

function restExistence(s: RestShape = {}): CausalProofRequest {
  const steps: Step[] = [
    ['create', createItem],
    ['before', readItem()],
    ['anon', write('DELETE', null, 401, null)],
    ['outsider', write('DELETE', 'outsider', s.outsiderStatus ?? 404, null)],
    ['check', readItem()],
    ['probe', s.probe ?? write('DELETE', 'prober', 200, null)],
    ['after', readItem(404)],
  ]
  return request(steps, { target: { kind: 'existence' } })
}

describe('CC-R3 Item 8: OWN_TARGET_DELTA lifted off rest_resource (@kernel)', () => {
  test('TP: a bodyless REST delete whose owner readback is a credited 404 confirms', () => {
    assert.equal(verdictOf(settle(restExistence())), 'confirmed')
  })
  test('clean twin: the probe addresses another object of the entity (round_readback_unbound)', () => {
    const probe = write('DELETE', 'prober', 200, null, `${ITEM}/comments`)
    const r = settle(restExistence({ probe }))
    assert.equal(r.confirmed, false)
    assert.equal(verdictOf(r), 'causal_effect_unwitnessed:readback_unbound')
  })
  test('clean twin: a served third-tenant delete is no boundary', () => {
    const r = settle(restExistence({ outsiderStatus: 200 }))
    assert.equal(r.confirmed, false)
    assert.match(verdictOf(r), /^causal_boundary_uncontrolled:/)
  })
  test('clean twin: a body-bearing delete names no absence (H4)', () => {
    const r = settle(restExistence({ probe: write('DELETE', 'prober', 200, { archived: true }) }))
    assert.equal(r.confirmed, false)
  })
  test('a REST field transition still owes the exact JSON delta on its readback', () => {
    const steps: Step[] = [
      ['create', createItem],
      ['before', readItem()],
      ['anon', write('PATCH', null, 401, { archived: true })],
      ['outsider', write('PATCH', 'outsider', 404, { archived: true })],
      ['check', readItem()],
      ['probe', write('PATCH', 'prober', 200, { archived: true })],
      ['after', readItem()],
    ]
    const field = {
      target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
      probeField: { kind: 'request_path', path: key('archived') },
    } as const
    const r = settle(request(steps, field))
    assert.equal(verdictOf(r), 'causal_effect_unwitnessed:obligation:effect_no_delta')
    steps[6] = ['after', readItem(200, { ...BASE, archived: true })]
    assert.equal(verdictOf(settle(request(steps, field))), 'confirmed')
  })
})
