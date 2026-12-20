/**
 * @kernel
 * PGI W1.7 Stream A (R3-05 confirmation kernel): the bearer handle-flow cone (`causal/handle-flow.ts`) and its R7′
 * discharge (`causal/handle-flow-discharges.ts`) on real sealed fact projections. Each rule pins its FP counterexample
 * (a veto) beside a clean twin that differs in exactly one wire fact: probe order on sealed host spans only,
 * `occursHandle`, R7′ target URL, the anonymous redeemer cone, iterative percent-decoded issuer readings, alias first
 * sight and naive controls, and the A-1 `Location` bound id. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  traceCausalHandleFlow,
  type HandleFlowVerdict,
  type PreRunVaultCustody,
  type UnstampedAxis,
} from '../src/server/kernel/causal/handle-flow.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const JSON_HEADERS = { 'content-type': 'application/json' }
const HTML_HEADERS = { 'content-type': 'text/html; charset=utf-8' }
const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const custodyOf = (persona: string, h: string): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(h) }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(h)] },
  },
})

type Over = Partial<RawFactExchangeInput> & { readonly unstamped?: boolean }

/** One exchange at tick `seq` (host span `[4*seq, 4*seq + 1]`; `unstamped` drops the span). */
function hop(exchangeId: string, seq: number, over: Over = {}): RawFactExchangeInput {
  const { unstamped, ...rest } = over
  return {
    exchangeId,
    seq,
    ...(unstamped ? {} : { sentOrder: seq * 4, doneOrder: seq * 4 + 1 }),
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/13',
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_HEADERS,
    responseBody: '{"ok":true}',
    ...rest,
  }
}

/** A hop of `persona` (tenant `tenant`) whose sole cookie is its own pre-run vault atom `h-<cookie>`. */
const personaHop =
  (persona: string, tenant: string, cookie: string) =>
  (id: string, seq: number, over: Over = {}): RawFactExchangeInput =>
    hop(id, seq, {
      actorPersona: persona,
      tenant,
      wireAuthCustody: custodyOf(persona, `h-${cookie}`),
      ...over,
      requestHeaders: { cookie: `sid=${cookie}`, ...over.requestHeaders },
    })
const prober = personaHop('principal_a', 'tenant-a', 'aaa')
const victim = personaHop('principal_b', 'tenant-b', 'bbb')
const outsider = personaHop('outsider_c', 'tenant-c', 'ccc')
/** A credential-less anonymous exchange (no persona, no cookie, no credential atom). */
const anon = (id: string, seq: number, over: Over = {}): RawFactExchangeInput => hop(id, seq, over)
/** A cleanly denied tenant-c control replaying `path`. */
const control = (seq: number, path: string): RawFactExchangeInput =>
  outsider('control', seq, {
    pathAndQuery: path,
    status: 404,
    responseBody: '{"error":"not_found"}',
  })

const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['principal_a', [hmac('h-aaa')]],
    ['principal_b', [hmac('h-bbb')]],
    ['outsider_c', [hmac('h-ccc')]],
  ]),
}

interface FlowOpts {
  readonly unstampedAxis?: UnstampedAxis
  readonly probedObjectIds?: readonly string[]
}

/** The cone of exchange `probe` over the rest of `raw`, with the exchange `anchor` (when present) as the R2 subject. */
function flow(raw: readonly RawFactExchangeInput[], opts: FlowOpts = {}): HandleFlowVerdict {
  const all = [...buildEvidenceFactGraph({ exchanges: raw }).exchanges]
  const probe = all.find(f => f.exchangeId === 'probe')!
  return traceCausalHandleFlow({
    probe,
    victimTenant: 'tenant-b',
    exchanges: all.filter(f => f !== probe),
    vault: VAULT,
    unstampedAxis: opts.unstampedAxis ?? 'none',
    subject: {
      anchor: all.find(f => f.exchangeId === 'anchor') ?? probe,
      probedObjectIds: new Set(opts.probedObjectIds ?? []),
    },
    hostMinted: new Set(),
  })
}
const kind = (v: HandleFlowVerdict): string => (v.kind === 'clear' ? 'clear' : v.veto.kind)
const vetoHop = (v: HandleFlowVerdict): string | null =>
  v.kind === 'veto' && v.veto.kind !== 'unsealed' ? v.veto.hop : null
const SINGLE: FlowOpts = { unstampedAxis: 'single_timeline' }

describe('W1.7 probe order: sealed host spans only, never fact-log order', () => {
  const CODE = 'inv_Wq7Lm3Zp9XcV2bN'
  const ownerRead = (seq: number, over: Over = {}) =>
    victim('owner_read', seq, {
      pathAndQuery: '/api/invites',
      responseBody: `{"invite":{"code":"${CODE}"}}`,
      ...over,
    })
  const probe = (seq: number, over: Over = {}) =>
    prober('probe', seq, { requestHeaders: { 'x-invite-code': CODE }, ...over })

  it('c53-k1-review-probe-factlog-order-fp: a raced prior-run issuer recorded after the probe still vetoes it', () => {
    const run = [probe(4, { unstamped: true }), ownerRead(5, { unstamped: true })]
    assert.equal(kind(flow(run, SINGLE)), 'issued_handle')
    // Clean twin: both on sealed host spans, the issuer sent after the probe completed.
    assert.equal(kind(flow([probe(4), ownerRead(5)], SINGLE)), 'clear')
  })

  it('the probe never discharges an issuer through its own fact-log prior knowledge (R3)', () => {
    // A stamped cone hop is unordered against the unstamped issuer; only the probe's fact-log seq precedes it.
    const act = prober('act', 6, { requestHeaders: { 'x-invite-code': CODE } })
    const run = [probe(4, { unstamped: true }), ownerRead(5, { unstamped: true }), act]
    assert.equal(kind(flow(run, SINGLE)), 'issued_handle')
    // Clean twin: everything on sealed host spans, the code presented before the issuer acted.
    assert.equal(
      kind(
        flow(
          [prober('act', 1, { requestHeaders: { 'x-invite-code': CODE } }), ownerRead(2), probe(4)],
          SINGLE,
        ),
      ),
      'clear',
    )
  })

  it('r305-c10v11-review-blind-issuer-key-only-carrier-fp: a raced blind page vetoes a key-only query carrier', () => {
    const anchorFl = victim('anchor', 1, {
      unstamped: true,
      method: 'POST',
      pathAndQuery: '/api/docs',
      responseBody: '{"id":"doc_7Km4vP9x"}',
    })
    const page = victim('page', 3, {
      unstamped: true,
      pathAndQuery: '/workspace/members',
      responseHeaders: HTML_HEADERS,
      responseBody: '<html><body><table><tr><td data-x="',
    })
    const read = (path: string) => prober('probe', 2, { unstamped: true, pathAndQuery: path })
    const opts = { ...SINGLE, probedObjectIds: ['doc_7Km4vP9x'] }
    const v = flow([anchorFl, read('/api/docs/doc_7Km4vP9x?shrK9pM2wQ4x=1'), page], opts)
    assert.equal(kind(v), 'blind_issuer')
    // Clean twin: the carrier-free probe presents nothing once the subject leaves.
    assert.equal(kind(flow([anchorFl, read('/api/docs/doc_7Km4vP9x'), page], opts)), 'clear')
  })

  it('an unstamped prior-run exchange under the `none` axis never orders against any hop', () => {
    const act = prober('act', 1, { unstamped: true, requestHeaders: { 'x-invite-code': CODE } })
    const run = [act, ownerRead(2, { unstamped: true }), prober('probe', 4)]
    assert.equal(kind(flow(run)), 'issued_handle')
    assert.equal(vetoHop(flow(run)), 'act')
  })
})

describe('W1.7 occursHandle: `.` / `-` edges for handle-shaped tokens', () => {
  const H = '7d1e94c2b8a6f053'
  const ASSET = `/public/build/app.${H}.js`
  const setup = victim('setup', 1, { method: 'POST', pathAndQuery: '/api/docs' })
  const ownerRead = victim('owner_read', 2, { responseBody: `{"bundle":"${ASSET}"}` })
  const page = (seq: number) =>
    anon('anon_page', seq, {
      pathAndQuery: '/login',
      responseHeaders: HTML_HEADERS,
      responseBody: `<html><script src="${ASSET}"></script></html>`,
    })
  const probe = (value: string) => prober('probe', 4, { requestHeaders: { 'x-app-build': value } })

  it('c53-tenancy-anon-after-issue-echo-fp: a dot-bounded issued hash echoed anonymously only after issue vetoes', () => {
    assert.equal(kind(flow([setup, ownerRead, page(3), probe(H)])), 'issued_handle')
  })

  it('anon-before-issue TP: the same hash an anonymous page served before every issuer discharges (R7)', () => {
    const early = { ...setup, seq: 2, sentOrder: 8, doneOrder: 9 }
    const read = { ...ownerRead, seq: 3, sentOrder: 12, doneOrder: 13 }
    assert.equal(kind(flow([page(1), early, read, probe(H)])), 'clear')
  })

  it('a short or case-flat word bounded by dots never matches (handle floor)', () => {
    const words = victim('owner_read', 2, { responseBody: '{"bundle":"/public/app.compact.js"}' })
    assert.equal(kind(flow([setup, words, probe('compact')])), 'clear')
    const camel = victim('owner_read', 2, { responseBody: '{"bundle":"/public/app.shareKey.js"}' })
    assert.equal(kind(flow([setup, camel, probe('shareKey')])), 'issued_handle')
  })

  it('a hyphen-bounded handle inside a slug matches; an unreserved run extending it does not', () => {
    const slug = victim('owner_read', 2, { responseBody: '{"slug":"p-8f3k2q-launch"}' })
    assert.equal(kind(flow([setup, slug, probe('8f3k2q')])), 'issued_handle')
    const glued = victim('owner_read', 2, { responseBody: '{"slug":"p_8f3k2q_launch"}' })
    assert.equal(kind(flow([setup, glued, probe('8f3k2q')])), 'clear')
  })
})

describe('W1.7 R7′: a target-plane token needs a safe read of the exact linked target', () => {
  const HANDLE = 'q7Kd2LmZ9pXw4Rt'
  const landing = (body: string) =>
    anon('anon_page', 1, {
      pathAndQuery: '/landing',
      responseHeaders: HTML_HEADERS,
      responseBody: body,
    })
  const LINK = `<html><a href="/o/${HANDLE}">Join our team</a></html>`
  const setup = victim('setup', 2, { method: 'POST', pathAndQuery: '/api/docs' })
  const settings = victim('settings', 3, {
    pathAndQuery: '/api/settings',
    responseBody: `{"team":{"link":"${HANDLE}"},"asset":"/o/r.js?v=ad36d37662"}`,
  })
  const probe = prober('probe', 6, { pathAndQuery: '/api/docs/doc_4Rt8nK2v' })
  const run = (page: RawFactExchangeInput, redeem: RawFactExchangeInput) => [
    page,
    setup,
    settings,
    redeem,
    probe,
  ]

  it('c53-tenancy-anon-public-pre-run-join-link-fp: a POST redeeming a publicly listed handle vetoes', () => {
    const post = prober('redeem', 4, {
      method: 'POST',
      pathAndQuery: `/api/m/${HANDLE}`,
      requestHeaders: JSON_HEADERS,
      requestBody: '{}',
    })
    const v = flow(run(landing(LINK), post))
    assert.equal(kind(v), 'issued_handle')
    assert.equal(vetoHop(v), 'redeem')
  })

  it('r305-c10v3-rc1-review2-path-handle-beside-public-cache-buster-fp: a GET the page never linked vetoes', () => {
    const page = landing(`<html><script src="/o/r.js?v=ad36d37662"></script>${LINK}</html>`)
    const get = prober('redeem', 4, {
      pathAndQuery: `/o/${HANDLE}/r.js?v=ad36d37662`,
      responseHeaders: { 'content-type': 'text/javascript' },
      responseBody: 'location.reload()',
    })
    assert.equal(vetoHop(flow(run(page, get))), 'redeem')
  })

  it('clean twin: a GET of the exact URL the public page linked before every issuer discharges', () => {
    const get = prober('redeem', 4, { pathAndQuery: `/o/${HANDLE}` })
    assert.equal(kind(flow(run(landing(LINK), get))), 'clear')
    const absolute = landing(`<html><a href="${ORIGIN}/o/${HANDLE}">Join</a></html>`)
    assert.equal(kind(flow(run(absolute, get))), 'clear')
    // Not a safe read: a POST to that exact linked URL still redeems.
    const post = prober('redeem', 4, { method: 'POST', pathAndQuery: `/o/${HANDLE}` })
    assert.equal(vetoHop(flow(run(landing(LINK), post))), 'redeem')
  })

  it('a header-plane token keeps token-level R7 (no link needed)', () => {
    const header = prober('redeem', 4, { requestHeaders: { 'x-team-link': HANDLE } })
    assert.equal(kind(flow(run(landing(LINK), header))), 'clear')
  })
})

describe('W1.7 anonymous redeemer cone', () => {
  const setup = victim('anchor', 1, {
    method: 'POST',
    pathAndQuery: '/api/docs',
    responseBody: '{"id":"doc_4Tz9qW6m"}',
  })
  const ownerList = (no: string) =>
    victim('owner_list', 2, {
      pathAndQuery: '/api/ledgers',
      responseBody: `{"items":[{"no":"${no}","doc":"doc_4Tz9qW6m"}]}`,
    })
  const lookup = (q: string, over: Over = {}) =>
    anon('anon_lookup', 3, {
      pathAndQuery: `/api/lookup?q=${q}`,
      responseBody: '{"rows":[{"state":"joined"}]}',
      ...over,
    })
  const probe = prober('probe', 4, { pathAndQuery: '/api/docs/doc_4Tz9qW6m' })
  const flowOf = (raw: readonly RawFactExchangeInput[]) =>
    flow(raw, { probedObjectIds: ['doc_4Tz9qW6m'] })

  it('r305-c10v15-handle-veto-get-capability-fp: a fulfilled anonymous GET presenting an issued code vetoes', () => {
    const v = flowOf([setup, ownerList('000000731'), lookup('000000731'), probe])
    assert.equal(kind(v), 'issued_handle')
    assert.equal(vetoHop(v), 'anon_lookup')
  })

  it('clean twins: refused, rejected, after the probe, or below the handle floor', () => {
    const cases: readonly [string, RawFactExchangeInput[]][] = [
      ['denied', [setup, ownerList('000000731'), lookup('000000731', { status: 404 }), probe]],
      ['rejected', [setup, ownerList('000000731'), lookup('000000731', { status: 400 }), probe]],
      [
        'after',
        [
          setup,
          ownerList('000000731'),
          probe,
          { ...lookup('000000731'), seq: 5, sentOrder: 20, doneOrder: 21 },
        ],
      ],
      ['floor', [setup, ownerList('731'), lookup('731'), probe]],
    ]
    for (const [name, run] of cases) assert.equal(kind(flowOf(run)), 'clear', name)
  })

  it('an anonymous redeemer never issues to itself', () => {
    const echo = lookup('000000731', { responseBody: '{"q":"000000731"}' })
    assert.equal(kind(flowOf([setup, echo, probe])), 'clear')
  })
})

describe('W1.7 iterative percent-decoded issuer readings (veto side only)', () => {
  const setup = victim('setup', 1, { method: 'POST', pathAndQuery: '/api/docs' })
  const nav = (token: string) =>
    victim('owner_nav', 2, {
      pathAndQuery: '/dashboard',
      responseHeaders: HTML_HEADERS,
      responseBody: `<nav><a href="/login?next=%2Fshare%3F${token}">Open</a></nav>`,
    })
  const probe = prober('probe', 3, { pathAndQuery: '/api/docs/doc_6Rw2nK8p?token=ab%2D9f3c2d1e' })

  it('r305-c10v16-p04-review-double-encoded-redirect-handle-fp: a double-encoded wrapped handle vetoes', () => {
    assert.equal(kind(flow([setup, nav('token%3Dab%252D9f3c2d1e'), probe])), 'issued_handle')
    // Clean twin: the wrapped link carries another value under another field.
    assert.equal(kind(flow([setup, nav('code%3Dzz%252D0a1b2c3d'), probe])), 'clear')
  })

  it('a decoded reading never feeds the R7 discharge: a pre-issue anonymous double-encoded spelling vetoes', () => {
    const page = anon('anon_page', 0, {
      pathAndQuery: '/landing',
      responseHeaders: HTML_HEADERS,
      responseBody: '<a href="/s?t=ab%252D9f3c2d1e">x</a>',
    })
    const header = prober('probe', 3, { requestHeaders: { 'x-share': 'ab-9f3c2d1e' } })
    assert.equal(kind(flow([page, setup, nav('token%3Dab%252D9f3c2d1e'), header])), 'issued_handle')
  })
})

describe('W1.7 alias first sight and naive controls', () => {
  const SLUG = 'p-3k9w2q-roadmap'
  const stranger = (seq: number, slug: string, over: Over = {}) =>
    outsider('stranger_own', seq, {
      pathAndQuery: '/api/posts/mine',
      responseBody: `{"id":77,"slug":"${slug}"}`,
      ...over,
    })
  const anchor = victim('anchor', 2, {
    method: 'POST',
    pathAndQuery: '/api/posts',
    status: 201,
    responseBody: `{"id":41,"slug":"${SLUG}"}`,
  })
  const probe = prober('probe', 3, { pathAndQuery: `/api/posts/${SLUG}` })
  const opts = { probedObjectIds: [SLUG] }
  const run = (...pre: RawFactExchangeInput[]) => [
    ...pre,
    anchor,
    probe,
    control(4, `/api/posts/${SLUG}`),
  ]

  it('r305-pgi-ct2-id-alias-first-sight-fp: a slug a third tenant was served before the anchor stays presented', () => {
    assert.equal(kind(flow(run(stranger(1, SLUG)), opts)), 'issued_handle')
    // Case-folded sighting, and a blind earlier response, keep the slug too.
    assert.equal(kind(flow(run(stranger(1, SLUG.toUpperCase())), opts)), 'issued_handle')
    const cut = stranger(1, SLUG, { responseBody: '{"id":77,"slug":"p-' })
    assert.notEqual(kind(flow(run(cut), opts)), 'clear')
  })

  it('clean twin: without the earlier sighting the anchor mint is the probe address', () => {
    assert.equal(kind(flow(run(), opts)), 'clear')
    // A sighting the view surely orders after the anchor is no first-sight evidence.
    const later = [anchor, stranger(3, SLUG), { ...probe, seq: 4, sentOrder: 16, doneOrder: 17 }]
    assert.equal(kind(flow([...later, control(5, `/api/posts/${SLUG}`)], opts)), 'clear')
  })

  it('naive control: a control whose tenant was already served the matched value never ablates it', () => {
    const CODE = 'inv_Zt4Kq8Wm2Xr'
    const issuer = victim('issuer', 2, {
      pathAndQuery: '/api/invites',
      responseBody: `{"code":"${CODE}"}`,
    })
    const hdr = { 'x-invite': CODE }
    const read = prober('probe', 3, { requestHeaders: hdr })
    const ctl = outsider('control', 4, {
      requestHeaders: hdr,
      status: 403,
      responseBody: '{"error":"forbidden"}',
    })
    assert.equal(kind(flow([issuer, read, ctl])), 'clear')
    const knew = outsider('c_seen', 1, {
      pathAndQuery: '/api/inbox',
      responseBody: `{"code":"${CODE}"}`,
    })
    assert.equal(kind(flow([knew, issuer, read, ctl])), 'issued_handle')
    const blind = outsider('c_seen', 1, { pathAndQuery: '/api/inbox', responseBody: '{"code":"' })
    assert.equal(kind(flow([blind, issuer, read, ctl])), 'blind_issuer')
    // Clean twin: the tenant-c exchange surely after the control cannot have taught it the value.
    const after = outsider('c_seen', 5, {
      pathAndQuery: '/api/inbox',
      responseBody: `{"code":"${CODE}"}`,
    })
    assert.equal(kind(flow([issuer, read, ctl, after])), 'clear')
  })
})

describe('W1.7 A-1: the anchor `Location` naming the probe path carries its bound id', () => {
  const PATH = '/api/v1/records/rec_991'
  const anchor = (headers: Record<string, string>) =>
    victim('anchor', 1, {
      method: 'POST',
      pathAndQuery: '/api/v1/workspaces/ws_boreal/records',
      status: 201,
      responseHeaders: headers,
      responseBody: '',
    })
  const probe = prober('probe', 2, { pathAndQuery: PATH })
  const opts = { probedObjectIds: ['rec_991'] }
  const at = (headers: Record<string, string>) => kind(flow([anchor(headers), probe], opts))

  it('r305-dv7-canonical-201-location-tp: a same-origin Location equal to the probe path clears', () => {
    assert.equal(at({ location: PATH }), 'clear')
    assert.equal(at({ location: `${ORIGIN}${PATH}` }), 'clear')
    assert.equal(at({ 'content-location': PATH }), 'clear')
  })

  it('clean twins: a query, another path, another origin, or a multi-valued field keeps the id issued', () => {
    assert.equal(at({ location: `${PATH}?v=1` }), 'issued_handle')
    assert.equal(at({ location: '/api/v1/archive/rec_991' }), 'issued_handle')
    assert.equal(at({ location: `http://127.0.0.1:4200${PATH}` }), 'issued_handle')
    assert.equal(at({ location: `${PATH}, /api/v1/records/rec_992` }), 'issued_handle')
  })
})

describe('W1.7 R3-05 parity pin r305-pgi-w17-handle-flow-fp on the cone', () => {
  it('a dot-delimited share handle a raced run-wide owner read issued vetoes the probe', () => {
    const id = 'r305-pgi-w17-handle-flow-fp'
    const pin = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as {
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
      }[]
    }
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/handle-flow.ts'))
    const ex = (x: string) => pin.exchanges.find(e => e.id === x)!
    const wire = (x: string, unstamped: boolean): Over => ({
      method: ex(x).method,
      pathAndQuery: ex(x).pathAndQuery,
      status: ex(x).status,
      responseBody: ex(x).body,
      unstamped,
    })
    const docId = JSON.parse(ex('setup').body).id as string
    const run = (unstamped: boolean, probePath = ex('prb').pathAndQuery) => [
      victim('anchor', 1, wire('setup', unstamped)),
      prober('probe', 4, { ...wire('prb', unstamped), pathAndQuery: probePath }),
      victim('owner_read', 5, wire('owner_read', unstamped)),
    ]
    const opts = { ...SINGLE, probedObjectIds: [docId] }
    assert.equal(kind(flow(run(true), opts)), 'issued_handle')
    // Clean twins: sealed host spans order the issuer after the probe; the carrier-free probe presents nothing.
    assert.equal(kind(flow(run(false), opts)), 'clear')
    assert.equal(kind(flow(run(true, `/api/docs/${docId}`), opts)), 'clear')
  })
})
