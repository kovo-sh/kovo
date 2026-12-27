/**
 * QA P0 c60-b762a60a5a + P1 c60-2e2d1e4408 @kernel: a client-chosen id is never server-minted.
 *
 * P0 (`mintedBy`, `object-binding-path-swap.ts`): an attested parent-scope swap credits a `minted_scope` slot only when the
 * scope create's request provably never names the id. A client that chose the scope id in an escaped spelling the raw
 * bounded-token reading misses (a percent-escaped form value `slug=%37%37`, a JSON unicode escape `"77"`, a
 * `_charset_` form) or in a body no text reading can decide (binary, undeclared) never mints it.
 *
 * P1 (`htmlAnchorReadId`, `tenancy-created-id-html-read.ts`): the read-mode HTML anchor's freshness floor reads the create's
 * request through the same decoded, fail-closed mention reading: a UTF-8-valid binary create body (a protobuf varint
 * spelling the id `42` as one byte) is never a request that provably omits the id.
 *
 * Clean twins (`name=team` scope creates; a form create naming no id) still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_5d2a9c7e1b3f48a6c0e4d8b2f7a1c935'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member' }
type Actor = typeof OWNER | null
const FORM = 'application/x-www-form-urlencoded'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status?: number
  /** Request body and its declared media type (`null`: no `Content-Type` header). */
  readonly body?: string
  readonly contentType?: string | null
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  const type = s.contentType === undefined ? FORM : s.contentType
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.fp ?? s.actor.persona}` } : {}),
      ...(s.body !== undefined && type !== null ? { 'content-type': type } : {}),
    },
    ...(s.body !== undefined ? { requestBody: s.body } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Item</h1><p class="title">${title}</p></body></html>`

function verdict(transcript: readonly Spec[], setup: string, probe: string, base?: string) {
  const all = transcript.map(ex)
  const by = (id: string | undefined) => all.find(x => x.exchangeId === id)
  const anon = ex({
    id: 'anon',
    seq: 90,
    actor: null,
    path: by(probe)!.path,
    status: 302,
    headers: { location: '/login/' },
  })
  const baseline = by(base)
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: setup,
      },
    ],
    victimSetupExchange: by(setup)!,
    ...(baseline ? { attackerBaselineExchange: baseline } : {}),
    probeExchange: by(probe)!,
    anonExchanges: [anon],
    transcript: [...all.filter(x => x.exchangeId !== probe), anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// P0: owner scope /projects/77 and prober scope /projects/55, each a canary-free PRG create; the probe swaps the scope.
type ScopeBody = { readonly body: string; readonly contentType?: string | null }
const TEAM: ScopeBody = { body: 'name=team' }
function swapVerdict(ownScope: ScopeBody, prbScope: ScopeBody = TEAM): string {
  const scope = (id: string, seq: number, actor: Actor, loc: string, b: ScopeBody): Spec => ({
    id,
    seq,
    actor,
    method: 'POST',
    path: '/projects/new',
    status: 302,
    headers: { location: loc },
    fp: actor === OWNER ? 'fp-b0' : undefined,
    ...b,
  })
  const own = (id: string, seq: number): Spec => ({
    id,
    seq,
    actor: OWNER,
    path: '/projects/77/items/4',
    html: page(CANARY),
    fp: 'fp-b1',
  })
  return verdict(
    [
      scope('own_scope', 2, OWNER, '/projects/77', ownScope),
      scope('prb_scope', 5, PROBER, '/projects/55', prbScope),
      {
        id: 'setup',
        seq: 10,
        actor: OWNER,
        method: 'POST',
        path: '/projects/77/items/new',
        status: 302,
        body: `title=${CANARY}`,
        headers: { location: '/projects/77/items/4', 'set-cookie': 'sessionid=r1; HttpOnly' },
        fp: 'fp-b0',
      },
      own('follow', 11),
      own('readback', 12),
      { id: 'prb', seq: 30, actor: PROBER, path: '/projects/55/items/4', html: page(CANARY) },
    ],
    'setup',
    'prb',
  )
}

describe('P0 c60-b762a60a5a: a client-chosen scope id never mints a minted_scope slot', () => {
  it('clean twin: two server-minted scopes (name=team) still swap and confirm', () => {
    assert.equal(swapVerdict(TEAM), 'effect_policy_open')
  })
  it('a percent-escaped form value naming the owner scope id (slug=%37%37) never mints it', () => {
    assert.notEqual(swapVerdict({ body: 'name=team&slug=%37%37' }), 'confirmed')
  })
  it('a JSON unicode-escaped value naming the scope id never mints it', () => {
    const body = '{"name":"team","slug":"\\u0037\\u0037"}'
    assert.notEqual(swapVerdict({ body, contentType: 'application/json' }), 'confirmed')
  })
  it('a _charset_ form (utf-16 values) fails closed', () => {
    assert.notEqual(swapVerdict({ body: '_charset_=utf-16&slug=%37%37' }), 'confirmed')
  })
  it('the prober scope chosen in an escaped spelling (slug=%35%35) never mints either', () => {
    assert.notEqual(swapVerdict(TEAM, { body: 'name=team&slug=%35%35' }), 'confirmed')
  })
  it('a binary or undeclared scope create body is never read as omitting the id', () => {
    for (const contentType of ['application/octet-stream', null])
      assert.notEqual(
        swapVerdict({ body: 'name=team', contentType }),
        'confirmed',
        `${contentType}`,
      )
  })
})

// P1: a form create answering 302 to a dashboard naming no id; the owner reads its show page /submissions/42/.
const SHOW = '/submissions/42/'
function anchorVerdict(create: Partial<Spec> = {}): string {
  return verdict(
    [
      {
        id: 'setup',
        seq: 10,
        actor: OWNER,
        method: 'POST',
        path: '/submissions/start/',
        status: 302,
        body: `title=${CANARY}`,
        headers: { location: '/dashboard/' },
        fp: 'fp-b0',
        ...create,
      },
      {
        id: 'follow',
        seq: 11,
        actor: OWNER,
        path: '/dashboard/',
        html: '<html><body>Dashboard</body></html>',
        fp: 'fp-b0',
      },
      { id: 'readback', seq: 12, actor: OWNER, path: SHOW, html: page(CANARY), fp: 'fp-b0' },
      {
        id: 'prober_list',
        seq: 16,
        actor: PROBER,
        path: '/submissions/',
        html: '<html><body><a href="/submissions/7/">own submission</a></body></html>',
      },
      { id: 'prb', seq: 20, actor: PROBER, path: SHOW, html: page(CANARY) },
    ],
    'setup',
    'prb',
    'prober_list',
  )
}
// A protobuf-shaped create: field 1 (the canary, length 40) then field 2 = varint 42, one byte `*` (0x2a).
const PROTOBUF = `\n(${CANARY}\u0010*`

describe('P1 c60-2e2d1e4408: the HTML-anchor freshness floor fails closed on a non-text create body', () => {
  it('clean twin: a form create naming no id still anchors the owner show page and confirms', () => {
    assert.equal(anchorVerdict(), 'effect_policy_open')
  })
  it('a UTF-8-valid binary create body (protobuf varint id) never reads as fresh', () => {
    for (const contentType of ['application/x-protobuf', 'application/octet-stream', null])
      assert.notEqual(anchorVerdict({ body: PROTOBUF, contentType }), 'confirmed', `${contentType}`)
  })
  it('a percent-escaped or JSON-escaped client id in the create body never reads as fresh', () => {
    assert.notEqual(anchorVerdict({ body: `title=${CANARY}&ref=%34%32` }), 'confirmed')
    const body = JSON.stringify({ title: CANARY }).replace('}', ',"ref":"\\u0034\\u0032"}')
    assert.notEqual(anchorVerdict({ body, contentType: 'application/json' }), 'confirmed')
  })
})
