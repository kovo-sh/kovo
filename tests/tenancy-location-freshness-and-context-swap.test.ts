/**
 * `tenancy_canary` created-object freshness and J-N1 JSON anchors @kernel (TENANCY-LOCATION-FRESHNESS-CONTEXT-SWAP).
 *
 * P0: the host origin plane (`127.0.0.1:<port>`) never counts as an earlier mention of a PRG id, and when the PRG id is
 * the segment directly below the `POST` path only earlier URL targets (request targets, `Location`, JSON values, HTML
 * `href` / `action`) count, so `<option value="100">` / `width: 100%` never veto a fresh create. Redirect-to-parent and
 * update-existing-object still reject (0 FP).
 * P1: the canary-echoing structural anchor and the non-echoing `write` binding accept the declared `tenant_ref` path
 * segment swap (owner's tenant ref -> prober's), and only that swap: a third tenant or any other segment rejects.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { exchangeMentions } from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_8e1c4a7f2d9b46e3a0c5b8d1f7e2a493'
const MUTATION = 'kovo_tc_2f7a9c1e4b8d43a6c0e5f1b9d3a7c824'
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner' }
const PEER = { persona: 'member_b', tenant: 'tenant-b', role: 'member' }
type Actor = typeof OWNER | null

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly form?: string
  readonly html?: string
  readonly json?: unknown
  readonly reqJson?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly reqHeaders?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  const json = s.json !== undefined
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.fp ?? s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      ...(s.reqJson !== undefined ? { 'content-type': 'application/json' } : {}),
      ...s.reqHeaders,
    },
    ...(s.form ? { requestBody: s.form } : {}),
    ...(s.reqJson !== undefined ? { requestBody: JSON.stringify(s.reqJson) } : {}),
    status: s.status,
    responseHeaders: {
      ...(json ? { 'content-type': 'application/json' } : {}),
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: json ? JSON.stringify(s.json) : (s.html ?? ''),
    ...(json ? { responseJson: s.json } : {}),
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Item</h1><form><input name="title" value="${title}"></form></body></html>`

interface Prg {
  readonly postPath?: string
  readonly loc: string
  readonly earlier?: readonly Spec[]
}
/** Owner form `POST` -> `302 Location` -> follow -> lineage readback -> cross-tenant HTML read of the same path. */
function prgVerdict(o: Prg): string {
  const path = o.loc
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: o.postPath ?? '/items/',
    status: 302,
    form: `title=${CANARY}`,
    reqHeaders: { referer: `${ORIGIN}${o.postPath ?? '/items/'}`, origin: ORIGIN },
    headers: { location: o.loc, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-a0',
  })
  const after = { path, status: 200, actor: OWNER, html: page(CANARY) }
  const follow = ex({
    id: 'follow',
    seq: 11,
    ...after,
    fp: 'fp-a1',
    headers: { 'set-cookie': 'x=1' },
  })
  const readback = ex({ id: 'readback', seq: 12, ...after, fp: 'fp-a2' })
  const probe = ex({ id: 'prb', seq: 13, actor: PEER, path, status: 200, html: page(CANARY) })
  const anon = ex({
    id: 'anon',
    seq: 20,
    actor: null,
    path,
    status: 302,
    headers: { location: `/login/?next=${path}` },
  })
  const all = [...(o.earlier ?? []).map(ex), create, follow, readback, anon]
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
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: all,
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
/** An owner page recorded before the create (same session lineage start). */
const before = (html: string, over: Partial<Spec> = {}): Spec => ({
  id: 'browse',
  seq: 2,
  actor: OWNER,
  path: '/items/',
  status: 200,
  html,
  fp: 'fp-a0',
  // Header noise naming `100` in a non-length header: a declared `content-length` that disagrees with the recorded body
  // marks the envelope cut, and a cut body is unobservable (a mention), which would mask what these cases pin.
  headers: { 'x-total-count': '100', date: 'Fri, 11 Dec 2026 10:01:00 GMT' },
  ...over,
})
const FORM_NOISE =
  '<form action="/items/"><select name="size"><option value="100">100</option></select>' +
  '<div style="width: 100%">Items: 100</div><input name="title"></form>'

describe('P0 PRG freshness: true positives', () => {
  it('id 1 never collides with the 127.0.0.1 host origin plane (origin, Origin / Referer headers)', () => {
    assert.equal(
      prgVerdict({ loc: '/items/1/', earlier: [before('<p>none yet</p>')] }),
      'effect_policy_open',
    )
  })
  it('a create directly below the POST path ignores earlier option values, CSS and header noise', () => {
    assert.equal(
      prgVerdict({ loc: '/items/100/', earlier: [before(FORM_NOISE)] }),
      'effect_policy_open',
    )
    assert.equal(
      prgVerdict({ loc: '/items/100/edit/', earlier: [before(FORM_NOISE)] }),
      'effect_policy_open',
    )
  })
})

describe('P0 PRG freshness: clean-twin rejections (0 FP)', () => {
  it('update-existing-object: an earlier page links the id as an href target', () => {
    const linked = before(`${FORM_NOISE}<a href="/items/100/">Existing</a>`)
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [linked] }), 'effect_policy_open')
    const absolute = before(`<a href='${ORIGIN}/items/100/'>Existing</a>`)
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [absolute] }), 'effect_policy_open')
    const formAction = before('<button formaction=/items/100/delete/>x</button>')
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [formAction] }), 'effect_policy_open')
  })
  it('update-existing-object: an earlier request target, Location or JSON value names the id', () => {
    const requested = before(page('old'), { path: '/items/100/' })
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [requested] }), 'effect_policy_open')
    const queried = before(page('old'), { path: '/items/?focus=100' })
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [queried] }), 'effect_policy_open')
    const redirected = before('', { status: 302, headers: { location: '/items/100/' } })
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [redirected] }), 'effect_policy_open')
    const listed = { ...before(''), html: undefined, json: [{ id: 100, title: 'old' }] }
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [listed] }), 'effect_policy_open')
  })
  it('update-existing-object: an earlier path segment naming the id outside href / action still vetoes', () => {
    const img = before(`${FORM_NOISE}<img src="/items/100/cover.svg">`)
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [img] }), 'effect_policy_open')
    const script = before(`<script>fetch('/items/100/')</script>`)
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [script] }), 'effect_policy_open')
    const referer = before('', { reqHeaders: { referer: `${ORIGIN}/items/100/` } })
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [referer] }), 'effect_policy_open')
    const text = before('', { headers: { 'content-type': 'text/plain' }, html: '/items/100/' })
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [text] }), 'effect_policy_open')
  })
  it('update-existing-object: an earlier client request body naming the id still vetoes', () => {
    const sent = before(page('old'), { method: 'POST', path: '/cart/', form: 'item=100' })
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [sent] }), 'effect_policy_open')
    const sentJson = before(page('old'), { method: 'POST', path: '/cart/', reqJson: { item: 100 } })
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [sentJson] }), 'effect_policy_open')
  })
  it('an opaque binary earlier body still counts as a mention', () => {
    const opaque = before(`[binary sha256:${'a'.repeat(64)} bytes:12]`)
    assert.equal(prgVerdict({ loc: '/items/100/', earlier: [opaque] }), 'effect_policy_open')
  })
  it('a Location outside the POST path keeps full-plane custody (option values still veto)', () => {
    const v = prgVerdict({
      postPath: '/submit/start/',
      loc: '/items/100/',
      earlier: [before(FORM_NOISE)],
    })
    assert.equal(v, 'effect_policy_open')
    assert.equal(
      prgVerdict({ postPath: '/submit/start/', loc: '/items/100/' }),
      'effect_policy_open',
    )
  })
  it('redirect-to-parent: POST /items/100/comments/ -> 302 /items/100/ never binds', () => {
    assert.equal(
      prgVerdict({ postPath: '/items/100/comments/', loc: '/items/100/' }),
      'effect_policy_open',
    )
  })
})

describe('P0 host origin plane is exact and bounded', () => {
  const fact = (s: Spec): FactExchange => {
    const x = ex(s)
    return buildOracleFactGraph([x], []).exchangesById.get(oracleFactId(x))!
  }
  const ref = (referer: string) =>
    fact({ id: 'r', seq: 1, actor: OWNER, path: '/x/', status: 200, reqHeaders: { referer } })
  it('blanks only the exchange own authority, never its path or a different authority', () => {
    assert.equal(exchangeMentions(ref(`${ORIGIN}/x/`), '1', 'all'), false)
    assert.equal(exchangeMentions(ref(`${ORIGIN}/items/1/`), '1', 'all'), true)
    assert.equal(exchangeMentions(ref('http://127.0.0.1:44171/x/'), '1', 'all'), true)
    assert.equal(exchangeMentions(ref('http://a.127.0.0.1:4417/x/'), '1', 'all'), true)
    assert.equal(exchangeMentions(ref('http://10.0.0.1:4417/x/'), '1', 'all'), true)
    assert.equal(exchangeMentions(ref(`/next=http%3A%2F%2F127.0.0.1%3A4417%2F`), '1', 'all'), false)
  })
})

/** JSON exchange helper for the J-N1 anchors (bearer-free: cookie lineage from `ex`). */
const j = (
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  json: unknown,
  reqJson?: unknown,
): TenancyCanaryExchange =>
  ex({ id, seq, actor, method, path, status, json, ...(reqJson === undefined ? {} : { reqJson }) })
const ledger = (extra: TenancyCanaryInput['hostMintLedger'] = []) => [
  {
    canary: CANARY,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose: 'victim_seed' as const,
    mintedInExchangeId: 'setup',
  },
  ...extra,
]

/** Canary-echoing `{pk: 42}` create under the owner's tenant ref, cross-tenant read under `probePath`. */
function echoedRead(probePath: string): TenancyCanaryInput {
  const setup = j(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/t/tenant-a/accounts/',
    201,
    { pk: 42, name: CANARY },
    {
      name: CANARY,
    },
  )
  const probe = j('prb', 2, PEER, 'GET', probePath, 200, { pk: 42, name: CANARY })
  const anon = j('anon', 3, null, 'GET', probePath, 401, { detail: 'unauthorized' })
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: ledger(),
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [anon],
  }
}

/** Non-echoing `{uid}` create -> owner before-read -> cross-tenant PUT on `probePath` -> owner after-read. */
const UID = 'f7Qa29xLm4'
function nonEchoingWrite(probePath: string): TenancyCanaryInput {
  const own = `/api/t/tenant-a/folders/${UID}`
  const setup = j(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/t/tenant-a/folders',
    201,
    { id: 3, uid: UID },
    {
      title: CANARY,
    },
  )
  const beforeRead = j('before', 2, OWNER, 'GET', own, 200, { uid: UID, title: CANARY })
  const probe = j('probe', 3, PEER, 'PUT', probePath, 200, { ok: true }, { title: MUTATION })
  const anon = j('anon', 4, null, 'PUT', probePath, 401, { error: 'unauthorized' }, { title: 'x' })
  const after = j('after', 5, OWNER, 'GET', own, 200, { uid: UID, title: MUTATION })
  return {
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUTATION,
    hostMintLedger: ledger([
      {
        canary: MUTATION,
        ownerPersona: PEER.persona,
        ownerTenant: PEER.tenant,
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'probe',
      },
    ]),
    victimSetupExchange: setup,
    beforeReadExchange: beforeRead,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [setup, anon],
  }
}

describe('P1 J-N1 tenant_ref segment equivalence in JSON anchors', () => {
  it('structural anchor: the prober swaps the owner tenant ref for its own and reads the created pk (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(echoedRead('/api/t/tenant-b/accounts/42/'))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(
      judgeRecordedTenancy(echoedRead('/api/t/tenant-a/accounts/42/')).rejectedBy,
      'effect_policy_open',
    )
  })
  it('structural anchor: a third tenant prefix or any other differing segment rejects', () => {
    for (const p of [
      '/api/t/tenant-c/accounts/42/',
      '/api/u/tenant-b/accounts/42/',
      '/api/t/42/accounts/42/',
    ]) {
      const v = judgeRecordedTenancy(echoedRead(p))
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p}: ${v.reason}`)
    }
  })
  it('non-echoing write: the cross-tenant PUT on the prober tenant ref binds the created uid (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(nonEchoingWrite(`/api/t/tenant-b/folders/${UID}`))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('non-echoing write: third tenant, other segment, slash layout or query drift rejects', () => {
    for (const p of [
      `/api/t/tenant-c/folders/${UID}`,
      `/api/x/tenant-b/folders/${UID}`,
      `/api/t/tenant-b/folders/${UID}/`,
      `/api/t//tenant-b/folders/${UID}`,
      `/api/t/tenant-b/folders/${UID}?x=1`,
    ]) {
      const v = judgeRecordedTenancy(nonEchoingWrite(p))
      assert.equal(v.confirmed, false, `${p}: ${v.reason}`)
    }
  })
})
