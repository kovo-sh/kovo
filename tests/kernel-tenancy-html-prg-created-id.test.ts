/**
 * `tenancy_canary` read over a server-rendered PRG create @kernel (TENANCY-HTML-PRG-CREATED-ID).
 *
 * The owner's form `POST` answers `302 Location: /edit/4/?language=en`; the created id binds only through the owner's
 * own later HTML readback of that `Location` on the create's credential lineage (cookie rotation included), never the
 * first exchange after the redirect. Clean twins (flash replay, pre-existing id, client-reflected id, cross-origin or
 * duplicated `Location`, broken lineage, JSON probe, foreign prefix) all reject; the host never binds a PRG setup whose
 * `Location` the broker attested duplicated or clipped.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { extractPrgRedirectId } from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { HEADER_VALUE_CEILING_CHARS } from '../src/server/boundary/transport/broker-response-custody.ts'
import { redirectCreatedSetupOf } from '../src/server/verify/coding-prove/prove-redirect-create.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_4c7e1a9d3b6f48a2c0e5d8b1f7a3c962'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PEER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
type Actor = typeof OWNER | null

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly status: number
  readonly form?: string
  readonly html?: string
  readonly json?: unknown
  readonly headers?: Readonly<Record<string, string>>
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
    ...(s.query ? { query: s.query } : {}),
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.fp ?? s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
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
  `<html><body><h1>Edit submission</h1><form><input name="title" value="${title}"></form></body></html>`

interface Round {
  readonly loc?: string
  readonly locHeaders?: Readonly<Record<string, string>>
  readonly form?: string
  readonly earlier?: readonly Spec[]
  readonly follow?: Partial<Spec>
  readonly readback?: Partial<Spec> | null
  readonly probe?: Partial<Spec>
  readonly mintedIn?: string
  readonly later?: readonly Spec[]
}
const LOC = '/edit/4/?language=en'
function round(o: Round = {}): { create: TenancyCanaryExchange; all: TenancyCanaryExchange[] } {
  const earlier = (o.earlier ?? []).map(ex)
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/submit/start/',
    status: 302,
    form: o.form ?? `title=${CANARY}`,
    headers: o.locHeaders ?? { location: o.loc ?? LOC, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  const after = { path: '/edit/4/', query: { language: 'en' }, status: 200, actor: OWNER }
  const follow = ex({
    id: 'follow',
    seq: 11,
    ...after,
    html: page(CANARY),
    headers: { 'set-cookie': 'sessionid=r2; HttpOnly' },
    fp: 'fp-b1',
    ...o.follow,
  })
  const readback =
    o.readback === null
      ? []
      : [ex({ id: 'readback', seq: 12, ...after, html: page(CANARY), fp: 'fp-b2', ...o.readback })]
  const probe = ex({
    id: 'prb',
    seq: 13,
    actor: PEER,
    path: '/edit/4/',
    status: 200,
    html: page(CANARY),
    ...o.probe,
  })
  return {
    create,
    all: [...earlier, create, follow, ...readback, ...(o.later ?? []).map(ex), probe],
  }
}
function verdict(o: Round = {}): string {
  const { create, all } = round(o)
  const probe = all.find(e => e.exchangeId === 'prb')!
  const anon = ex({
    id: 'anon',
    seq: 20,
    actor: null,
    path: probe.path,
    status: 302,
    headers: { location: `/login/?next=${probe.path}` },
  })
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: o.mintedIn ?? 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...all.filter(e => e !== probe), anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'

describe('HTML PRG created id: true positives', () => {
  it('binds POST -> 302 /edit/4/?language=en through a rotated-cookie owner HTML readback', () => {
    assert.equal(verdict(), 'confirmed')
  })
  it('binds a non-trailing id before a static action suffix; the probe may drop the suffix', () => {
    const items = { path: '/items/4/edit', query: {} }
    assert.equal(
      verdict({
        loc: '/items/4/edit',
        follow: items,
        readback: items,
        probe: { path: '/items/4' },
      }),
      'confirmed',
    )
  })
  it('the canary token containing the id digit never counts as a request mention (whole-token custody)', () => {
    const { create, all } = round()
    const g = buildOracleFactGraph(all, [])
    const mf = g.exchangesById.get(oracleFactId(create))!
    assert.deepEqual(extractPrgRedirectId(mf, g.exchanges), {
      id: '4',
      segments: ['edit', '4'],
      index: 1,
    })
  })
})

describe('HTML PRG created id: clean-twin rejections (0 FP)', () => {
  it('failed-create flash redirect: only the first follow-up echoes the canary', () => {
    assert.equal(verdict({ readback: { html: page('untitled') } }), UNBOUND)
    assert.equal(verdict({ readback: null }), UNBOUND)
  })
  it('existing-object redirect: the id appeared in an earlier response (POST -> 302 /teams/99)', () => {
    const team = {
      loc: '/teams/99/',
      follow: { path: '/teams/99/', query: {} },
      readback: { path: '/teams/99/', query: {} },
      probe: { path: '/teams/99/' },
    }
    assert.equal(verdict(team), 'confirmed')
    const listing: Spec = {
      id: 'listing',
      seq: 2,
      actor: OWNER,
      path: '/teams/',
      status: 200,
      html: '<a href="/teams/99/">Shared</a>',
      fp: 'fp-b0',
    }
    assert.equal(verdict({ ...team, earlier: [listing] }), UNBOUND)
  })
  it('re-issued id: the server also redirects another independent submit to it (shared container)', () => {
    const peerSubmit: Spec = {
      id: 'peer-submit',
      seq: 13,
      actor: PEER,
      method: 'POST',
      path: '/submit/start/',
      status: 302,
      form: 'title=hello',
      headers: { location: LOC },
    }
    const ownerAgain: Spec = { ...peerSubmit, id: 'owner-submit', actor: OWNER, fp: 'fp-b2' }
    const probe = { seq: 14 }
    assert.equal(verdict({ later: [peerSubmit], probe }), UNBOUND)
    assert.equal(verdict({ later: [ownerAgain], probe }), UNBOUND)
    // A redirect whose own request names the id (an edit save) is not a second mint: binding holds, later gates judge it.
    const editSave: Spec = { ...ownerAgain, id: 'edit-save', path: '/edit/4/' }
    assert.equal(verdict({ later: [editSave], probe }), 'intervening_victim_mutation')
  })
  it('client-reflected id: the create request names the id (raw or escaped)', () => {
    assert.equal(verdict({ form: `title=${CANARY}&pk=4` }), UNBOUND)
    assert.equal(verdict({ form: `title=${CANARY}&pk=%34` }), UNBOUND)
  })
  it('cross-origin, fragment, duplicated or multi-valued Location never names the object', () => {
    assert.equal(verdict({ loc: 'http://other.example/edit/4/?language=en' }), UNBOUND)
    assert.equal(verdict({ loc: '/edit/4/#top' }), UNBOUND)
    assert.equal(verdict({ loc: '/edit/4/?language=en, /edit/5/' }), UNBOUND)
    // FIX-QA-6BADE8AAD-BUILDER-LOWER-HEADERS: a case-folded repeat now fails fact-graph integrity first.
    assert.equal(
      verdict({ locHeaders: { location: LOC, Location: '/edit/5/' } }),
      'transcript_integrity_failed',
    )
  })
  it('two digit-bearing Location segments are ambiguous', () => {
    const v2 = { path: '/v2/edit/4/', query: {} }
    assert.equal(
      verdict({ loc: '/v2/edit/4/', follow: v2, readback: v2, probe: { path: '/v2/edit/4/' } }),
      UNBOUND,
    )
  })
  it('a readback off the create credential lineage, or by another persona, never binds', () => {
    assert.equal(verdict({ follow: { headers: {} } }), UNBOUND)
    assert.equal(verdict({ readback: { fp: '' } }), UNBOUND)
    assert.equal(verdict({ readback: { actor: PEER, fp: 'fp-a' } }), UNBOUND)
  })
  it('a readback of another path, a reflected readback, or a JSON readback never binds', () => {
    assert.equal(verdict({ readback: { path: '/submissions/', query: {} } }), UNBOUND)
    assert.equal(verdict({ readback: { query: { q: CANARY } } }), UNBOUND)
    assert.equal(verdict({ readback: { html: undefined, json: { title: CANARY } } }), UNBOUND)
  })
  it('the probe must address the id at the Location prefix with a non-JSON body', () => {
    assert.equal(verdict({ probe: { path: '/review/4/' } }), UNBOUND)
    assert.equal(verdict({ probe: { path: '/edit/4/5' } }), UNBOUND)
    assert.notEqual(verdict({ probe: { html: undefined, json: { title: CANARY } } }), 'confirmed')
  })
  it('the host mint ledger must name this create as the victim-seed mint (upstream anchor gate)', () => {
    assert.equal(verdict({ mintedIn: 'follow' }), 'victim_setup_exchange_id_mismatch')
  })
})

describe('host PRG setup binding: broker Location custody', () => {
  const mint = { handle: 'h1', plaintext: CANARY }
  const rec = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
    exchangeId: `x${over.seq ?? 1}`,
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/edit/4/',
    pathAndQuery: '/edit/4/?language=en',
    query: { language: 'en' },
    rawRequestUrl: '/edit/4/?language=en',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: page(CANARY),
    responseJson: undefined,
    actorPersona: OWNER.persona,
    actorTenant: OWNER.tenant,
    actorRole: null,
    credentialFingerprint: 'fp-b0',
    usedHandles: [],
    ...over,
  })
  const setup = (over: Partial<RecordedProveExchange> = {}): RecordedProveExchange =>
    rec({
      seq: 1,
      method: 'POST',
      path: '/submit/start/',
      pathAndQuery: '/submit/start/',
      status: 302,
      responseHeaders: { location: LOC },
      responseBody: '',
      roleTag: 'victimSetup',
      usedHandles: ['h1'],
      headerCustody: { locationCount: 1, headerTruncated: false },
      ...over,
    })
  const reads = [rec({ seq: 2 }), rec({ seq: 3 })]
  it('binds an attested single Location', () => {
    assert.equal(redirectCreatedSetupOf([setup(), ...reads], mint)?.seq, 1)
  })
  it('never binds a duplicated, truncated or ceiling-clipped Location', () => {
    for (const over of [
      { headerCustody: { locationCount: 2, headerTruncated: false } },
      { headerCustody: { locationCount: 1, headerTruncated: true } },
      { responseHeaders: { location: `/edit/4/${'a'.repeat(HEADER_VALUE_CEILING_CHARS)}` } },
    ])
      assert.equal(redirectCreatedSetupOf([setup(over), ...reads], mint), undefined)
  })
})
