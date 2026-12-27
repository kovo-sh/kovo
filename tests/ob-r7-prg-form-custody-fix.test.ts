/**
 * OB-R7-1: server-rendered PRG create custody @kernel (multipart / repeated-key forms, `&` in a query, the origin
 * authority, and an empty GET body).
 *
 * The owner's form `POST` answers `302 Location: <show page>`, the owner's later HTML readbacks render the canary and a
 * peer reads the show page. Each true positive below was refused as `victim_object_binding_missing` before the fix:
 *   1. a multipart or repeated-key form body made the create's whole request address plane undecidable, so the create
 *      "named" its own id; the body is now read as whole tokens (the target and headers keep their slot reading);
 *   2. an earlier page linking `/en/123/list/?a=1&amp;b=2` was read as a raw substring (`3` inside `123`); only an `&`
 *      in a reference's PATH is now decoded (one layer), a query `&` never widens the reading;
 *   3. the `Host` header / absolute `Location` authority (`127.0.0.1:4417`) carried the small id `1` as a token; the
 *      origin authority is now blanked first;
 *   4. the listing arm's baseline `GET` recorded an empty body (`''`) while the probe recorded none;
 *   5. (k2 leg alone) the owner lineage walked the sealed ledger in the order it was handed, not host order.
 * Every true positive has a clean twin that still rejects: the form body echoing the id, an earlier page linking the id
 * through a character reference, an earlier page linking the show path, a baseline that sent a different body, a
 * readback on an unattested new credential.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import * as locationId from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { prgObjectLeg } from '../src/server/kernel/support/object-binding-prg-legs.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-reject-codes.ts'
import { victimLegsInputs } from '../src/server/kernel/support/tenancy-sealed-run.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const HOST = '127.0.0.1:4417'
const CANARY = 'kovo_tc_7d2a9c4e1b8f43a6d0c5e9b2f1a7d3c8'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PEER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
type Actor = typeof OWNER | null
const UNBOUND = 'victim_object_binding_missing'
const BOUNDARY = 'formBoundaryQx7Lm2'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly status: number
  readonly body?: string
  readonly contentType?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    ...(s.query ? { query: s.query } : {}),
    requestHeaders: {
      host: HOST,
      ...(s.actor ? { cookie: `sessionid=${s.fp ?? s.actor.persona}` } : {}),
      ...(s.contentType ? { 'content-type': s.contentType } : {}),
    },
    ...(s.body !== undefined ? { requestBody: s.body } : {}),
    status: s.status,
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
  `<html><body><h1>Record</h1><form><input name="title" value="${title}"></form></body></html>`
const FORM = 'application/x-www-form-urlencoded'
const multipart = (fields: Readonly<Record<string, string>>): string =>
  Object.entries(fields)
    .map(([k, v]) => `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join('')
    .concat(`--${BOUNDARY}--\r\n`)

interface Round {
  /** The create's path (`POST`) and its `Location` show page (the probe and readbacks read the show page). */
  readonly post: string
  readonly show: string
  readonly body: string
  readonly contentType: string
  readonly earlier?: readonly Spec[]
  readonly probe?: Partial<Spec>
  readonly baseline?: Spec
  /** Named third-tenant controls (the B10a denial a listing probe needs). */
  readonly controls?: readonly Spec[]
  /** The readback's credential fingerprint (`fp-b0`: the create's own lineage). */
  readonly readbackFp?: string
}
function inputOf(o: Round): TenancyCanaryInput {
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: o.post,
    status: 302,
    body: o.body,
    contentType: o.contentType,
    headers: { location: o.show },
    fp: 'fp-b0',
  })
  const read = (id: string, seq: number, fp = 'fp-b0'): TenancyCanaryExchange =>
    ex({ id, seq, actor: OWNER, path: o.show, status: 200, html: page(CANARY), fp })
  const reads = [read('follow', 11), read('readback', 12, o.readbackFp)]
  const baseline = o.baseline === undefined ? [] : [ex(o.baseline)]
  const probe = ex({
    id: 'prb',
    seq: 14,
    actor: PEER,
    path: o.show,
    status: 200,
    html: page(CANARY),
    ...o.probe,
  })
  const anon = ex({
    id: 'anon',
    seq: 20,
    actor: null,
    path: probe.path,
    ...(o.probe?.query ? { query: o.probe.query } : {}),
    status: 302,
    headers: { location: `/login/?next=${probe.path}` },
  })
  const all = [...(o.earlier ?? []).map(ex), create, ...reads, ...baseline]
  return {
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
    ...(baseline[0] === undefined ? {} : { attackerBaselineExchange: baseline[0] }),
    anonExchanges: [anon],
    controlExchanges: (o.controls ?? []).map(ex),
    transcript: [...all, anon],
  }
}
function verdict(o: Round): string {
  const v = evaluateTenancyCanary(inputOf(o))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

/**
 * The k2 PRG leg alone (`prgObjectLeg`) over the run's sealed inputs, with the sealed ledger handed over in reverse:
 * `bound:<arm>`, `refused:<refusal>` or `not_prg`.
 */
function reversedLedgerLeg(o: Round, id: string): string {
  const w = inputOf(o)
  const create = w.victimSetupExchange!
  const extra = [w.attackerBaselineExchange].flatMap(x => (x === undefined ? [] : [x]))
  const pool = [create, w.probeExchange, ...extra, ...(w.controlExchanges ?? [])]
  pool.push(...(w.anonExchanges ?? []), ...(w.transcript ?? []))
  const graph = buildOracleFactGraph(pool)
  const mintKey = oracleFactId(create)
  const prior = buildOracleFactGraph([])
  const at = victimLegsInputs(graph, w, create, mintKey, pool, 'prg', locationId, prior)
  const node = objectBindingKey(victimPrivateObjectHandle(id))
  assert.ok(at !== null && node !== null, 'the run seals')
  const leg = prgObjectLeg({
    ...at.legs,
    ledger: [...at.legs.ledger].reverse(),
    responseHeaderValues: (x: BindingExchange) => x.responseHeaderValues,
    node,
  })
  return leg.kind === 'bound'
    ? `bound:${leg.arm}`
    : leg.kind === 'refused'
      ? `refused:${leg.refusal}`
      : leg.kind
}

const notes = { post: '/notes/add/', show: '/notes/77/' }

describe('OB-R7-1 (1): multipart and repeated-key form creates keep id custody', () => {
  it('TP: a multipart create whose body never names the id binds', () => {
    const body = multipart({ title: CANARY, tag: 'blue' })
    const contentType = `multipart/form-data; boundary=${BOUNDARY}`
    assert.equal(verdict({ ...notes, body, contentType }), 'confirmed')
  })
  it('TP: a create repeating a form key binds', () => {
    assert.equal(
      verdict({ ...notes, body: `tag=a&tag=b&title=${CANARY}`, contentType: FORM }),
      'confirmed',
    )
  })
  it('FP twin: a multipart create whose body echoes the id never binds', () => {
    const body = multipart({ title: CANARY, ref: '77' })
    const contentType = `multipart/form-data; boundary=${BOUNDARY}`
    assert.equal(verdict({ ...notes, body, contentType }), UNBOUND)
  })
  it('FP twin: a repeated-key create naming the id (raw or escaped) never binds', () => {
    for (const body of [`tag=77&tag=b&title=${CANARY}`, `tag=%37%37&tag=b&title=${CANARY}`])
      assert.equal(verdict({ ...notes, body, contentType: FORM }), UNBOUND, body)
  })
})

describe('OB-R7-1 (2): an `&` in an earlier query never reads as a raw substring', () => {
  const requests = { post: '/en/request/add/', show: '/en/request/3/' }
  const form = { body: `title=${CANARY}`, contentType: FORM }
  const listing = (href: string): Spec => ({
    id: 'listing',
    seq: 2,
    actor: OWNER,
    path: '/en/123/list/',
    query: { a: '1', b: '2' },
    status: 200,
    html: `<html><body><a href="${href}">next</a></body></html>`,
    fp: 'fp-b0',
  })
  it('TP: an earlier page under `/en/123/` linking a query with `&amp;` leaves the small id 3 fresh', () => {
    assert.equal(
      verdict({ ...requests, ...form, earlier: [listing('/en/123/list/?a=1&amp;b=2')] }),
      'confirmed',
    )
  })
  it('FP twin: an earlier page linking the show path through a character reference never binds', () => {
    assert.equal(
      verdict({ ...requests, ...form, earlier: [listing('/en/request/&#51;/')] }),
      UNBOUND,
    )
  })
})

describe('OB-R7-1 (3): the origin authority never names a small id', () => {
  const snaps = { post: '/snapshots/save-snapshot/', show: '/snapshots/view-snapshot/1/' }
  const form = { body: `title=${CANARY}`, contentType: FORM }
  const login: Spec = {
    id: 'login',
    seq: 1,
    actor: OWNER,
    method: 'POST',
    path: '/accounts/login/',
    status: 302,
    body: 'username=owner',
    contentType: FORM,
    headers: { location: `${ORIGIN}/snapshots/` },
    fp: 'fp-b0',
  }
  const index = (html: string): Spec => ({
    id: 'index',
    seq: 2,
    actor: OWNER,
    path: '/snapshots/',
    status: 200,
    html,
    fp: 'fp-b0',
  })
  it('TP: `Host: 127.0.0.1:4417` and an absolute earlier `Location` leave id 1 fresh', () => {
    const earlier = [login, index('<html><body><a href="/snapshots/new/">new</a></body></html>')]
    assert.equal(verdict({ ...snaps, ...form, earlier }), 'confirmed')
  })
  it('FP twin: an earlier page linking the show page never binds', () => {
    const linked = index('<a href="http://127.0.0.1:4417/snapshots/view-snapshot/1/">one</a>')
    assert.equal(verdict({ ...snaps, ...form, earlier: [login, linked] }), UNBOUND)
  })
})

describe('OB-R7-1 (4): the listing baseline reads an empty GET body as no body', () => {
  const form = { body: `title=${CANARY}`, contentType: FORM }
  const baseline = (body: string): Spec => ({
    id: 'baseline',
    seq: 13,
    actor: PEER,
    path: '/notes/export/',
    query: { id: '5' },
    status: 200,
    html: '<html><body>nothing</body></html>',
    body,
  })
  const probe = { path: '/notes/export/', query: { id: '77' } }
  const THIRD = { persona: 'principal_c', tenant: 'tenant-c', role: 'owner' }
  const controls: Spec[] = [
    { id: 'third', seq: 16, actor: THIRD, ...probe, status: 403, html: 'denied' },
  ]
  it("TP: a baseline recording `''` beside a probe recording no body binds the query delta", () => {
    assert.equal(
      verdict({ ...notes, ...form, probe, controls, baseline: baseline('') }),
      'confirmed',
    )
  })
  it('FP twin: a baseline that sent a different body never binds the query delta', () => {
    assert.equal(
      verdict({ ...notes, ...form, probe, controls, baseline: baseline('x=1') }),
      UNBOUND,
    )
  })
})

describe('OB-R7-1 (5): the owner lineage walks host order, never the ledger order it is handed', () => {
  const form = { body: `title=${CANARY}`, contentType: FORM }
  it('TP: a sealed ledger handed over in reverse still binds the owner readback', () => {
    assert.equal(verdict({ ...notes, ...form }), 'confirmed')
    assert.equal(reversedLedgerLeg({ ...notes, ...form }, '77'), 'bound:path_swap')
  })
  it('FP twin: a reversed ledger whose readback switched credential unattested never binds', () => {
    const broken = { ...notes, ...form, readbackFp: 'fp-other' }
    assert.equal(verdict(broken), UNBOUND)
    assert.equal(reversedLedgerLeg(broken, '77'), 'refused:no_owner_readback')
  })
})
