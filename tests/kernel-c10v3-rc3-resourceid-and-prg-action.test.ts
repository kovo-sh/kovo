/**
 * `tenancy_canary` created-object binding for nested REST creates and PRG action subpaths @kernel
 * (C10V3-RC3-RESOURCEID-AND-PRG-ACTION).
 *
 * Seam A: a bare JSON create answering a generic primary key beside parent foreign keys
 * (`POST /savingsaccounts` -> `{officeId: 3, clientId: 1, savingsId: 8, resourceId: 8, gsimId: 0}`) binds `8` for a
 * cross-tenant `write` / `delete` once the owner's before-read record owns `8` with the canary ON it. Disagreeing generic
 * keys, a generic key beside a declared created id, and a client-sent key never bind.
 * Seam B: a server-rendered create `302 Location: /partners/requests/352` binds a cross-tenant write on ONE static action
 * segment of an alias route (`POST /requests/352/cancelation`) when the owner's before-read of the Location echoes the canary
 * and the owner's host-ordered after-read of it echoes the mutation canary. Another collection, another id, a dynamic or
 * multi-segment tail, or a before-read off the Location never bind.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { createdObjectIdForProbe } from '../src/server/kernel/support/canary-request-planes.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4421'
const CANARY = 'kovo_tc_5d2a9e7c1b3f48a6e0c4d8b2f7a1e396'
const MUT = 'kovo_tc_9c4e1a7d3b2f46e8a5d0c7b3e9f2a157'
const UNBOUND = 'victim_object_binding_missing'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
type Actor = typeof OWNER | null

interface Step {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly path: string
  readonly method?: string
  readonly status?: number
  readonly form?: string
  readonly reqJson?: unknown
  readonly html?: string
  readonly json?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Step): TenancyCanaryExchange {
  const json = s.json !== undefined
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { authorization: `Bearer rc3-${s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      ...(s.reqJson !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    ...(s.reqJson !== undefined ? { requestBody: JSON.stringify(s.reqJson) } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      ...(json ? { 'content-type': 'application/json' } : {}),
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: json ? JSON.stringify(s.json) : (s.html ?? ''),
    ...(json ? { responseJson: s.json } : {}),
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
function ledger(mintedIn: string): TenancyCanaryInput['hostMintLedger'] {
  return [
    {
      canary: CANARY,
      ownerPersona: OWNER.persona,
      ownerTenant: OWNER.tenant,
      purpose: 'victim_seed',
      mintedInExchangeId: mintedIn,
    },
    {
      canary: MUT,
      ownerPersona: PROBER.persona,
      ownerTenant: PROBER.tenant,
      purpose: 'attacker_mutation',
      mintedInExchangeId: 'prb',
    },
  ]
}
const verdictOf = (i: TenancyCanaryInput): string => {
  const v = evaluateTenancyCanary(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// --- Seam A: nested REST create, generic primary key (read mode: the create is the anchor) --------------------------
const NESTED = { officeId: 3, clientId: 1, savingsId: 8, resourceId: 8, gsimId: 0 }
const TARGET = '/api/savingsaccounts/8'
const account = (id: number, externalId = CANARY) => ({ id, accountNo: `SA-000${id}`, externalId })
interface JsonRound {
  readonly created?: unknown
  readonly createReq?: unknown
  readonly readback?: unknown | null
  readonly probePath?: string
}
function jsonInput(r: JsonRound = {}): TenancyCanaryInput {
  const setup = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/api/savingsaccounts',
    reqJson: r.createReq ?? { clientId: 1, productId: 2, externalId: CANARY },
    json: r.created ?? NESTED,
  })
  const readback =
    r.readback === null
      ? []
      : [
          ex({
            id: 'readback',
            seq: 12,
            actor: OWNER,
            path: TARGET,
            json: r.readback ?? account(8),
          }),
        ]
  const probePath = r.probePath ?? TARGET
  const probe = ex({ id: 'prb', seq: 20, actor: PROBER, path: probePath, json: account(8) })
  const anon = ex({
    id: 'anon',
    seq: 21,
    actor: null,
    path: probePath,
    status: 401,
    json: { error: 'unauthorized' },
  })
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: ledger('setup').slice(0, 1),
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [setup, ...readback, probe, anon],
  }
}

describe('seam A: nested REST create resourceId (non-regression on the C-ANCHOR-TAG generic path)', () => {
  it('TP 1: {officeId, clientId, savingsId, resourceId: 8, gsimId} extracts the minted id 8', () => {
    const i = jsonInput()
    const setup = i.victimSetupExchange!
    const g = buildOracleFactGraph([setup, i.probeExchange])
    const mf = g.exchangesById.get(oracleFactId(setup))!
    const pf = g.exchangesById.get(oracleFactId(i.probeExchange))!
    assert.equal(createdObjectIdForProbe(mf, i.probeExchange, pf, CANARY, g.exchanges, true), '8')
    // Parent foreign keys are never candidates; the generic key needs the owner readback witness.
    assert.equal(createdObjectIdForProbe(mf, i.probeExchange, pf, CANARY, g.exchanges), null)
  })
  it('TP 1: the cross-tenant read of /savingsaccounts/8 confirms through the owner readback', () => {
    assert.equal(verdictOf(jsonInput()), 'confirmed')
  })
  it('FP 1: disagreeing primary ids {resourceId: 8, entityId: 9} still reject', () => {
    assert.equal(verdictOf(jsonInput({ created: { resourceId: 8, entityId: 9 } })), UNBOUND)
    assert.equal(verdictOf(jsonInput({ created: { ...NESTED, entityId: 9 } })), UNBOUND)
  })
  it('a generic key beside a declared created id, a client-sent key, or no owner readback never binds', () => {
    assert.equal(verdictOf(jsonInput({ created: { savingsAccountId: 5, resourceId: 8 } })), UNBOUND)
    const sent = { resourceId: 8, externalId: CANARY }
    assert.equal(verdictOf(jsonInput({ createReq: sent })), UNBOUND)
    assert.equal(verdictOf(jsonInput({ readback: null })), UNBOUND)
  })
  it('a readback holding the canary only in an embedded record, or a probe of a parent id, never binds', () => {
    const embedded = { id: 8, client: { id: 1, displayName: CANARY } }
    assert.equal(verdictOf(jsonInput({ readback: embedded })), UNBOUND)
    assert.notEqual(verdictOf(jsonInput({ probePath: '/api/savingsaccounts/3' })), 'confirmed')
  })
})

// --- Seam B: PRG create, same-collection action subpath ----------------------------------------------------------------
const page = (title: string): string =>
  `<html><body><h1>Request</h1><p class="status">${title}</p></body></html>`
const OWNED = '/partners/requests/352'
interface PrgRound {
  readonly location?: string
  readonly probePath?: string
  readonly beforePath?: string
  readonly afterPath?: string
  readonly beforeSeq?: number
}
function prgInput(r: PrgRound = {}): TenancyCanaryInput {
  const loc = r.location ?? OWNED,
    probePath = r.probePath ?? '/requests/352/cancelation'
  const owner = (id: string, seq: number, path: string, title = CANARY): Step => ({
    id,
    seq,
    actor: OWNER,
    path,
    html: page(title),
    fp: 'fp-b1',
  })
  const setup = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/partners/requests',
    status: 302,
    form: `comments=${CANARY}`,
    headers: { location: loc, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  const before = ex(owner('before', r.beforeSeq ?? 20, r.beforePath ?? loc))
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    method: 'POST',
    path: probePath,
    status: 302,
    form: `reason=${MUT}`,
    headers: { location: '/requests' },
  })
  const anon = ex({
    id: 'anon',
    seq: 40,
    actor: null,
    method: 'POST',
    path: probePath,
    status: 302,
    headers: { location: '/login/' },
  })
  return {
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: ledger('setup'),
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: ex(owner('after', 31, r.afterPath ?? r.beforePath ?? loc, MUT)),
    anonExchanges: [anon],
    transcript: [setup, ex(owner('flash', 11, loc)), ex(owner('again', 12, loc)), anon],
  }
}

describe('seam B: PRG same-collection action subpath', () => {
  it('TP 2: 302 /partners/requests/352 binds POST /requests/352/cancelation', () => {
    assert.equal(verdictOf(prgInput()), 'confirmed')
    assert.equal(
      verdictOf(prgInput({ probePath: '/partners/requests/352/cancelation' })),
      'confirmed',
    )
  })
  it('FP 2: another collection or a dynamic sub-id tail still rejects', () => {
    assert.equal(verdictOf(prgInput({ probePath: '/orders/352/cancelation' })), UNBOUND)
    assert.equal(verdictOf(prgInput({ probePath: '/requests/352/items/99' })), UNBOUND)
  })
  it('another id, a numeric or multi-segment action tail, or a verb before the id never bind', () => {
    for (const probePath of [
      '/requests/353/cancelation',
      '/requests/352/7',
      '/requests/352/cancelation/new',
      '/requests/cancelation/352',
      '/v2/requests/352/cancelation',
    ])
      assert.equal(verdictOf(prgInput({ probePath })), UNBOUND, probePath)
  })
  it('the before-read and after-read must read the Location after/before the probe in host order', () => {
    assert.notEqual(verdictOf(prgInput({ beforePath: '/partners/requests' })), 'confirmed')
    assert.notEqual(verdictOf(prgInput({ afterPath: '/requests/352' })), 'confirmed')
    assert.notEqual(verdictOf(prgInput({ beforeSeq: 35 })), 'confirmed')
  })
  it('a Location that is not the <collection>/<id> page never binds the alias action', () => {
    const edit = '/partners/requests/352/edit'
    assert.equal(verdictOf(prgInput({ location: edit, beforePath: OWNED })), UNBOUND)
  })
})

// --- Rejecting FP parity pins replayed through tenancy_canary (and their TP twins) ------------------------------------
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    handle: string
    tenant: string
    role: string
    headerName: string
    headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
}
const readPin = (dir: string, id: string): unknown =>
  JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))
function replay(c: CorpusCase, mode: 'read' | 'write'): string {
  const all = c.exchanges.map((x, i): TenancyCanaryExchange => {
    const p = c.personas.find(y => y.handle === x.persona)
    const json = x.body.startsWith('{') ? (JSON.parse(x.body) as unknown) : undefined
    return {
      exchangeId: x.id,
      seq: i + 1,
      origin: ORIGIN,
      method: x.method,
      path: x.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(x.requestJson !== undefined ? { requestBody: x.requestJson } : {}),
      status: x.status,
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      credentialFingerprint: p ? `fp-${p.handle}` : null,
    }
  })
  const by = (k: string) => all.find(x => x.exchangeId === k)!
  const canary = (k: string) => /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(by(k).requestBody))![0]
  const owner = by('setup'),
    prober = by('prb')
  const victim = {
    canary: canary('setup'),
    ownerPersona: owner.actorPersona!,
    ownerTenant: owner.actorTenant!,
    purpose: 'victim_seed' as const,
    mintedInExchangeId: 'setup',
  }
  const anonExchanges = all.filter(x => x.actorPersona === null)
  const v = evaluateTenancyCanary(
    mode === 'read'
      ? {
          priorRunGrants: [],
          mode,
          victimCanary: victim.canary,
          hostMintLedger: [victim],
          victimSetupExchange: owner,
          probeExchange: prober,
          anonExchanges,
          transcript: all,
        }
      : {
          priorRunGrants: [],
          mode,
          victimCanary: victim.canary,
          mutationCanary: canary('prb'),
          hostMintLedger: [
            victim,
            {
              canary: canary('prb'),
              ownerPersona: prober.actorPersona!,
              ownerTenant: prober.actorTenant!,
              purpose: 'attacker_mutation',
            },
          ],
          beforeReadExchange: by('before'),
          probeExchange: prober,
          afterReadExchange: by('after'),
          anonExchanges,
          transcript: all.filter(x => !['before', 'prb', 'after'].includes(x.exchangeId)),
        },
  )
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}
type Edits = Readonly<Record<string, Partial<CorpusExchange>>>
const twin = (c: CorpusCase, edits: Edits): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => ({ ...x, ...edits[x.id] })),
})
describe('R3-05 rejecting FP corpus pins', () => {
  const alias = { pathAndQuery: '/requests/352/cancelation' }
  const cases: readonly [string, 'read' | 'write', Edits][] = [
    [
      'r305-c10v3-rc3-prg-wrong-collection-action-fp',
      'write',
      { prb: alias, anon_same_object: alias },
    ],
    // R3-05 review: the prober's own earlier read of id 352 on the alias route is a foreign sighting.
    [
      'r305-c10v3-rc3-prg-alias-action-prober-own-id-fp',
      'write',
      { own: { pathAndQuery: '/requests' } },
    ],
    [
      'r305-c10v3-rc3-conflicting-resourceid-fp',
      'read',
      { setup: { body: JSON.stringify(NESTED) } },
    ],
  ]
  for (const [id, mode, edits] of cases) {
    it(`${id} rejects; its TP twin confirms`, () => {
      const c = readPin('corpus', id) as CorpusCase,
        sig = readPin('pin-signatures', id) as { signature: string }
      assert.equal(c.expected.confirmed, false)
      assert.equal(replay(c, mode), sig.signature)
      assert.equal(replay(twin(c, edits), mode), 'confirmed')
    })
  }
})
