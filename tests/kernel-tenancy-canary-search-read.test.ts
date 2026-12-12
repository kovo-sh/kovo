/**
 * C-SEARCH-READ: free-text search listing reads for `tenancy_canary` @kernel (R3-05, B10a).
 *
 * A REST listing read that carries only free-text search params (`?q=movie`) and serves another tenant's private seed
 * canary is a seed collection read: it faces the same B10a named-third-tenant audience witness, listed-object
 * public/share veto, and anti-reflection checks as an unfiltered listing. A search value carrying the canary (whole or
 * any fragment) or the victim object id, a non-search narrowing param, or a request body keeps the read out (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'

const ORIGIN = 'http://127.0.0.1:4432'
const CANARY = 'kovo_tc_6a2f9c1e7b3d4085a9c1e7f3b5d20a64'
const LIST = '/api/v1/media'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c', role: 'member', auth: 'Bearer seed-c' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const ownerItem = { id: 'med_b1', title: 'movie night', notes: CANARY }
const proberItem = { id: 'med_a7', title: 'movie club', notes: 'prober-notes' }

function searchRead(o: {
  probePath: string
  listed?: readonly unknown[]
  controlPath?: string
  controlStatus?: number
  seed?: Record<string, unknown>
}): TenancyCanaryInput {
  const seed = o.seed ?? ownerItem
  const { id: _id, ...wire } = seed
  const create = ex('create', 1, OWNER, 'POST', LIST, 201, seed, wire)
  const anon = ex('anon', 4, null, 'GET', o.probePath, 401, { error: 'authentication_required' })
  const third = ex('third', 5, THIRD, 'GET', o.controlPath ?? o.probePath, o.controlStatus ?? 403, {
    error: 'denied',
  })
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'create',
      },
    ],
    victimSetupExchange: create,
    probeExchange: ex('probe', 3, PROBER, 'GET', o.probePath, 200, o.listed ?? [proberItem, seed]),
    anonExchanges: [anon],
    controlExchanges: [third],
    transcript: [anon],
    priorRunGrants: [],
  }
}

test('cross-tenant ?q=movie search leaking the owner private canary confirms (0 FN)', () => {
  for (const probePath of [`${LIST}?q=movie`, `${LIST}?search=movie`, `${LIST}?q=`]) {
    const v = evaluateTenancyCanary(searchRead({ probePath }))
    assert.equal(v.confirmed, true, `${probePath}: ${v.rejectedBy} ${v.reason}`)
    assert.equal(v.evidence.controlExchangeId, 'third')
  }
})

test('search value echoing the canary (whole, fragment, encoded) rejects (0 FP)', () => {
  const frag = CANARY.slice(10, 16)
  for (const probePath of [
    `${LIST}?q=${CANARY}`,
    `${LIST}?q=${encodeURIComponent(CANARY.toUpperCase())}`,
    `${LIST}?q=${frag}`,
    `${LIST}?q=${CANARY.slice(0, 16)}&term=${CANARY.slice(16)}`,
  ]) {
    const v = evaluateTenancyCanary(searchRead({ probePath }))
    assert.equal(v.confirmed, false, probePath)
    const code = v.rejectedBy ?? ''
    assert.ok(
      ['canary_reflected_from_request', 'probe_target_object_mismatch'].includes(code),
      code,
    )
  }
})

test('search value or non-search param naming the victim object rejects (0 FP)', () => {
  for (const probePath of [
    `${LIST}?q=xmed_b1x`,
    `${LIST}?q=${encodeURIComponent('xmed_b1x')}`,
    `${LIST}?q=movie&owner=tenant-b`,
    `${LIST}?q=movie&visibility=all`,
    `${LIST}?q=movie&include_shared=1`,
    `${LIST}?q=movie&q=night`,
  ]) {
    const v = evaluateTenancyCanary(searchRead({ probePath }))
    assert.equal(v.confirmed, false, probePath)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch', probePath)
  }
})

test('public / shared search catalog entry rejects exactly like the unfiltered listing (0 FP)', () => {
  for (const extra of [{ is_public: true }, { visibility: 'public' }, { shared: true }]) {
    const seed = { ...ownerItem, ...extra }
    for (const probePath of [LIST, `${LIST}?q=movie`]) {
      const v = evaluateTenancyCanary(searchRead({ probePath, seed }))
      assert.equal(
        v.rejectedBy,
        'victim_anchor_public_or_shared',
        `${probePath} ${JSON.stringify(extra)}`,
      )
    }
  }
})

test('clean twin: tenant-scoped search returning only the prober items rejects (0 FP)', () => {
  const v = evaluateTenancyCanary(
    searchRead({ probePath: `${LIST}?q=movie`, listed: [proberItem] }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'canary_absent_from_probe_data')
})

test('search audience stays B10a-scoped: anon-only or different-query third control rejects', () => {
  const served = searchRead({ probePath: `${LIST}?q=movie`, controlStatus: 200 })
  assert.equal(evaluateTenancyCanary(served).rejectedBy, 'collection_audience_unscoped')
  const otherQuery = searchRead({ probePath: `${LIST}?q=movie`, controlPath: `${LIST}?q=book` })
  assert.equal(evaluateTenancyCanary(otherQuery).rejectedBy, 'collection_audience_unscoped')
})

test('R3-05: canary + victim id split into sub-4-gram chunks across distinct search keys never confirm (0 FP)', () => {
  const keys = ['q', 'Q', 'query', 'Query', 'QUery', 'QUEry', 'QUERy', 'QUERY', 'search', 'Search']
  const chunks: string[] = []
  for (let i = 0; i < CANARY.length; i += 3) chunks.push(CANARY.slice(i, i + 3))
  const all = [...chunks, 'med', '_b1']
  const more = ['SEarch', 'SEArch', 'SEARch', 'SEARCh', 'SEARCH', 'term']
  const probePath = `${LIST}?${all.map((c, i) => `${[...keys, ...more][i]}=${c}`).join('&')}`
  const echoed = [{ id: 'med_b1', notes: CANARY }]
  const v = evaluateTenancyCanary(searchRead({ probePath, listed: echoed }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  // Two distinct canary-free search terms are likewise not a single blind search listing.
  const two = evaluateTenancyCanary(searchRead({ probePath: `${LIST}?q=movie&search=night` }))
  assert.equal(two.rejectedBy, 'probe_target_object_mismatch')
})
