/**
 * Query-carrying listing reads for `tenancy_canary` @kernel (R3-05, B10a; post-merge P0 pmr-3e06adebfc3c).
 *
 * Only a canonical unfiltered listing is a seed collection read. A param's key name is no wire evidence that it cannot
 * scope the listing (a `term` / `query` key may carry a tenant, period, or saved-filter selector), so every
 * query-carrying REST listing stays out of the seed-collection path whatever its key is called (0 FP). The upstream
 * anti-reflection and listed-object public/share vetoes still fire first.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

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

test('query-carrying listing never confirms from its key name alone (pmr-3e06adebfc3c, 0 FP)', () => {
  for (const probePath of [
    // Search-named keys carrying a scope / period / saved-filter selector value.
    `${LIST}?term=tenant-b`,
    `${LIST}?query=fy2026-q4`,
    `${LIST}?q=team-shared-view`,
    // Free-text search under any key name: no key name is wire evidence of a non-narrowing read.
    `${LIST}?q=movie`,
    `${LIST}?search=movie`,
    `${LIST}?q=`,
    `${LIST}?s=movie`,
    `${LIST}?text=movie`,
    `${LIST}?filter%5Bname%5D=movie`,
  ]) {
    const v = evaluateTenancyCanary(searchRead({ probePath }))
    assert.equal(v.confirmed, false, probePath)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch', probePath)
  }
  // Control: the same leak on the canonical unfiltered listing still confirms via the B10a third-tenant denial.
  const unfiltered = evaluateTenancyCanary(searchRead({ probePath: LIST }))
  assert.equal(unfiltered.confirmed, true, `${unfiltered.rejectedBy} ${unfiltered.reason}`)
  assert.equal(unfiltered.evidence.controlExchangeId, 'third')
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

test('search read stays out of the seed-collection path even with a served or different-query control', () => {
  const served = searchRead({ probePath: `${LIST}?q=movie`, controlStatus: 200 })
  assert.equal(evaluateTenancyCanary(served).rejectedBy, 'probe_target_object_mismatch')
  const otherQuery = searchRead({ probePath: `${LIST}?q=movie`, controlPath: `${LIST}?q=book` })
  assert.equal(evaluateTenancyCanary(otherQuery).rejectedBy, 'probe_target_object_mismatch')
  // B10a still scopes the unfiltered listing: a served third-tenant control rejects it.
  const servedList = searchRead({ probePath: LIST, controlStatus: 200 })
  assert.equal(evaluateTenancyCanary(servedList).rejectedBy, 'collection_audience_unscoped')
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
