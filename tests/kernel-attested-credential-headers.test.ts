/**
 * C49 Move 1 (@kernel): broker-attested auth header names threaded into the fact graph and request-credential
 * classification. Pins the two mandatory R3-05 clean-twin FP counterexamples:
 * - `c49_fp_shaping_header_smuggle`: framing / routing / tenant / role-selector names smuggled into an attestation are
 *   dropped fail-closed and keep counting as request-shaping differences.
 * - `c49_fp_one_sided_header_drop`: a one-sided `x-mode` shaping header still fails `nonCredHeadersMatch`, and an
 *   unauthenticated-looking exchange carrying an attested auth header is never anonymous.
 * - R3-05 review `c49-fp-rbac-unattested-token-alias`: the pre-C49 kernel custody names stay credentials when no
 *   producer attests them (attestation only ever adds), so a shared legacy token keeps collapsing aliased personas.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { credKey } from '../src/server/kernel/oracles/intra-tenant-rbac-helpers.ts'
import { tenantHeaderSwaps } from '../src/server/kernel/oracles/tenancy-context-swap.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  NON_CREDENTIAL_SHAPING_HEADERS,
} from '../src/server/core/http/credential-headers.ts'
import {
  canonicalAttestedAuthHeaders,
  exchangeAuthHeaderPredicate,
  nonCredHeadersMatch,
} from '../src/server/kernel/support/request-credentials.ts'

const ORIGIN = 'http://127.0.0.1'
const TOKEN_HDR = 'api_access_token'
const SMUGGLED = ['x-tenant-id', 'x-role', 'next-action', 'accept'] as const

function facts(...raws: Array<Omit<RawFactExchangeInput, 'seq' | 'method' | 'origin'>>) {
  const graph = buildEvidenceFactGraph({
    exchanges: raws.map((r, i) => ({ origin: ORIGIN, method: 'GET', seq: i + 1, ...r })),
  })
  return graph.exchanges
}

function pair(
  aHeaders: Record<string, string>,
  bHeaders: Record<string, string>,
  aAttested: readonly string[] | null,
  bAttested: readonly string[] | null,
): readonly [FactExchange, FactExchange] {
  const [a, b] = facts(
    {
      exchangeId: 'own',
      pathAndQuery: '/api/projects/p1',
      actorPersona: 'owner',
      requestHeaders: aHeaders,
      attestedAuthHeaders: aAttested,
    },
    {
      exchangeId: 'mem',
      pathAndQuery: '/api/projects/p1',
      actorPersona: 'member',
      requestHeaders: bHeaders,
      attestedAuthHeaders: bAttested,
    },
  )
  return [a!, b!]
}

test('c49: canonical attestation lowercases, dedupes, sorts and drops non-token / shaping / volatile names', () => {
  assert.deepEqual(
    canonicalAttestedAuthHeaders([
      ' API_Access_Token ',
      'api_access_token',
      'Private-Token',
      'X-Tenant-Id',
      'bad name',
      '',
      'traceparent',
      'Content-Type',
      'sec-fetch-mode',
      'x-forwarded-for',
    ]),
    ['api_access_token', 'private-token'],
  )
  assert.deepEqual(canonicalAttestedAuthHeaders(null), [])
  assert.deepEqual(canonicalAttestedAuthHeaders(undefined), [])
  for (const h of [
    'x-tenant-id',
    'x-role',
    'next-action',
    'accept',
    'content-type',
    'host',
    'origin',
    'x-mode',
  ]) {
    assert.ok(NON_CREDENTIAL_SHAPING_HEADERS.has(h), `${h} must stay in the shaping deny-set`)
  }
})

test('c49: attested auth header is excluded from parity; clean twin with distinct attested tokens matches', () => {
  const att = [TOKEN_HDR]
  const [a, b] = pair({ [TOKEN_HDR]: 'tok-owner' }, { [TOKEN_HDR]: 'tok-member' }, att, att)
  assert.deepEqual(a.attestedAuthHeaders, [TOKEN_HDR])
  assert.equal(nonCredHeadersMatch(a, b), true)
  assert.notEqual(credKey(a), credKey(b), 'distinct attested tokens are distinct principals')
  assert.notEqual(credKey(a), '')
})

test('c49_fp_shaping_header_smuggle: smuggled shaping names never become credentials (fail-closed)', () => {
  const att = [TOKEN_HDR, ...SMUGGLED]
  for (const h of SMUGGLED) {
    const [a, b] = pair(
      { [TOKEN_HDR]: 'tok-owner', [h]: 'value-a' },
      { [TOKEN_HDR]: 'tok-member', [h]: 'value-b' },
      att,
      att,
    )
    assert.deepEqual(
      a.attestedAuthHeaders,
      [TOKEN_HDR],
      `${h} must be filtered from the attestation`,
    )
    assert.equal(nonCredHeadersMatch(a, b), false, `${h} difference must fail parity`)
    assert.equal(exchangeAuthHeaderPredicate(a)(h), false)
    // credKey projects credentials only: the smuggled header never splits or forges a principal.
    const [c] = pair({ [TOKEN_HDR]: 'tok-owner', [h]: 'value-b' }, {}, att, att)
    assert.equal(credKey(a), credKey(c!))
  }
  // Tenant-context header swaps are still counted (never ignored as a credential).
  const [ta, tb] = pair(
    { [TOKEN_HDR]: 'tok-owner', 'x-tenant-id': 'tenant-a' },
    { [TOKEN_HDR]: 'tok-owner', 'x-tenant-id': 'tenant-b' },
    att,
    att,
  )
  assert.equal(tenantHeaderSwaps(ta, tb, 'tenant-a', 'tenant-b'), 1)
  // A smuggled role selector differing between context-swap arms is a non-tenant difference: misaligned.
  const [ra, rb] = pair(
    { [TOKEN_HDR]: 'tok-owner', 'x-role': 'member' },
    { [TOKEN_HDR]: 'tok-owner', 'x-role': 'admin' },
    att,
    att,
  )
  assert.equal(tenantHeaderSwaps(ra, rb, 'tenant-a', 'tenant-a'), -1)
  // An anonymous request carrying only smuggled "attested" shaping headers stays anonymous.
  const [anon] = facts({
    exchangeId: 'anon',
    pathAndQuery: '/api/projects/p1',
    actorPersona: null,
    requestHeaders: { 'x-tenant-id': 'tenant-a', 'x-role': 'admin', accept: 'application/json' },
    attestedAuthHeaders: [...SMUGGLED],
  })
  assert.equal(anon!.hasAuthHeaders, false)
  assert.equal(anon!.isAnonymous, true)
  // A hand-built fact bypassing the builder cannot smuggle a shaping header into the predicate either.
  const forged = { ...ta, attestedAuthHeaders: ['x-tenant-id', TOKEN_HDR] } as FactExchange
  assert.equal(exchangeAuthHeaderPredicate(forged)('x-tenant-id'), false)
  assert.equal(exchangeAuthHeaderPredicate(forged)(TOKEN_HDR), true)
})

test('c49_fp_one_sided_header_drop: one-sided x-mode fails parity; attested auth header is never anonymous', () => {
  const att = [TOKEN_HDR]
  const [a, b] = pair(
    { [TOKEN_HDR]: 'tok-owner' },
    { [TOKEN_HDR]: 'tok-member', 'x-mode': 'admin' },
    att,
    [...att, 'x-mode'],
  )
  assert.equal(nonCredHeadersMatch(a, b), false, 'one-sided x-mode must fail parity')
  assert.equal(nonCredHeadersMatch(b, a), false, 'parity is symmetric')
  // Header attested on one side but merely carried (unattested) on the other is a shaping difference there.
  const [c, d] = pair({ [TOKEN_HDR]: 'tok-owner' }, { [TOKEN_HDR]: 'tok-member' }, att, null)
  assert.equal(nonCredHeadersMatch(c, d), false)

  const [unauth] = facts({
    exchangeId: 'unauth',
    pathAndQuery: '/api/projects/p1',
    actorPersona: null,
    requestHeaders: { [TOKEN_HDR]: 'tok-owner' },
    attestedAuthHeaders: att,
  })
  assert.equal(unauth!.hasAuthHeaders, true)
  assert.equal(unauth!.isAnonymous, false, 'attested auth header forces isAnonymous=false')
  // Canonical forwarding credentials need no attestation.
  const [bearer] = facts({
    exchangeId: 'bearer',
    pathAndQuery: '/api/projects/p1',
    actorPersona: 'anonymous',
    requestHeaders: { authorization: 'Bearer tok' },
  })
  assert.equal(bearer!.isAnonymous, false)
  assert.deepEqual(bearer!.attestedAuthHeaders, [])
})

test('c49-fp-rbac-anti-forgery-header-principal-split: attested anti-forgery names never split one principal', () => {
  for (const h of ANTI_FORGERY_HEADER_NAMES) {
    const att = [TOKEN_HDR, h]
    const [a, b] = pair(
      { [TOKEN_HDR]: 'shared-custody-token', [h]: 'csrf-owner' },
      { [TOKEN_HDR]: 'shared-custody-token', [h]: 'csrf-member' },
      att,
      att,
    )
    assert.deepEqual(
      a.attestedAuthHeaders,
      [TOKEN_HDR],
      `${h} must be filtered from the attestation`,
    )
    assert.equal(exchangeAuthHeaderPredicate(a)(h), false, `${h} is never principal identity`)
    assert.ok(
      credKey(a) && credKey(a) === credKey(b),
      `${h}: rotating values must not split the principal`,
    )
    assert.equal(
      nonCredHeadersMatch(a, b),
      false,
      `${h} difference stays a request-shaping mismatch`,
    )
    const [anon] = facts({
      exchangeId: `anon-${h}`,
      pathAndQuery: '/api/projects/p1',
      actorPersona: null,
      requestHeaders: { [TOKEN_HDR]: 'bogus', [h]: 'csrf-anon' },
      attestedAuthHeaders: att,
    })
    assert.equal(
      anon!.isAnonymous,
      false,
      `${h}: the custody token still marks the exchange authenticated`,
    )
  }
})

test('c49-fp-rbac-unattested-token-alias: unattested legacy custody headers stay credentials (attestation only adds)', () => {
  for (const name of ['api-key', 'private-token', 'x-token']) {
    const [a, b] = pair(
      { [name]: 'shared-legacy-token' },
      { [name]: 'shared-legacy-token' },
      null,
      null,
    )
    assert.equal(exchangeAuthHeaderPredicate(a)(name), true, name)
    assert.ok(
      credKey(a) && credKey(a) === credKey(b),
      `${name}: shared token must collapse the principal key`,
    )
    const [anon] = facts({
      exchangeId: `anon-${name}`,
      pathAndQuery: '/api/projects/p1',
      actorPersona: null,
      requestHeaders: { [name]: 'bogus-legacy-token' },
    })
    assert.equal(
      anon!.isAnonymous,
      false,
      `${name}: a credential-carrying exchange is never anonymous`,
    )
    const [c, d] = pair({ [name]: 'tok-owner' }, { [name]: 'tok-member' }, null, null)
    assert.equal(
      nonCredHeadersMatch(c, d),
      true,
      `${name}: credential value is never a shaping difference`,
    )
  }
})
