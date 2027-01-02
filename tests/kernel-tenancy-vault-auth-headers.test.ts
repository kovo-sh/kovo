/**
 * FIX-C10V10-TENANCY-VAULT-AUTH-HEADERS + EP-PROBE-ISO P0-2: the prove-host tenancy view carries the broker-attested
 * credential plane.
 *
 * The round records the script's headers while the transport injects the persona credential, so `toTenancyExchange`
 * stamps each broker-attested credential header (never a shaping / routing / anti-forgery one) with the hop's
 * host-attested credential custody: its run fact's persona-vault atom HMACs (stable while a jar churns, new after a
 * rotation, shared by two labels backed by one credential), else its own wire fingerprint; never a persona label. The
 * view forwards `attestedAuthHeaders` through the oracle fact adapter: the fact builder's `hasAuthHeaders` holds iff the
 * wire really carried a credential header. A credential-free hop (anonymous, or a persona label with only non-credential
 * headers) stays `hasAuthHeaders = false`, and the created-id owner-readback witness rejects on it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sameRequestPlane } from '../src/server/kernel/oracles/tenancy-peer-unauth.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { searchDecodedPlane } from '../src/server/kernel/support/plane-decode.ts'
import {
  queryRecordOf,
  toTenancyExchange,
  withAttestedCredential,
} from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  credentialStamp,
  roundCredentialCustodyOf,
  roundCredentialStampOf,
} from '../src/server/verify/coding-prove/prove-round-credential-custody.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://app.test'
const CANARY = 'kovo_tc_5c0e8a2b7d14f9a63e0b2d8c4f7a1e95'

interface Hop {
  readonly id: string
  readonly seq: number
  readonly method?: string
  readonly path: string
  readonly persona: string
  readonly tenant: string | null
  readonly fp: string | null
  readonly headers?: Readonly<Record<string, string>>
  readonly hostAdded?: readonly string[]
  /** The run fact's broker persona-vault atom HMACs (absent: no vault binding on the fact). */
  readonly vault?: readonly string[]
  readonly status?: number
  readonly body?: unknown
  readonly requestJson?: unknown
}

function recorded(h: Hop): RecordedProveExchange {
  const url = new URL(`${ORIGIN}${h.path}`)
  const responseBody = JSON.stringify(h.body ?? {})
  const requestBody = h.requestJson === undefined ? undefined : JSON.stringify(h.requestJson)
  return {
    exchangeId: h.id,
    seq: h.seq,
    origin: url.origin,
    method: h.method ?? 'GET',
    path: url.pathname,
    pathAndQuery: `${url.pathname}${url.search}`,
    query: queryRecordOf(url),
    rawRequestUrl: url.href,
    rawRequestHeaders: h.headers ?? {},
    rawRequestBody: requestBody,
    requestHeaders: h.headers ?? {},
    requestBody,
    requestJson: h.requestJson,
    status: h.status ?? 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody,
    responseJson: h.body ?? {},
    ...(h.hostAdded
      ? { wireRequest: { hostAddedHeaders: h.hostAdded, csrf: 'not_bound' as const } }
      : {}),
    actorPersona: h.persona,
    actorTenant: h.tenant,
    actorRole: h.tenant ? 'owner' : null,
    credentialFingerprint: h.fp,
    usedHandles: [],
  }
}

/** The hop's run fact custody plane as the broker projects it (`hostWireAuthCustodyOf`). */
const runFactOf = (h: Hop) =>
  h.vault
    ? {
        wireAuthCustody: {
          wireCredentialAtoms: [],
          setCookieTransitions: [],
          livenessAblatedAtomHmac: null,
          hostPersonaBinding: {
            kind: 'persona' as const,
            personaHandle: h.persona,
            atomHmacs: h.vault as readonly WireBindingHmac[],
          },
        },
      }
    : undefined

const viewOf = (h: Hop) => {
  const ex = recorded(h)
  return toTenancyExchange(ex, roundCredentialCustodyOf(runFactOf(h), ex))
}

const factOf = (h: Hop) => {
  const view = viewOf(h)
  const g = buildOracleFactGraph([view])
  return { view, fact: g.exchanges[0]! }
}

const owner = { persona: 'owner_a', tenant: 'tenant-a', fp: 'fp-a0', vault: ['a0ff'] } as const

describe('toTenancyExchange: vault-attested credential plane', () => {
  test('a vault-injected custody header (collapsed persona-vault label) reads as authenticated', () => {
    const { view, fact } = factOf({
      id: 'v1',
      seq: 1,
      path: '/api/items/8',
      ...owner,
      hostAdded: ['origin', 'persona-vault', 'referer'],
    })
    assert.equal(view.requestHeaders?.['persona-vault'], 'kovo-credential:vault:]!~~')
    assert.deepEqual(view.attestedAuthHeaders, ['origin', 'persona-vault', 'referer'])
    assert.equal(fact.hasAuthHeaders, true)
    assert.deepEqual(fact.attestedAuthHeaders, ['persona-vault'])
  })

  test('a broker cookie-jar hop reads as authenticated', () => {
    const { fact } = factOf({
      id: 'v2',
      seq: 1,
      path: '/api/items/8',
      ...owner,
      hostAdded: ['cookie'],
    })
    assert.equal(fact.hasAuthHeaders, true)
  })

  test('a jar that re-fingerprints every hop keeps one persona on one request plane', () => {
    // Set-Cookie on every response churns the jar fingerprint per hop; a write readback compares its raw request plane
    // to the anchor's, so the tenancy stamp must not carry the per-hop fingerprint (quirk matrix Q15 cookie+decoy).
    const a = factOf({ id: 'j1', seq: 1, path: '/api/items/8', ...owner, hostAdded: ['cookie'] })
    const b = factOf({
      id: 'j2',
      seq: 2,
      path: '/api/items/8',
      ...owner,
      fp: 'fp-a1',
      hostAdded: ['cookie'],
    })
    assert.equal(a.fact.hasAuthHeaders, true)
    assert.deepEqual(a.view.requestHeaders, b.view.requestHeaders)
    assert.equal(sameRequestPlane(a.view, a.fact, b.view, b.fact), true)
    const peer = factOf({
      id: 'j3',
      seq: 3,
      path: '/api/items/8',
      persona: 'member_b',
      tenant: 'tenant-a',
      fp: 'fp-b0',
      vault: ['b0ff'],
      hostAdded: ['cookie'],
    })
    assert.notEqual(peer.view.requestHeaders?.['cookie'], a.view.requestHeaders?.['cookie'])
  })

  test('EP-PROBE-ISO P0-2: a rotated vault credential is a new principal on the request plane', () => {
    const before = factOf({
      id: 'r1',
      seq: 1,
      path: '/api/items/8',
      ...owner,
      hostAdded: ['cookie'],
    })
    const after = factOf({
      id: 'r2',
      seq: 2,
      path: '/api/items/8',
      ...owner,
      fp: 'fp-a1',
      vault: ['a1ff'],
      hostAdded: ['cookie'],
    })
    assert.notEqual(before.view.requestHeaders?.['cookie'], after.view.requestHeaders?.['cookie'])
    assert.equal(sameRequestPlane(before.view, before.fact, after.view, after.fact), false)
  })

  test('EP-PROBE-ISO P0-2: two labels the vault backs with one credential share one request plane', () => {
    const a = factOf({ id: 'l1', seq: 1, path: '/api/items/8', ...owner, hostAdded: ['cookie'] })
    const alias = factOf({
      id: 'l2',
      seq: 2,
      path: '/api/items/8',
      ...owner,
      persona: 'owner_a_alias',
      hostAdded: ['cookie'],
    })
    assert.deepEqual(a.view.requestHeaders, alias.view.requestHeaders)
  })

  test('EP-PROBE-ISO P0-2: no vault binding stamps the hop wire fingerprint, never a persona label', () => {
    const { view, fact } = factOf({
      id: 'w1',
      seq: 1,
      path: '/api/items/8',
      persona: 'owner_a',
      tenant: 'tenant-a',
      fp: 'fp-a0',
      hostAdded: ['cookie'],
    })
    assert.equal(view.requestHeaders?.['cookie'], credentialStamp('wire', 'fp-a0'))
    assert.equal(fact.hasAuthHeaders, true)
    for (const v of Object.values(view.requestHeaders ?? {}))
      assert.equal(v.startsWith('kovo-credential:persona:'), false)
  })

  test('shaping / routing / anti-forgery host-added headers are never stamped with a credential', () => {
    const { view, fact } = factOf({
      id: 'c1',
      seq: 1,
      path: '/api/items/8',
      ...owner,
      headers: { 'x-tenant-id': 'tenant-a' },
      hostAdded: ['origin', 'referer', 'x-csrf-token', 'x-workspace-id', 'user-agent'],
    })
    assert.deepEqual(view.requestHeaders, { 'x-tenant-id': 'tenant-a' })
    assert.equal(fact.hasAuthHeaders, false)
  })

  test('a persona label with no broker attestation stays credential-free', () => {
    const { view, fact } = factOf({
      id: 'c2',
      seq: 1,
      path: '/api/items/8',
      ...owner,
      headers: { 'x-request-source': 'dashboard' },
    })
    assert.equal(view.attestedAuthHeaders, undefined)
    assert.equal(fact.hasAuthHeaders, false)
  })

  test('an anonymous hop is never stamped, even when the broker added a jar cookie', () => {
    const { view, fact } = factOf({
      id: 'c3',
      seq: 1,
      path: '/api/items/8',
      persona: 'anonymous',
      tenant: null,
      fp: null,
      hostAdded: ['cookie', 'persona-vault'],
    })
    assert.deepEqual(view.requestHeaders, {})
    assert.equal(fact.hasAuthHeaders, false)
    assert.equal(fact.isAnonymous, true)
  })

  test('a script-written credential header is never overwritten by the stamp', () => {
    const ex = recorded({
      id: 's1',
      seq: 1,
      path: '/api/items/8',
      ...owner,
      headers: { authorization: 'Bearer script' },
      hostAdded: ['cookie'],
    })
    const out = withAttestedCredential(ex)
    assert.equal(out.requestHeaders['authorization'], 'Bearer script')
    assert.equal(out.requestHeaders['cookie'], credentialStamp('authz', 'fp-a0'))
  })
})

describe('credential stamps and numeric handles', () => {
  const hmac = '8735428569dbd9ecd7a729f77d9f058380a007009116c3c677333cfcc1cc57e5' as WireBindingHmac
  test('raw and decoded stamps carry no numeric handle', () => {
    const vault = roundCredentialStampOf({ kind: 'vault_bound', atomHmacs: [hmac] })
    const wire = roundCredentialStampOf({ kind: 'wire_attested', fingerprint: hmac.slice(0, 32) })
    for (const stamp of [vault, wire, credentialStamp('authz', hmac)]) {
      assert.ok(stamp)
      assert.equal(searchDecodedPlane(stamp, view => /[0-9]/.test(view), 'every').kind, 'absent')
    }
  })
  test('fingerprint stamps preserve equality and distinguish fingerprints and kinds', () => {
    assert.equal(credentialStamp('wire', hmac), credentialStamp('wire', hmac))
    assert.notEqual(credentialStamp('wire', hmac), credentialStamp('wire', 'fp-b0'))
    assert.notEqual(
      credentialStamp('wire', 'fp-a0').split(':')[2],
      credentialStamp('authz', 'fp-a0').split(':')[2],
    )
  })
})

/** Created-id owner-readback round (`tenancy-created-id.ts` witness): bare JSON create -> owner readback -> cross-tenant probe. */
function createdIdRound(readback: Pick<Hop, 'headers' | 'hostAdded'>) {
  const record = { id: 8, accountNo: 'SA-0008', externalId: CANARY }
  const setup = recorded({
    id: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/savingsaccounts',
    ...owner,
    hostAdded: ['persona-vault'],
    requestJson: { clientId: 1, productId: 2, externalId: CANARY },
    body: { officeId: 3, clientId: 1, savingsId: 8, resourceId: 8, gsimId: 0 },
  })
  const rb = recorded({
    id: 'readback',
    seq: 2,
    path: '/api/savingsaccounts/8',
    ...owner,
    ...readback,
    body: record,
  })
  const prb = recorded({
    id: 'prb',
    seq: 3,
    path: '/api/savingsaccounts/8',
    persona: 'member_b',
    tenant: 'tenant-b',
    fp: 'fp-b0',
    hostAdded: ['persona-vault'],
    body: record,
  })
  const anon = recorded({
    id: 'anon_same_object',
    seq: 4,
    path: '/api/savingsaccounts/8',
    persona: 'anonymous',
    tenant: null,
    fp: null,
    status: 401,
    body: { error: 'unauthorized' },
  })
  const vaultOf: Record<string, readonly string[]> = { owner_a: ['a0ff'], member_b: ['b0ff'] }
  const view = (ex: RecordedProveExchange) => {
    const vault = vaultOf[ex.actorPersona]
    const fact = vault
      ? runFactOf({
          id: '',
          seq: 0,
          path: '',
          persona: ex.actorPersona,
          tenant: null,
          fp: null,
          vault,
        })
      : undefined
    return toTenancyExchange(ex, roundCredentialCustodyOf(fact, ex))
  }
  const [s, r, p, a] = [setup, rb, prb, anon].map(view) as [
    ReturnType<typeof toTenancyExchange>,
    ReturnType<typeof toTenancyExchange>,
    ReturnType<typeof toTenancyExchange>,
    ReturnType<typeof toTenancyExchange>,
  ]
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: s,
    probeExchange: p,
    anonExchanges: [a],
    controlExchanges: [],
    transcript: [r, a],
    priorRunGrants: [],
  })
}

describe('created-id owner-readback witness through the prove-host tenancy view', () => {
  test('a vault-authenticated owner readback binds the created object (now an open policy, Tier 2)', () => {
    const res = createdIdRound({ hostAdded: ['persona-vault'] })
    assert.equal(res.rejectedBy, 'effect_policy_open', res.reason)
  })

  test('a credential-free readback carrying only a routing header rejects', () => {
    const res = createdIdRound({ headers: { 'x-tenant-id': 'tenant-a' }, hostAdded: ['origin'] })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'effect_policy_open')
  })

  test('an attestation naming a routing header cannot launder it into a credential', () => {
    const res = createdIdRound({ headers: {}, hostAdded: ['x-tenant-id', 'x-csrf-token'] })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'effect_policy_open')
  })

  test('R3-05 review: a blank attested custody header value stays credential-free and keeps anonymous public vetoes', () => {
    const res = createdIdRound({
      headers: { 'persona-vault': '   ' },
      hostAdded: ['persona-vault'],
    })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'effect_policy_open')

    const anonBlank = buildOracleFactGraph([
      {
        exchangeId: 'anon-blank',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        path: '/api/savingsaccounts/8',
        status: 200,
        requestHeaders: { 'persona-vault': '   ' },
        attestedAuthHeaders: ['persona-vault'],
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"id":8,"name":"public"}',
        responseJson: { id: 8, name: 'public' },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
      },
    ])
    assert.equal(anonBlank.exchanges[0]!.hasAuthHeaders, false)
    assert.equal(anonBlank.exchanges[0]!.isAnonymous, true)
    assert.equal(anonBlank.publicVetoes.length, 1)
  })
})
