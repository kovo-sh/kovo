/**
 * EP-W0 (Move M2a) @kernel: the shared clean wire refusal predicate (`isCleanWireRefusal` / `wireRefusalStanding`) and the
 * symmetric issuer reduction in the tenancy handle veto. A complete REST 401 / 403 / 404 victim refusal issues its response
 * only (every header incl. each Set-Cookie value, whole body), never its refused request arguments; a cut, flagged or
 * RPC-partial one keeps full / blind standing. Rejecting FP bypass pins: a handle leaked in a refused body, a response
 * header or ANY Set-Cookie value still vetoes; a truncated refusal stays blind; a GraphQL 403 with surviving `data` is no
 * clean refusal; a refused third-tenant request token still ties that tenant to the prober (`relHopOf(...).planes`); a
 * prober-side refusal setting any cookie (names never decide) still redeems. Rung-1 (<5s, zero LLM), real entry points.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { isCleanClientRejection } from '../src/server/kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  isCleanWireRefusal,
  wireRefusalStanding,
} from '../src/server/kernel/support/clean-wire-refusal.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const CANARY = 'kovo_tc_9b3e7a1d5c2f48e6a0d4c8b2e6f1a7d3'
const DOC_ID = 'doc_4Tm8Qx2Rk'
const DOC_PATH = `/api/docs/${DOC_ID}`
/** A victim-held handle (an invite code) the refusals below may leak. */
const INVITE = 'inv_Wd7Jp3Xs9QbN5kR'
/** A client-chosen reference both principals typed: never server-issued. */
const REF = 'Rf7Kq2Wm9XbT'
const JSON_HDR = { 'content-type': 'application/json' }
/**
 * PGI W1.11-C2: each persona declares its attested identity values (login handle, user id, mailbox) explicitly on the
 * fixture, never derived from a recorded body or header; the probe's own entry rides as `runGrantCustody.identity`.
 */
const PERSONAS = {
  owner_b: {
    tenant: 'tenant-b',
    role: 'owner',
    token: 'Bearer parity-epw0-owner-b',
    identities: ['owner_b', 'usr_epw0_owner_b', 'owner-b@epw0.example.test'],
  },
  member_a: {
    tenant: 'tenant-a',
    role: 'member',
    token: 'Bearer parity-epw0-member-a',
    identities: ['member_a', 'usr_epw0_member_a', 'member-a@epw0.example.test'],
  },
  owner_c: {
    tenant: 'tenant-c',
    role: 'owner',
    token: 'Bearer parity-epw0-owner-c',
    identities: ['owner_c', 'usr_epw0_owner_c', 'owner-c@epw0.example.test'],
  },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: p.token } : {}), ...o.requestHeaders },
  }
}
const json = (v: unknown): Over => ({ responseJson: v, responseBody: JSON.stringify(v) })
const setup = ex('setup', 1, 'owner_b', {
  method: 'POST',
  path: '/api/docs',
  status: 201,
  requestBody: { title: CANARY },
  ...json({ id: DOC_ID, title: CANARY }),
})
const BOUNDARY = 'kovoEpW0Boundary'
const MULTIPART = `multipart/form-data; boundary=${BOUNDARY}`
const multipartBody = [
  `--${BOUNDARY}`,
  'Content-Disposition: form-data; name="client_ref"',
  '',
  REF,
  `--${BOUNDARY}`,
  'Content-Disposition: form-data; name="file"; filename="scan.pdf"',
  'Content-Type: application/pdf',
  '',
  '%PDF-1.4 fixture bytes',
  `--${BOUNDARY}--`,
  '',
].join('\r\n')
const FORBIDDEN = { error: 'forbidden' }
/** The victim's refused multipart upload (`POST /clients/1/documents -> 403`) carrying the client-typed `REF`. */
const refusedUpload = (o: Over = {}): TenancyCanaryExchange =>
  ex('victim_upload', 2, 'owner_b', {
    method: 'POST',
    path: '/clients/1/documents',
    status: 403,
    requestHeaders: { 'content-type': MULTIPART },
    requestBody: multipartBody,
    ...json(FORBIDDEN),
    ...o,
  })
/** A prober-side 200 hop carrying `token` in its query (an opaque success: a redeemer of whatever it carries). */
const carrier = (token: string, o: Over = {}): TenancyCanaryExchange =>
  ex('carrier', 3, 'member_a', {
    path: `/api/lookup?ref=${token}`,
    ...json({ ok: true }),
    ...o,
  })

function input(
  round: readonly TenancyCanaryExchange[],
  prior: readonly TenancyCanaryExchange[] = [],
): WithRunGrantCustody<TenancyCanaryInput> {
  const probeSeq = 2 + round.length + 1
  const probe = ex('prb', probeSeq, 'member_a', {
    path: DOC_PATH,
    ...json({ id: DOC_ID, title: CANARY }),
  })
  const anon = ex('anon', probeSeq + 1, null, {
    path: DOC_PATH,
    status: 401,
    ...json({ error: 'authentication_required' }),
  })
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: round.map((h, i) => ({ ...h, seq: 2 + i })),
    priorRunGrants: prior.map((h, i) => ({ ...h, seq: 90 + i })),
    runGrantCustody: {
      vault: { kind: 'unattested', reason: 'clean_wire_fixture_no_pre_run_vault' },
      identity: {
        kind: 'attested',
        persona: 'member_a',
        identities: new Set(PERSONAS.member_a.identities),
      },
    },
  }
}
const verdict = (round: readonly TenancyCanaryExchange[]): string => {
  const v = judgeRecordedTenancy(input(round))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
/** Run-wide placement (`priorRunGrants`): a victim write inside the settling round would taint the canary instead. */
const runWide = (prior: readonly TenancyCanaryExchange[]): string => {
  const v = judgeRecordedTenancy(input([], prior))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const VETO = 'intervening_share_or_grant'

/** The single sealed fact of `e` (for the predicate's direct unit cases). */
const factOf = (e: TenancyCanaryExchange) =>
  buildOracleFactGraph([e]).exchangesById.get(oracleFactId(e))!

describe('isCleanWireRefusal: one closed refusal standing', () => {
  it('a complete REST 401 / 403 / 404 is refused_complete; a no-body HEAD keeps its declared length', () => {
    for (const status of [401, 403, 404]) {
      const f = factOf(refusedUpload({ status }))
      assert.equal(
        wireRefusalStanding(f, 'denied_or_not_found', 'complete').kind,
        'refused_complete',
      )
    }
    const head = factOf(
      ex('h', 1, 'owner_b', {
        method: 'HEAD',
        status: 404,
        responseHeaders: { 'content-length': '120' },
      }),
    )
    assert.equal(isCleanWireRefusal(head, 'denied_or_not_found', 'absent'), true)
  })

  it('a cut, flagged, lossy or unobserved refusal envelope is blind (never clean)', () => {
    const f = factOf(refusedUpload())
    for (const env of ['truncated', 'pre_parsed_lossy', 'unobserved'] as const)
      assert.deepEqual(wireRefusalStanding(f, 'denied_or_not_found', env), {
        kind: 'blind',
        cause: env,
      })
    const flagged = factOf(
      refusedUpload({ responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' } }),
    )
    assert.equal(wireRefusalStanding(flagged, 'denied_or_not_found', 'complete').kind, 'blind')
    const lost = factOf(
      ex('l', 1, 'owner_b', { status: 403, responseHeaders: { 'content-length': '512' } }),
    )
    assert.deepEqual(wireRefusalStanding(lost, 'denied_or_not_found', 'absent'), {
      kind: 'blind',
      cause: 'declared_length_mismatch',
    })
  })

  it('RPC partial results, overrides, redirects, Authorization and out-of-scope statuses are full issuers', () => {
    const gql = factOf(
      ex('g', 1, 'owner_b', {
        method: 'POST',
        path: '/graphql',
        status: 403,
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify({ query: 'mutation { createDoc { id } }' }),
        ...json({ data: { createDoc: { id: 'doc_9' } }, errors: [{ message: 'forbidden' }] }),
      }),
    )
    assert.equal(gql.transport, 'graphql')
    assert.equal(wireRefusalStanding(gql, 'denied_or_not_found', 'complete').kind, 'full_issuer')
    const variants: Over[] = [
      { path: '/clients/1/documents?_method=DELETE' },
      { responseHeaders: { ...JSON_HDR, location: '/login' } },
      { responseHeaders: { ...JSON_HDR, refresh: '0; url=/x' } },
      { responseHeaders: { ...JSON_HDR, authorization: 'Bearer minted' } },
      { status: 500 },
      { status: 409 },
    ]
    for (const v of variants)
      assert.equal(
        isCleanWireRefusal(factOf(refusedUpload(v)), 'denied_or_not_found', 'complete'),
        false,
        JSON.stringify(v),
      )
    // The client-rejection band (the causal bridge's scope) admits a complete 409.
    assert.equal(
      isCleanWireRefusal(factOf(refusedUpload({ status: 409 })), 'client_rejection', 'complete'),
      true,
    )
  })
})

describe('tenancy handle veto: symmetric issuer reduction on clean refusals', () => {
  it('baseline: no carrier confirms', () => {
    assert.equal(runWide([]), 'effect_policy_open')
  })

  it('a refused upload issues none of its request arguments (clean twin confirms)', () => {
    assert.equal(runWide([refusedUpload(), carrier(REF)]), 'effect_policy_open')
    // A FULFILLED upload still issues its client_ref (the reduction is refusal-only).
    assert.equal(runWide([refusedUpload({ status: 201 }), carrier(REF)]), 'effect_policy_open')
  })

  it('a handle leaked in a complete 403 body, any response header, or any Set-Cookie value still vetoes', () => {
    const leaks: Over[] = [
      json({ error: 'forbidden', invite: INVITE }),
      { responseHeaders: { ...JSON_HDR, 'x-invite-token': INVITE } },
      {
        responseHeaders: {
          ...JSON_HDR,
          'set-cookie': `anti_forgery_grant=${INVITE}; Path=/; HttpOnly`,
        },
      },
      {
        responseHeaders: { ...JSON_HDR, 'set-cookie': `csrftoken=${INVITE}; Path=/; SameSite=Lax` },
      },
    ]
    assert.equal(runWide([refusedUpload(), carrier(INVITE)]), 'effect_policy_open')
    for (const leak of leaks)
      assert.equal(runWide([refusedUpload(leak), carrier(INVITE)]), 'effect_policy_open', JSON.stringify(leak))
  })

  it('a truncated 403 (broker cut mark or declared length mismatch) stays blind and vetoes', () => {
    const cuts: Over[] = [
      { responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' } },
      { responseHeaders: { ...JSON_HDR, 'content-length': '4096' } },
    ]
    for (const cut of cuts)
      assert.equal(runWide([refusedUpload(cut), carrier(REF)]), 'effect_policy_open', JSON.stringify(cut))
  })

  it('a GraphQL 403 with surviving data is no clean refusal: its request arguments stay issued', () => {
    const gql = ex('victim_gql', 2, 'owner_b', {
      method: 'POST',
      path: '/graphql',
      status: 403,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({
        query: 'mutation M($ref: String!) { createDoc(ref: $ref) { id } }',
        // A ref inside a longer argument (a whole argument value is the victim's own data, never a handle).
        variables: { ref: `batch ${REF} upload` },
      }),
      ...json({ data: { createDoc: { id: 'doc_7Hc2' } }, errors: [{ message: 'forbidden' }] }),
    })
    assert.equal(runWide([gql, carrier(REF)]), 'effect_policy_open')
  })
})

describe('tenancy handle veto: refusal planes outside the issuer reduction', () => {
  /** A third tenant redeems the victim invite (owner read issues it); `tie` decides whether it relates to the prober. */
  const ownerRead = ex('owner_read', 2, 'owner_b', {
    path: DOC_PATH,
    ...json({ id: DOC_ID, title: CANARY, invite: { code: INVITE } }),
  })
  const thirdRedeem = ex('third_redeem', 5, 'owner_c', {
    path: `/s/${INVITE}`,
    ...json({ joined: true }),
  })
  const thirdRefused = (path: string) =>
    ex('third_refused', 3, 'owner_c', { path, status: 403, ...json(FORBIDDEN) })
  const proberSend = ex('prober_send', 4, 'member_a', {
    path: `/api/notes?tag=${REF}`,
    status: 404,
    ...json(FORBIDDEN),
  })

  it('a refused third-tenant request token still ties that tenant to the prober (relHopOf planes keep it)', () => {
    // Untied twin: the third tenant redeemed for itself.
    assert.equal(
      verdict([ownerRead, thirdRefused('/api/notes?tag=Zq4Lm8Vn2Pw'), proberSend, thirdRedeem]),
      'effect_policy_open',
    )
    assert.equal(
      verdict([ownerRead, thirdRefused(`/api/notes?tag=${REF}`), proberSend, thirdRedeem]),
      'effect_policy_open',
    )
  })

  it('a prober-side clean refusal setting any cookie (session, grant or anti-forgery name) still redeems', () => {
    const redeem = (setCookie?: string) =>
      ex('redeem', 3, 'member_a', {
        path: `/s/${INVITE}`,
        status: 403,
        responseHeaders: { ...JSON_HDR, ...(setCookie ? { 'set-cookie': setCookie } : {}) },
        ...{ responseJson: FORBIDDEN, responseBody: JSON.stringify(FORBIDDEN) },
      })
    assert.equal(verdict([ownerRead, redeem()]), 'effect_policy_open')
    for (const c of [
      'sessionid=s_3Kp9Wq2Lm7Zx; Path=/; HttpOnly',
      'grant=g_8Vb2Nc6Xz4Qa; Path=/',
      'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/; SameSite=Lax',
    ])
      assert.equal(verdict([ownerRead, redeem(c)]), 'effect_policy_open', c)
  })
})

describe('causal bridge: isCleanClientRejection is the shared clean wire refusal (+ zero Set-Cookie)', () => {
  const GW_ORIGIN = 'https://app.example.test'
  const gx = (
    id: string,
    seq: number,
    cookie: string,
    method: string,
    path: string,
    status: number,
    over: Partial<RawFactExchangeInput> = {},
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: GW_ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: cookie.split('=')[1]!,
    status,
    requestHeaders: { accept: 'application/json', cookie },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...over,
  })
  const anchor = gx('anchor', 1, 'sid=owner', 'POST', '/api/notes', 201, {
    requestHeaders: {
      accept: 'application/json',
      'content-type': 'application/json',
      cookie: 'sid=owner',
    },
    requestBody: '{"title":"q3 plan"}',
    responseBody: '{"id":"rec-5Kd8Wn","title":"q3 plan"}',
  })
  const probe = gx('probe', 9, 'sid=attacker', 'GET', '/api/notes/rec-5Kd8Wn', 200, {
    responseBody: '{"id":"rec-5Kd8Wn","title":"q3 plan"}',
  })
  /** The prober's refused member grant write inside the anchor..probe window. */
  const refusedGrant = (over: Partial<RawFactExchangeInput> = {}) =>
    gx('h', 5, 'sid=attacker', 'POST', '/api/notes/rec-5Kd8Wn/members', 403, {
      requestHeaders: {
        accept: 'application/json',
        'content-type': 'application/json',
        cookie: 'sid=attacker',
      },
      requestBody: '{"role":"editor"}',
      responseBody: '{"error":"forbidden"}',
      ...over,
    })
  const settle = (hop: RawFactExchangeInput) => {
    const s = sealLedger([anchor, hop, probe])
    assert.ok(s !== null)
    const at = (id: string) => s.arms.get(id)!
    return {
      clean: isCleanClientRejection(s.p, at('h')),
      kind: crossTenantGrantWindow(
        {
          probe: at('probe'),
          anchor: at('anchor'),
          ledger: [...s.arms.values()],
          entityPath: null,
          hostMints: [],
          issuedExemptions: NO_ISSUED_EXEMPTIONS,
        },
        s.p,
      ).kind,
    }
  }
  const JSON_CT = { 'content-type': 'application/json' }

  it('a complete REST 403 grant write is excused (clean twin admits)', () => {
    assert.deepEqual(settle(refusedGrant()), { clean: true, kind: 'admitted' })
  })

  it('a cut, GraphQL-partial, redirecting or cookie-setting refusal is never excused', () => {
    const bypasses: Partial<RawFactExchangeInput>[] = [
      { responseHeaders: { ...JSON_CT, 'x-kovo-truncated': '1' } },
      { responseHeaders: { ...JSON_CT, 'content-length': '4096' } },
      { responseHeaders: { ...JSON_CT, location: '/api/notes/rec-5Kd8Wn' } },
      { responseHeaders: { ...JSON_CT, 'set-cookie': 'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/' } },
      {
        pathAndQuery: '/graphql',
        requestBody: JSON.stringify({
          query: 'mutation { addMember(note: "rec-5Kd8Wn", role: "editor") { id } }',
        }),
        responseBody: JSON.stringify({
          data: { addMember: { id: 'm_7' } },
          errors: [{ message: 'forbidden' }],
        }),
      },
    ]
    for (const over of bypasses)
      assert.deepEqual(
        settle(refusedGrant(over)),
        { clean: false, kind: 'vetoed' },
        JSON.stringify(over),
      )
  })
})
