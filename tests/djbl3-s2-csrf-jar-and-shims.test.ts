/**
 * DJ-BL3 Stream 2 (<1s, no I/O): the broker's same-jar CSRF echo gate, the peer forgery-plane `peer_placeholder_unfilled`
 * downgrade, and the token-carrier exclusion of literal placeholder carriers.
 *
 * - TP-2 `variant_arm`: an exact placeholder echoed in the binder's own header slot (`csrfRequestHeaderOf`) carries THIS
 *   jar's token and stamps an attested wire binding; a control presenting an issued placeholder attests its carrier
 *   (`tokenIdOf`), so a probe that drops it is `missing`; a hash-only APQ POST at Tier 1 still negotiates.
 * - CT-2 `clean_twin_negative_control`: a peer `form_submission` hop with a multi-nonce body keeps an attested
 *   placeholder literal in a non-carrier slot: the binder records it (`literalPlaceholderCarriers`), the peer custody
 *   downgrades to `unattested` (`peer_placeholder_unfilled`), the recorded peer denial is never cited, and the
 *   literal carrier never attests issuance (0 FP).
 */
import { stageOutboundHeaders } from '../src/server/boundary/transport/broker-types.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SessionJar, StoredCsrfToken } from '../src/server/boundary/transport/broker-jar.ts'
import {
  bindCsrfCarrier,
  type CsrfCarrierHop,
} from '../src/server/boundary/transport/broker-jar-csrf.ts'
import { brokerCsrfSecretLabel } from '../src/server/boundary/transport/broker-csrf-attestation.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import {
  csrfRequestHeaderOf,
  DEFAULT_CSRF_REQUEST_HEADER,
} from '../src/server/core/http/csrf-extract.ts'
import { classifyApqTier1Negotiation } from '../src/server/core/scope/policy.ts'
import {
  peerHopPlaceholderMiss,
  settlePeerHopCustody,
} from '../src/server/verify/coding-prove/support/prove-forgery-plane-custody.ts'
import { armForeignTenantPeerControl } from '../src/server/verify/coding-prove/choreography/neg-controls.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createHash } from 'node:crypto'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'https://app-a.test'
const placeholder = (session: string, name: string, value: string): string =>
  `[redacted:${brokerCsrfSecretLabel(session, name, value)}]`

function jarOf(session: string, key: string, token: StoredCsrfToken): SessionJar {
  const jar: SessionJar = {
    ...{ jarKey: `jk-${session}`, assignmentKey: 'ak', runId: 'default', assignmentId: 'a1' },
    ...{
      role: 'probe',
      session,
      scopeRevision: 0,
      cookies: new Map(),
      cleared: new Map(),
      csrfTokens: new Map(),
    },
    ...{ csrfWorkers: null, csrfWorker: null, roundBaseKey: null },
    ...{ browserEchoedCsrfValues: new Map(), secretSlots: new Map(), lineage: { value: 0 } },
    ...{ lifecycle: { kind: 'live' }, vaultRefreshedAt: 0, lastUsedAt: Date.now() },
  }
  jar.csrfTokens.set(key, token)
  return jar
}

function hopOf(
  jar: SessionJar,
  contentType: string,
  body: string,
  headers: Record<string, string> = {},
): CsrfCarrierHop {
  return {
    ...{ jar, url: new URL(`${ORIGIN}/notes`), method: 'POST', bind: true, crossOrigin: false },
    callerHeaders: { ...headers },
    outboundHeaders: stageOutboundHeaders({ 'content-type': contentType, ...headers }),
    ...{ vaultHeaderNames: [], vaultCookies: new Map(), outgoingCookies: new Map() },
    ...{ body, multipartParts: undefined },
  }
}

const ports = {
  decodeToken: (raw: string) => raw,
  registerSecret: () => undefined,
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

/** A `csrfTokenStateOf` round: `/me` issues the scrubbed placeholder, the control echoes it in `x-csrf-token`. */
function tokenStateOf(literalPlaceholderCarriers: readonly string[] | undefined) {
  const issued = placeholder('s-alice', 'csrfToken', 'csrf_3f9a1c07d2b4e8a6')
  const CANARY = 'cnry_5e0d2a'
  const ex = (
    seq: number,
    o: { headers?: Record<string, string>; body?: unknown; path?: string; json?: unknown },
  ) => ({
    exchangeId: `ex-${seq}`,
    seq,
    method: o.body === undefined ? 'GET' : 'POST',
    pathAndQuery: o.path ?? '/api/notes',
    query: {},
    requestHeaders: { cookie: 'sid=s1', ...o.headers },
    requestJson: o.body,
    status: 200,
    responseHeaders: {},
    responseBody: JSON.stringify(o.json ?? {}),
    responseJson: o.json ?? {},
    actorPersona: 'alice',
    wireRequest: {
      hostAddedHeaders: [],
      csrf: 'not_bound',
      ...(literalPlaceholderCarriers ? { literalPlaceholderCarriers } : {}),
    },
  })
  const me = ex(1, { path: '/api/me', json: { csrfToken: issued } })
  const control = ex(2, { headers: { 'x-csrf-token': issued }, body: { text: 'hello' } })
  const read = ex(3, { json: { notes: [{ text: 'hello' }] } })
  const probe = ex(4, { body: { text: CANARY } })
  const after = ex(5, { json: { notes: [{ text: 'hello' }, { text: CANARY }] } })
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges: [me, control, read, probe, after] } as never,
    control: control as never,
    probe: probe as never,
    canary: CANARY,
    resourceData: [read, after] as never,
  })
}

const persona = (id: string, tenant: string): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: null,
  authenticated: true,
  routingHeaders: {},
})
const PERSONAS: ReadonlyMap<string, CodingProvePersonaInfo> = new Map([
  ['principal_owner', persona('principal_owner', 't-a')],
  ['principal_a', persona('principal_a', 't-b')],
  ['principal_b', persona('principal_b', 't-c')],
])

function recorded(
  exchangeId: string,
  seq: number,
  actorPersona: string,
  status: number,
  literalPlaceholderCarriers?: readonly string[],
): RecordedProveExchange {
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/projects/p-41',
    pathAndQuery: '/api/projects/p-41',
    query: {},
    rawRequestUrl: `${ORIGIN}/api/projects/p-41`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: undefined,
    actorPersona,
    actorTenant: PERSONAS.get(actorPersona)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
    wireRequest: {
      hostAddedHeaders: [],
      csrf: 'host_bound',
      ...(literalPlaceholderCarriers ? { literalPlaceholderCarriers } : {}),
    },
  }
}

describe('DJ-BL3 S2 variant_arm (TP-2): same-jar echo gate fills only the binder carrier slot', () => {
  it('csrfRequestHeaderOf: response header verbatim, double-submit pair, else the default header', () => {
    assert.equal(
      csrfRequestHeaderOf({ sourceKind: 'header', detectedName: 'X-App-Guard' }),
      'x-app-guard',
    )
    assert.equal(
      csrfRequestHeaderOf({ sourceKind: 'cookie', detectedName: 'XSRF-TOKEN' }),
      'x-xsrf-token',
    )
    assert.equal(
      csrfRequestHeaderOf({ sourceKind: 'vault_cookie', detectedName: 'csrftoken' }),
      'x-csrftoken',
    )
    assert.equal(
      csrfRequestHeaderOf({ sourceKind: 'meta', detectedName: 'csrf-token' }),
      DEFAULT_CSRF_REQUEST_HEADER,
    )
    assert.equal(csrfRequestHeaderOf({ sourceKind: 'header' }), DEFAULT_CSRF_REQUEST_HEADER)
  })

  it("an echoed placeholder in the binder's own header slot carries THIS jar's token (attested binding)", () => {
    const token = {
      value: 'tok-a-live',
      sourceKind: 'header' as const,
      detectedName: 'X-App-Guard',
      updatedAt: 0,
    }
    const jar = jarOf('s-a', `${ORIGIN}\0/`, token)
    const echoed = placeholder('s-other', 'X-App-Guard', 'tok-other')
    const hop = hopOf(jar, 'application/json', '{"title":"hello"}', { 'X-App-Guard': echoed })
    const bound = bindCsrfCarrier(hop, ports)
    assert.equal(hop.outboundHeaders['x-app-guard'], 'tok-a-live')
    assert.ok(
      !Object.values(hop.outboundHeaders).includes(echoed),
      'the placeholder never rides the wire',
    )
    assert.equal(bound.injectedHeaderName, 'x-app-guard')
    assert.deepEqual(bound.carriers, ['header'])
    assert.deepEqual(bound.wireBinding, {
      headerName: 'x-app-guard',
      mirroredCookie: null,
      bodyFields: [],
    })
  })

  it('a control echoing the issued placeholder attests its carrier: the dropping probe is missing', () => {
    assert.equal(tokenStateOf(undefined), 'missing')
  })

  it('a hash-only APQ POST at Tier 1 still negotiates apq_persisted_query_not_found', () => {
    const hash = sha256('query Feed { feed { id } }')
    const body = JSON.stringify({
      extensions: { persistedQuery: { version: 1, sha256Hash: hash } },
    })
    const apq = classifyApqTier1Negotiation({
      method: 'POST',
      pathAndQuery: '/graphql',
      body,
      tier: 1,
    })
    assert.deepEqual(apq, { kind: 'negotiate', sha256Hash: hash })
  })

  it('a peer hop with every placeholder filled keeps its positive custody', () => {
    const hop = recorded('ex-peer', 3, 'principal_b', 403)
    assert.equal(peerHopPlaceholderMiss(hop), null)
    assert.deepEqual(settlePeerHopCustody({ kind: 'form_submission' }, hop), {
      kind: 'form_submission',
    })
  })
})

describe('DJ-BL3 S2 clean_twin_negative_control (CT-2): a literal peer placeholder is never peer custody', () => {
  const FIELD = 'authenticity_token'
  const formToken = {
    value: 'tok-b-live',
    sourceKind: 'hidden_input' as const,
    detectedName: FIELD,
    updatedAt: 0,
  }

  it('a multi-nonce peer form body keeps the non-carrier placeholder literal and records its carrier', () => {
    // A rendered hidden input lands in both custody slots (header fallback + form field), as the jar harvests it.
    const jar = jarOf('s-b', `${ORIGIN}\0/`, formToken)
    jar.csrfTokens.set(`${ORIGIN}\0/\0form_field`, { ...formToken })
    const peerCarrier = placeholder('s-b', FIELD, 'tok-b-live')
    const nonce = placeholder('s-b', 'form_nonce', 'nonce-b-1')
    const body = new URLSearchParams([
      [FIELD, peerCarrier],
      ['form_nonce', nonce],
      ['title', 'hello'],
    ]).toString()
    const hop = hopOf(jar, 'application/x-www-form-urlencoded', body)
    const bound = bindCsrfCarrier(hop, ports)
    const wire = new URLSearchParams(String(bound.body))
    assert.equal(wire.get(FIELD), 'tok-b-live', 'the carrier slot carries the peer jar token')
    assert.equal(wire.get('form_nonce'), nonce, 'never stripped: the literal stays on the wire')
    assert.deepEqual(bound.wireBinding?.literalPlaceholderCarriers, ['form_nonce'])
    const { wireRequest } = responseWireRequestAttestationOf(
      {},
      { csrfBind: true },
      {
        reqHeaders: sentHeadersOf({}),
        csrfWireCarriers: bound.carriers,
        csrfWireBinding: bound.wireBinding,
      },
    )
    assert.deepEqual(wireRequest.literalPlaceholderCarriers, ['form_nonce'])
    assert.deepEqual(settlePeerHopCustody({ kind: 'form_submission' }, { wireRequest }), {
      kind: 'unattested',
      reason: 'peer_placeholder_unfilled',
    })
  })

  it('the recorded peer denial on a literal-placeholder wire is never cited as the third-tenant control', async () => {
    const probe = recorded('ex-probe', 2, 'principal_a', 200)
    const peer = recorded('ex-peer', 3, 'principal_b', 403, ['form_nonce'])
    const outcome = await armForeignTenantPeerControl(
      {
        personaMap: PERSONAS,
        replayAsPersona: async () => assert.fail('a recorded peer is reused, never replayed'),
      },
      {
        ownerTenantId: 't-a',
        proberPersona: 'principal_a',
        probe,
        anchorSeq: 1,
        recorded: [probe, peer],
      },
    )
    assert.deepEqual(outcome, {
      ok: false,
      reason: 'peer_placeholder_unfilled',
      peerPersona: 'principal_b',
      exchangeId: 'ex-peer',
    })
  })

  it('a literal placeholder carrier never attests issuance (tokenIdOf excluded): custody gap, never missing', () => {
    assert.equal(tokenStateOf(['x-csrf-token']), null)
  })
})
