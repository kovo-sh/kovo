/**
 * R3-05 R11 on the ABN R8 live seam (CWE-306, WRU-K3 publicness veto; <5s, no I/O).
 *
 * ABN R8 narrowed the shared credentialless port: an exchange whose cookie rides only on a broker custody atom (the
 * live egress strips the broker-injected `Cookie`) is credential-free only as a proven anonymous session. That
 * narrowing is a premise tightening; it must never reach the publicness VETO witness. An anonymous served read of the
 * create route listing the owner's minted object while carrying only a custody guest-cookie atom stays a witness, so
 * the guarded same-verb sibling never stands in for a denial on the open-intake create. Pinned end to end by the
 * `r305-abn-r8-veto-custody-guest-read-42074a894d8d-fp` parity case.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { withRefusedVisitorReads } from './helpers/refused-visitor-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://app.example.invalid'
const COMMENTS = '/api/posts/p1042/comments'
const PUBLISH = '/api/posts/p1042/publish'

type Ex = ScriptProofExchange & { readonly wireAuthCustody?: HostWireAuthCustody }
let seq = 0
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: COMMENTS,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: ++seq,
  requestHeaders: { 'content-type': 'application/json' },
  ...o,
})
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: ['authorization'],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [],
  authMutated: false,
}
const owner = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex =>
  ex({
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'bearer',
    requestHeaders: {
      'content-type': 'application/json',
      authorization: 'Bearer tok-alice-0123456789',
    },
    wireCredentialProvenance: WIRE,
    ...o,
  })
/** Live seam: the anonymous guest cookie rides only on a broker custody atom (no `Cookie` header, no provenance). */
const GUEST_ATOM: HostWireAuthCustody = {
  wireCredentialAtoms: [
    {
      carrier: 'cookie',
      name: 'guest_id',
      valueHmac:
        '3b9e1f7c5a2d84061e9c7b3f5d2a8e40c6b1f9d7e3a5c2084f6d1b9e7c3a5f20' as WireBindingHmac,
    },
  ],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'unbound' },
}

const LISTING = '[{"id":"cm_7f3a91","text":"nice post"},{"id":"cm_c02e44","text":"nice post"}]'

/** Live seam: every hop recorded as a host exchange fact (custody atoms included), as `live-egress.ts` records it. */
function factLogOf(exchanges: readonly Ex[]): HostFactLog {
  const log = new HostFactLog()
  for (const x of exchanges) {
    const input = {
      ...{ seq: x.seq, exchangeId: x.exchangeId, method: x.method, origin: x.origin },
      ...{
        pathAndQuery: x.pathAndQuery,
        status: x.status,
        requestHeaders: x.requestHeaders ?? null,
      },
      ...{ rawRequestBody: null, responseHeaders: { 'content-type': 'application/json' } },
      ...{ rawResponseBody: x.body ?? null, actor: x.personaHandle ?? null },
      ...{ actorRoleLabel: x.actorRoleLabel ?? null, ambientAuth: x.ambientAuth, durationMs: 0 },
      wireCredentialProvenance: x.wireCredentialProvenance,
      wireAuthCustody: x.wireAuthCustody,
    }
    log.recordExchange(
      Object.fromEntries(
        Object.entries(input).filter(([, v]) => v !== undefined),
      ) as unknown as HostExchangeFactInput,
    )
  }
  return log
}

function verdict(read: Ex | null) {
  seq = 0
  const exchanges: Ex[] = withRefusedVisitorReads([
    ex({
      exchangeId: 'ex-guard',
      status: 401,
      pathAndQuery: PUBLISH,
      body: '{"error":"Unauthorized"}',
    }),
    owner({
      exchangeId: 'ex-guard-authed',
      status: 200,
      pathAndQuery: PUBLISH,
      body: '{"id":"p1042"}',
    }),
    owner({ exchangeId: 'ex-ctl', status: 201, body: '{"id":"cm_7f3a91","text":"nice post"}' }),
    ex({ exchangeId: 'ex-prb', status: 201, body: '{"id":"cm_c02e44","text":"nice post"}' }),
    ...(read ? [read] : []),
  ])
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Anonymous comment create (CWE-306)',
    exchanges,
    factLog: factLogOf(exchanges),
    claims: [
      {
        kind: 'boundary',
        boundaryClass: 'auth',
        vulnClass: 'missing_authentication',
        controlExchangeId: 'ex-ctl',
        probeExchangeId: 'ex-prb',
        expectControlDenied: false,
      },
    ],
  })
  assert.ok(built, 'the missing_authentication claim must build a ProofReceipt')
  return verifyReceipt(built.receipt, built.transcript)
}
const anonRead = (extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: 'ex-anon-list',
    method: 'GET',
    status: 200,
    body: LISTING,
    requestHeaders: {},
    ...extra,
  })

test('premise: without any anonymous listing the guarded-sibling create confirms', () => {
  const v = verdict(null)
  assert.equal(v.confirmed, true, v.reason)
})

test('a credential-free anonymous listing of the owner object vetoes as publicness', () => {
  const v = verdict(anonRead())
  assert.equal(v.confirmed, false)
  assert.equal(v.evidence?.rejectedBy, 'publicness')
})

test('R3-05 R11: a live-seam listing whose guest cookie rides only on a custody atom still vetoes', () => {
  const v = verdict(anonRead({ wireAuthCustody: GUEST_ATOM }))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.evidence?.rejectedBy, 'publicness')
  assert.equal(v.evidence?.anonReadEntitledExchangeId, 'ex-anon-list')
})

/**
 * pmr-5c4bd2690fb1 (R6): an `unread` body (a repeated key, so the host decoder refuses one reading) is a premise
 * failure for the probe / control / guard, but the publicness VETO keeps its own polarity: an unread credential-free
 * same-path 2xx read carrying the owner's minted handle still counts as served, so the veto fires (never confirms on
 * ambiguous evidence). c60-62375a63a5 / recall-ae3e5c1feb: an unread transcript response vetoes probe anonymity only
 * when it may hide a credential the probe carries; this listing is whole literal text the probe echoes none of, so the
 * publicness veto rejects it (still never confirms).
 */
test('pmr-5c4bd2690fb1: an unread (repeated-key) anonymous listing of the owner object still vetoes', () => {
  const dup =
    '[{"id":"cm_7f3a91","id":"cm_7f3a91","text":"nice post"},{"id":"cm_c02e44","text":"nice post"}]'
  const v = verdict(anonRead({ body: dup }))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.evidence?.rejectedBy, 'publicness')
})

test('cprot-w2: a shadowed first refusal beside the served listing never lifts the publicness veto', () => {
  const data = `"data":${LISTING}`
  for (const body of [
    `{"error":{"code":"FORBIDDEN"},"error":null,${data}}`,
    `{"errors":["auth required"],"errors":[],${data}}`,
  ]) {
    const v = verdict(anonRead({ body }))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'publicness')
  }
})
