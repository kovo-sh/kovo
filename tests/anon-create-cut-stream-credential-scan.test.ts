// @kernel @fixes recall-8454b2a948
/**
 * recall-8454b2a948 (`missing-authentication-lifecycle.ts`): a broker-cut response whose visible lead rules out every
 * JSON reading (an SSE field or comment line) holds no credential leaves, exactly as its uncut `absent` twin, so it no
 * longer vetoes probe anonymity as an unseen credential carrier. A cut JSON-shaped body, or a cut whose lead is still
 * undecided, keeps vetoing. Rule 4 is untouched: a cut stream recorded BEFORE the probe may still list the probe's
 * minted id (only a `complete_eof` horizon attests absence), so it keeps rejecting as `no_persisted_resource`.
 * Real receipt path (`buildAgentScriptReceipt` -> `verifyReceipt`), no internal mocks, pure (<1s).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { withRefusedVisitorReads } from './helpers/refused-visitor-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://app-a.example.invalid'
const ROUTE = '/api/board/notes'
const SIBLING = '/api/board/drafts'
const BEARER = 'Bearer tok-owner-a-0123456789'
const JSON_CT = { 'content-type': 'application/json' }
const CUT = 'x-kovo-truncated'

type Ex = ScriptProofExchange
let seq = 0
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: ROUTE,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: ++seq,
  ...o,
})
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'owner-a',
  session: null,
  headerNames: ['authorization'],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [],
  authMutated: false,
}
const owner = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    body,
    personaHandle: 'owner-a',
    actorRoleLabel: 'member (org-a)',
    ambientAuth: 'bearer',
    requestHeaders: { ...JSON_CT, authorization: BEARER },
    responseHeaders: JSON_CT,
    wireCredentialProvenance: WIRE,
    ...extra,
  })
const anon = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, status, body, requestHeaders: JSON_CT, responseHeaders: JSON_CT, ...extra })

/** A broker-cut authenticated stream read whose body is `body` (content type `ct`). */
const cutRead = (body: string, ct = 'text/event-stream'): Ex =>
  owner('ex-stream', 200, body, {
    method: 'GET',
    pathAndQuery: '/api/stream',
    requestHeaders: { accept: ct, authorization: BEARER },
    responseHeaders: { 'content-type': ct, [CUT]: 'stream-horizon' },
  })
const control = (): Ex => owner('ex-ctl', 201, '{"id":"n_501"}', { requestBody: '{"text":"hi"}' })
const probe = (requestBody = '{"text":"hi"}'): Ex =>
  anon('ex-prb', 201, '{"id":"n_502"}', { requestBody })
const guard = (): Ex[] => [
  anon('ex-guard', 401, '{"error":"Unauthorized"}', {
    pathAndQuery: SIBLING,
    requestBody: '{"t":"d"}',
  }),
  owner('ex-guard-authed', 201, '{"ok":true}', { pathAndQuery: SIBLING, requestBody: '{"t":"d"}' }),
]

function verdict(exchanges: Ex[]) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated note create (CWE-306)',
    exchanges: withRefusedVisitorReads(exchanges),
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
  assert.ok(built, 'a missing_authentication boundary claim must build a ProofReceipt')
  return verifyReceipt(built.receipt, built.transcript)
}

const SSE = 'event: note\ndata: {"id":"n_500","text":"first"}\n\ndata: {"id":"n_5'
const UNSEEN = /a transcript response is unread or past the JSON walk ceiling/

describe('recall-8454b2a948: a cut stream whose lead rules out JSON is no unseen credential carrier', () => {
  test('TP: a cut SSE stream (field or comment lead) recorded after the probe no longer vetoes the anonymous create', () => {
    for (const body of [
      SSE,
      ': keep-alive\n\nid: 7\ndata: {"id":"n_5',
      '\n retry: 1000\ndata: x',
    ]) {
      const v = verdict([control(), probe(), cutRead(body), ...guard()])
      assert.equal(v.confirmed, true, `${JSON.stringify(body)}: ${v.reason}`)
    }
  })

  test('clean: a cut JSON-shaped (or JSONP / undecided-lead) body after the probe still vetoes as unseen', () => {
    for (const [body, ct] of [
      ['{"items":[{"id":"n_500"}],"session":"sess_9f', 'application/json'],
      ['cb({"session":"sess_9f', 'application/javascript'],
      ['/* x */ {"session":"sess_9f', 'application/json'],
      ['data', 'text/event-stream'],
      ['   ', 'text/event-stream'],
    ] as const) {
      const v = verdict([control(), probe(), cutRead(body, ct), ...guard()])
      assert.equal(v.confirmed, false, JSON.stringify(body))
      assert.match(v.reason, UNSEEN, JSON.stringify(body))
    }
  })

  test('clean: the app enforces authentication (anonymous POST 401) beside the cut stream and rejects', () => {
    const denied = anon('ex-prb', 401, '{"error":"Unauthorized"}', { requestBody: '{"text":"hi"}' })
    const v = verdict([control(), denied, cutRead(SSE), ...guard()])
    assert.equal(v.confirmed, false, v.reason)
  })

  test('clean: a cut stream recorded before the probe may list its minted id (rule 4 stays fail closed)', () => {
    const v = verdict([cutRead(SSE), control(), probe(), ...guard()])
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, /no_persisted_resource/)
  })
})
