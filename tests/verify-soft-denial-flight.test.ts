/**
 * Rung-1 (<5s) pins for the verify-plane soft-200 pre-filter and the recorded-body Flight decode:
 *  - `provenSoftDenial` reads a redirect only from the protocol codec (`decodeProtocolResponse` -> `auth_redirect`),
 *    never from a header-name list; the kernel's fact re-derivation stays the verdict.
 *  - `parseJsonSafe` frames header-less Flight bodies with the shared `readFlightRows` framer and, given the real wire
 *    headers + origin, decodes a `text/x-component` response once.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { parseJsonSafe } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import type {
  LiveDynamicDenialWitness,
  ResolveDynamicPremiseInput,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { provenSoftDenial } from '../src/server/verify/inline/live-dynamic-soft-denial-proof.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const O = 'http://127.0.0.1'
const TENANT = 'org-a'
const ACTION_ID = 'a'.repeat(40)
const REFUSAL = (ref: string) => ({ notice: 'Zugriff verweigert', ref })
let n = 0
const ex = (
  persona: 'owner' | 'member',
  path: string,
  res: unknown,
  o: {
    readonly method?: string
    readonly requestHeaders?: Record<string, string>
    readonly responseHeaders?: Record<string, string>
  } = {},
): RecordedRequestExchange => ({
  exchangeId: `x${(n += 1)}`,
  origin: O,
  method: o.method ?? 'GET',
  pathAndQuery: path,
  persona,
  status: 200,
  ...(o.requestHeaders ? { requestHeaders: o.requestHeaders } : {}),
  responseHeaders: { 'content-type': 'application/json', ...o.responseHeaders },
  responseBody: JSON.stringify(res),
  responseJson: res,
  timestampMs: n,
})

const ranks: Record<string, number> = { owner: 2, member: 1 }
const input: ResolveDynamicPremiseInput = {
  probe: undefined as never,
  probeReq: undefined as never,
  allExchanges: [],
  witnesses: [],
  roleOf: p => {
    const rank = p ? ranks[p] : undefined
    return rank === undefined ? undefined : { role: p ?? null, roleRank: rank, tenant: TENANT }
  },
  probeRank: 1,
  sameOriginExchanges: noSameOriginHops,
  tenant: TENANT,
}

/** Owner replay + member template receipt on two operations, then a live member read. */
function witnessOf(member: RecordedRequestExchange): LiveDynamicDenialWitness {
  const owner = ex('owner', member.pathAndQuery, { id: 'p_9', title: 'Roadmap' })
  const corroboration = [
    ex('owner', '/api/teams/t_7', { id: 't_7', name: 'Platform', budget: 1200 }),
    ex('member', '/api/teams/t_7', REFUSAL('r-2222bbbb')),
    ex('member', '/api/me', { id: 'u_member3', email: 'member@example.test' }),
  ]
  return {
    kind: 'operation_denial',
    origin: O,
    method: member.method,
    pathAndQuery: member.pathAndQuery,
    tenant: TENANT,
    ownerExchange: { ...owner, timestampMs: 0 },
    memberExchange: member,
    memberAliveExchange: null,
    memberCustody: [],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
    softCorroboration: corroboration,
  }
}

test('soft-200 pre-filter: a stable member refusal template the owner never receives is proven', () => {
  const v = provenSoftDenial(
    witnessOf(ex('member', '/api/projects/p_9', REFUSAL('r-1111aaaa'))),
    input,
  )
  assert.equal(v.ok, true)
})

test('soft-200 pre-filter: a codec-attested Server Action auth redirect on a 2xx is never a soft-200 candidate', () => {
  const member = ex('member', '/api/projects/p_9', REFUSAL('r-1111aaaa'), {
    method: 'POST',
    requestHeaders: { 'next-action': ACTION_ID },
    responseHeaders: { 'x-action-redirect': '/login' },
  })
  assert.deepEqual(provenSoftDenial(witnessOf(member), input), {
    ok: false,
    code: 'soft_denial_candidate_ineligible',
  })
})

test('soft-200 pre-filter: a bare 2xx `Location` header is no codec redirect (the kernel re-derivation still rules)', () => {
  const member = ex('member', '/api/projects/p_9', REFUSAL('r-1111aaaa'), {
    responseHeaders: { location: '/api/projects/p_9' },
  })
  assert.equal(provenSoftDenial(witnessOf(member), input).ok, true)
})

test('parseJsonSafe: header-less Flight bodies are framed by readFlightRows; unframed lines stay undefined', () => {
  assert.deepEqual(parseJsonSafe('0:{"a":"$@1"}\n1:{"id":"doc_1","title":"t"}\n'), {
    id: 'doc_1',
    title: 't',
  })
  // A length-prefixed text row spans raw newlines: the framer consumes its exact bytes.
  assert.equal(parseJsonSafe('0:{"a":"$@1"}\n1:T6,ab\ncd\n2:{"x":1}\n'), 'ab\ncd\n')
  assert.equal(parseJsonSafe('0:{"a":"$@1"}\n1:{"id":"doc_1"}\nnot a row\n'), undefined)
  assert.equal(parseJsonSafe('plain text'), undefined)
})

test('parseJsonSafe: real wire headers decode a text/x-component response with its origin; JSON stays JSON', () => {
  const wire = { headers: { 'Content-Type': 'text/x-component' }, origin: O }
  assert.deepEqual(parseJsonSafe('0:{"a":"$@1"}\n1:{"id":"doc_1"}\n', wire), { id: 'doc_1' })
  assert.equal(
    parseJsonSafe('0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n', wire),
    undefined,
  )
  assert.deepEqual(parseJsonSafe('{"ok":true}', wire), { ok: true })
})
