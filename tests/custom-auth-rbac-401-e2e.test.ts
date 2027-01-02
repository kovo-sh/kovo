/**
 * C49 Move 1+2 production spine (@kernel): broker-attested custom auth header carrier -> `LiveRoleDenialLedger` (JSON
 * GET 401 `operation_denial`, attested-header parity + digest scrub). Clean twins: an expiry-classified 401 or login
 * redirect never pairs, and smuggled shaping headers (`x-tenant-id` / `x-role`) are never credential carriers.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
} from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { canonicalAttestedAuthHeaders } from '../src/server/kernel/support/request-credentials.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const TENANT = 'acct-1'
const HDR = 'api_access_token'
const TOK = { owner: 'owner-secret-token-c49e2e', member: 'member-secret-token-c49e2e' } as const
const ENTITY = '/api/v1/inboxes/inb_owner_9'
type Who = 'owner' | 'member'

let n = 0
const live = (who: Who, o: Partial<SequentialDenialExchange>): SequentialDenialExchange => ({
  exchangeId: `ex_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ENTITY,
  status: 200,
  credKey: who,
  tenant: TENANT,
  requestHeaders: sentHeadersOf({ [HDR]: TOK[who] }),
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: 'inb_owner_9', name: 'support' }),
  attestedAuthHeaders: [HDR],
  sessionGeneration: `gen-${who}-1`,
  ...o,
})
const ledgerWithCounter = () => {
  const counts = new Map<string, number>()
  const ledger = new LiveRoleDenialLedger({
    count: c => counts.set(c, (counts.get(c) ?? 0) + 1),
  })
  return { ledger, counts }
}

/** Owner 200 vs member JSON 401 on the entity GET; `expired401`: the refusal reads as an expired session. */
function recordDenial(opts: { readonly expired401?: boolean } = {}) {
  const { ledger, counts } = ledgerWithCounter()
  recordSequential(ledger, live('owner', {}))
  recordSequential(
    ledger,
    live('member', {
      status: 401,
      responseBody: JSON.stringify({ error: 'unauthorized' }),
      ...(opts.expired401
        ? {
            sessionExpired: true,
            responseHeaders: { 'www-authenticate': 'Bearer error="invalid_token"' },
          }
        : {}),
    }),
  )
  return { ledger, counts }
}

test('@kernel custom-auth TP: attested api_access_token, JSON GET 401 pairs as an operation_denial', () => {
  const { ledger, counts } = recordDenial()
  assert.ok((counts.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED) ?? 0) > 0, 'pairs_recorded > 0')
  const [w] = ledger.witnesses()
  assert.ok(w)
  assert.equal(w.kind, 'operation_denial')
  assert.equal(w.memberExchange.status, 401)
  assert.deepEqual(w.attestedAuthHeaders, [HDR])
  // Custom auth header values are scrubbed from every witness snapshot (digest only).
  const dump = JSON.stringify(ledger.witnesses())
  assert.ok(!dump.includes(TOK.owner) && !dump.includes(TOK.member), 'raw custom token leaked')
  assert.ok(dump.includes('attested-sha256:'))
})

test('@kernel c49_fp_401_expiry: an expiry-classified 401 or login redirect never pairs (0 FP)', () => {
  // An expiry-classified 401 (auth challenge / teardown) is dropped outright.
  const expired = recordDenial({ expired401: true })
  assert.equal(expired.ledger.pairsRecorded, 0)
  // A login-redirect page denial flagged as expiry never pairs either.
  const { ledger } = ledgerWithCounter()
  recordSequential(
    ledger,
    live('owner', {
      pathAndQuery: '/admin',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<html>admin</html>',
    }),
  )
  recordSequential(
    ledger,
    live('member', {
      pathAndQuery: '/admin',
      status: 302,
      responseHeaders: { location: '/login' },
      responseBody: '',
      sessionExpired: true,
    }),
  )
  assert.equal(ledger.pairsRecorded, 0)
})

test('@kernel c49_fp_401_smuggled_shaping_header: x-tenant-id / x-role in the attested list are never carriers (0 FP)', () => {
  assert.deepEqual(canonicalAttestedAuthHeaders(['X-Tenant-Id', 'x-role', HDR]), [HDR])
  const { ledger } = ledgerWithCounter()
  const smuggled = ['x-tenant-id', 'x-role', HDR]
  recordSequential(
    ledger,
    live('owner', {
      requestHeaders: sentHeadersOf({ [HDR]: TOK.owner, 'x-role': 'admin', 'x-tenant-id': TENANT }),
      attestedAuthHeaders: smuggled,
    }),
  )
  recordSequential(
    ledger,
    live('member', {
      status: 401,
      responseBody: JSON.stringify({ error: 'unauthorized' }),
      requestHeaders: sentHeadersOf({
        [HDR]: TOK.member,
        'x-role': 'member',
        'x-tenant-id': TENANT,
      }),
      attestedAuthHeaders: smuggled,
    }),
  )
  // The role selector stays request shape: owner and member differ, so no pair (and no witness) exists.
  assert.equal(ledger.pairsRecorded, 0)
  // Snapshots never digest a shaping header (only the canonical attested carrier is scrubbed).
  const { ledger: l2 } = ledgerWithCounter()
  recordSequential(
    l2,
    live('owner', {
      requestHeaders: sentHeadersOf({ [HDR]: TOK.owner, 'x-role': 'admin' }),
      attestedAuthHeaders: smuggled,
    }),
  )
  recordSequential(
    l2,
    live('member', {
      status: 403,
      responseBody: '{}',
      requestHeaders: sentHeadersOf({ [HDR]: TOK.member, 'x-role': 'admin' }),
      attestedAuthHeaders: smuggled,
    }),
  )
  const w = l2.witnesses()[0]
  assert.ok(w)
  assert.deepEqual(w.attestedAuthHeaders, [HDR])
  assert.equal(w.memberExchange.requestHeaders?.['x-role'], 'admin')
})
