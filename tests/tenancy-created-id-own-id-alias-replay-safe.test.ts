/**
 * Post-merge P0 kernel-r305-gen10-w2-object-5764659c53da-p0-3425c679d6: the GEN10-W2 own-ID alias edge
 * (`victimNodeBinding`'s `bindOwnIdAlias` edge) binds only for a replay-safe read probe. A state-changing (or method-overridden) probe could
 * itself have changed the object it addresses, e.g. a one-time-code redemption that consumes the alias, so a
 * post-probe third-tenant 404 on that address is no longer an audience witness. Such a probe keeps the exact binding
 * and the victim-issued handle veto stands. Positive pin: the same scenario through `GET` still binds and confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_7c2e4a6b8d0f1a3c5e7b9d2f4a6c8e0b'
const ALIAS = 'p-4q9w2z-launch-plan'
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', auth: 'Bearer parity-owner-a-token' }
const PROBER = { persona: 'member_b', tenant: 'tenant-b', auth: 'Bearer parity-member-b-token' }
const STRANGER = { persona: 'member_c', tenant: 'tenant-c', auth: 'Bearer parity-member-c-token' }
type Who = typeof OWNER | null
const rec = { id: 41, slug: ALIAS, title: CANARY }

function ex(
  id: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  body: unknown,
  extra: { requestBody?: unknown; headers?: Record<string, string> } = {},
): TenancyCanaryExchange {
  const text = JSON.stringify(body)
  const hasBody = extra.requestBody !== undefined
  return {
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4010',
    method,
    path,
    query: {},
    requestHeaders: {
      ...(who ? { authorization: who.auth } : {}),
      ...(hasBody ? { 'content-type': 'application/json' } : {}),
      ...extra.headers,
    },
    ...(hasBody ? { requestBody: JSON.stringify(extra.requestBody) } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: text,
    responseJson: JSON.parse(text),
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who ? 'member' : null,
  }
}

function input(probe: TenancyCanaryExchange): TenancyCanaryInput {
  const setup = ex('setup', 2, OWNER, 'POST', '/api/posts', 201, rec, {
    requestBody: { title: CANARY },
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
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [
      ex('anon', 5, null, probe.method, `/api/posts/${ALIAS}`, 401, { error: 'unauthorized' }),
    ],
    // Same-verb anon 401 and a post-probe named third-tenant 404 on the alias address: after a consuming probe the
    // 404 proves nothing (at the blamed landing a POST probe confirmed here).
    controlExchanges: [
      ex('stranger', 6, STRANGER, probe.method, `/api/posts/${ALIAS}`, 404, { error: 'not_found' }),
    ],
    transcript: [],
    priorRunGrants: [],
  }
}

test('positive: a GET probe addressing the owner-minted alias binds own_id_alias and confirms (now an open policy, Tier 2)', () => {
  const i = input(ex('prb', 4, PROBER, 'GET', `/api/posts/${ALIAS}`, 200, rec))
  const v = judgeRecordedTenancy(i)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('FP: a GET probe carrying a method override never binds the alias (verb unknowable)', () => {
  const headers = { 'x-http-method-override': 'POST' }
  const viaHeader = input(ex('prb', 4, PROBER, 'GET', `/api/posts/${ALIAS}`, 200, rec, { headers }))
  assert.equal(judgeRecordedTenancy(viaHeader).confirmed, false)
})
