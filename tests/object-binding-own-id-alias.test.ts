/**
 * GEN10-W2: own-ID alias / slug binding through the pure k2 `bindOwnIdAlias` (`object-binding-graph.ts`).
 *
 * A victim object whose owner-attested creation / readback response carries its canonical id AND an own-ID alias (a
 * URL slug) as direct scalar members of ONE canary-bearing record binds a cross-tenant probe addressing the alias,
 * only when the alias first-sights as the owner's own server mint on that very exchange (never requester-supplied,
 * public, multi-slot or multi-principal) and the complete response reads losslessly. Rejecting FP bypass pins:
 * cross-tenant collision, prober-supplied alias, truncated owner response. Positive pin: a clean slug probe confirms.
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

const CANARY = 'kovo_tc_5b1e9d3f7a2c4e6b8d0f1a3c5e7b9d2f'
const SLUG = 'p-8f3k2q-launch-plan'
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', auth: 'Bearer parity-owner-a-token' }
const PROBER = { persona: 'member_b', tenant: 'tenant-b', auth: 'Bearer parity-member-b-token' }
const STRANGER = { persona: 'member_c', tenant: 'tenant-c', auth: 'Bearer parity-member-c-token' }
type Who = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    json = undefined
  }
  return {
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4010',
    method,
    path,
    query: {},
    requestHeaders: {
      ...(who ? { authorization: who.auth } : {}),
      ...(requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    // Host custody records the raw request wire text (a pre-parsed record never decodes for first sight).
    ...(requestBody !== undefined ? { requestBody: JSON.stringify(requestBody) } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: text,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who ? 'member' : null,
  }
}

const record = (over: Record<string, unknown> = {}) => ({
  id: 41,
  slug: SLUG,
  title: CANARY,
  ...over,
})

interface Scenario {
  readonly setup?: TenancyCanaryExchange
  readonly probe?: TenancyCanaryExchange
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly controls?: readonly TenancyCanaryExchange[]
}

function input(s: Scenario = {}): TenancyCanaryInput {
  const setup =
    s.setup ?? ex('setup', 2, OWNER, 'POST', '/api/posts', 201, record(), { title: CANARY })
  const probe = s.probe ?? ex('prb', 4, PROBER, 'GET', `/api/posts/${SLUG}`, 200, record())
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
      ex('anon', 5, null, 'GET', `/api/posts/${SLUG}`, 401, { error: 'unauthorized' }),
    ],
    // The B10a audience witness: a named third tenant's post-probe denial of the exact slug address.
    controlExchanges: s.controls ?? [
      ex('stranger', 6, STRANGER, 'GET', `/api/posts/${SLUG}`, 404, { error: 'not_found' }),
    ],
    transcript: s.transcript ?? [],
    priorRunGrants: [],
  }
}

const run = (s: Scenario = {}) => judgeRecordedTenancy(input(s))

test('FP: no post-probe named third-tenant denial of the slug address leaves the audience unscoped', () => {
  const v = run({ controls: [] })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'collection_audience_unscoped', v.reason)
})

test('FP: a bearer capability alias (a third tenant holding it is served too) never confirms', () => {
  const served = ex('stranger', 6, STRANGER, 'GET', `/api/posts/${SLUG}`, 200, record())
  assert.equal(run({ controls: [served] }).confirmed, false)
})
