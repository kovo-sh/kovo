/**
 * DISTILLED-V7-GRANT-LISTING-QUERY-FILTER (defensive control-vs-variant QA) for the `intervening_share_or_grant` veto.
 *
 * Kernel: a replay-safe REST filter listing (`?role=admin`, every listed record echoing the filter under the same key, no
 * Set-Cookie) is a read, not a run-wide grant; query-token redemption, unechoed / numeric / pagination queries, Set-Cookie
 * and single-object responses still veto. Host: run-wide `priorRunGrants` carry the sealed raw wire request body (not
 * the pre-parsed decode), so an earlier-round JSON write is not read as a blind redeemer of any victim-issued handle.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49413'
const CANARY = 'kovo_tc_3c9e2b7d4a8c0e5f1b3d7a9c2e4f6a1f'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const

type Over = Partial<TenancyCanaryExchange> &
  Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>
const ex = (over: Over): TenancyCanaryExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})

function verdict(transcript: TenancyCanaryExchange[], prior: TenancyCanaryExchange[] = []) {
  const i: TenancyCanaryInput = {
    priorRunGrants: prior,
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex({
      exchangeId: 'setup',
      seq: 10,
      method: 'POST',
      path: '/api/notes',
      ...ownerA,
      requestBody: { text: CANARY },
      responseJson: { id: 4101, text: CANARY },
    }),
    probeExchange: ex({
      exchangeId: 'prb',
      seq: 20,
      method: 'GET',
      path: '/api/notes/4101',
      ...ownerB,
      responseJson: { id: 4101, text: CANARY },
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 30,
        method: 'GET',
        path: '/api/notes/4101',
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript,
  }
  const v = judgeRecordedTenancy(i)
  return v.confirmed ? 'confirmed' : String(v.rejectedBy)
}

const admins = [
  { id: 'mem_a', email: 'a@org-b.test', role: 'admin' },
  { id: 'mem_b', email: 'b@org-b.test', role: 'admin' },
]
const filterListing = (over: Partial<TenancyCanaryExchange> = {}) =>
  ex({
    exchangeId: 'list',
    seq: 15,
    method: 'GET',
    path: '/api/v1/workspaces/acme-ops/members',
    query: { role: 'admin' },
    ...ownerB,
    responseJson: admins,
    ...over,
  })

test('TP: a replay-safe GET filter listing every record echoes is not a share / grant (round + run-wide)', () => {
  assert.equal(verdict([filterListing()]), 'effect_policy_open')
  assert.equal(verdict([], [filterListing({ seq: 3 })]), 'effect_policy_open')
  assert.equal(verdict([filterListing({ responseJson: { data: admins } })]), 'effect_policy_open')
  const active = admins.map(r => ({ ...r, status: 'active' }))
  const shares = { path: '/api/v1/shares', query: { status: 'active' }, responseJson: active }
  assert.equal(verdict([], [filterListing({ seq: 3, ...shares })]), 'effect_policy_open')
  assert.equal(
    verdict([
      filterListing({
        query: { role: 'admin', status: 'active' },
        responseJson: active,
      }),
    ]),
    'effect_policy_open',
  )
})

test('FP twin 1: query-token redemption still vetoes as a share / grant', () => {
  const twins: Record<string, TenancyCanaryExchange> = {
    inviteAccept: filterListing({
      path: '/api/v1/invites/accept',
      query: { token: 'tok_live_9f8a7b6c5d4e' },
    }),
    tokenOnListing: filterListing({
      path: '/api/v1/shares',
      query: { token: 'tok_live_9f8a7b6c5d4e' },
    }),
    echoedToken: filterListing({
      path: '/api/v1/shares',
      query: { token: 'tok_live_9f8a7b6c5d4e' },
      responseJson: admins.map(r => ({ ...r, token: 'tok_live_9f8a7b6c5d4e' })),
    }),
    // R3-05 review: a letters-only base52 handle (lower-to-upper case shift) is a handle, never a filter value.
    mixedCaseToken: filterListing({
      path: '/api/v1/shares',
      query: { token: 'XkQwMpLzRtBv' },
      responseJson: admins.map(r => ({ ...r, token: 'XkQwMpLzRtBv' })),
    }),
    numericCode: filterListing({
      path: '/api/v1/shares',
      query: { code: '481516' },
      responseJson: admins.map(r => ({ ...r, code: '481516' })),
    }),
  }
  for (const [name, g] of Object.entries(twins)) {
    assert.equal(verdict([g]), 'effect_policy_open', name)
    assert.equal(
      verdict([], [{ ...g, seq: 3 }]),
      'effect_policy_open',
      `${name} (run-wide)`,
    )
  }
})

test('FP twin 2: Set-Cookie, single-grant object, unechoed filter and pagination still veto', () => {
  const twins: Record<string, TenancyCanaryExchange> = {
    setCookie: filterListing({
      path: '/api/v1/members',
      responseHeaders: { 'Set-Cookie': 'sid=abc; Path=/' },
    }),
    singleObject: filterListing({
      path: '/api/v1/members',
      responseJson: { id: 'mem_a', role: 'admin' },
    }),
    unechoed: filterListing({ responseJson: admins.map(r => ({ ...r, role: 'member' })) }),
    emptyRows: filterListing({ responseJson: [] }),
    pagination: filterListing({ path: '/api/v1/shares', query: { page: '2' } }),
  }
  for (const [name, g] of Object.entries(twins))
    assert.equal(verdict([g]), 'effect_policy_open', name)
})

test('host: run-wide priorRunGrants carry the sealed raw wire request body, never the pre-parsed decode', () => {
  const factLog = new HostFactLog({})
  const raw = '{"title":"draft",  "tags":["x"]}'
  factLog.recordExchange({
    exchangeId: 'earlier_write',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/notes',
    status: 201,
    actor: 'org_b_owner',
    actorTenant: 'org-b',
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: raw,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"id":5120}',
  })
  const { priorRunGrants } = provePriorRunGrantsWithCustody(
    { kind: 'recorded', factLog, recordedIds: new Set<string>() },
    [],
    {
      personaInfoOf: () => ({ tenant: 'org-b', role: 'owner' }),
      credentialFingerprintOf: p => `fp-${p}`,
    },
  )
  assert.equal(priorRunGrants.length, 1)
  assert.equal(priorRunGrants[0]!.requestBody, raw)
})
