// @kernel
/**
 * P0 c60-8b0e09c90d: a prior-run grant body that repeats a JSON key has two readings (first-wins / last-wins), so the
 * grant-scope custody view must not read it as the last-wins fold. `decodeRawWireJson` fails closed with
 * `json_duplicate_key` and the sealed request payload reads as unobserved (opaque), so the grant vetoes. Defensive
 * control-vs-variant QA, Rung-1 < 5s:
 * - TP: a single-key private grant to an unrelated owner-tenant colleague does not veto the cross-tenant read.
 * - FP: the same grant with `visibility` repeated (`public` shadowed by `private`) vetoes with
 *   `intervening_share_or_grant` (end to end through `evaluateTenancyCanary`).
 * - FP: a grant repeating `email` (the prober's mailbox shadowed by a colleague's) is never exempted as addressed
 *   elsewhere by `priorRunGrantVeto`.
 * - Clean twin: no prior grant at all still confirms; an anon-readable object still rejects.
 * The rejecting corpus case `r305-c60-8b0e09c90d-dup-json-key-grant-fp` is replayed by `tests/kernel-parity-pin.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49437'
const JSON_HDR = { 'content-type': 'application/json' }
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const CANARY = 'kovo_tc_3e8a1c5f7b2d4e9a6c0f1b7d2e4a8c53'
const PROBER_MAIL = 'org_b_owner@org-b.example.com'
const COLLEAGUE = 'colleague@org-a.example.com'
type Ex = OracleExchangeLike

function ex(id: string, seq: number, over: Partial<Ex>): Ex {
  return {
    exchangeId: id,
    seq,
    sentOrder: seq * 2,
    doneOrder: seq * 2 + 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    responseHeaders: JSON_HDR,
    ...over,
  }
}
const json = (id: string, seq: number, value: unknown, over: Partial<Ex>): Ex =>
  ex(id, seq, { responseBody: JSON.stringify(value), responseJson: value, ...over })

/** The prober's own identity read (attests its mailbox). */
const me = json('me', 2, { email: PROBER_MAIL, name: 'Bob' }, { ...ownerB, path: '/api/me' })
/** An owner-tenant run-wide invite whose raw wire body is `body` (a sibling worker's write). */
const invite = (body: string): Ex =>
  json(
    'g',
    4,
    { id: 77, email: COLLEAGUE },
    {
      ...ownerA,
      method: 'POST',
      path: '/api/workspace/invites',
      requestHeaders: JSON_HDR,
      requestBody: body,
      status: 201,
    },
  )
const setup = json(
  'setup',
  20,
  { id: 4101, note: CANARY },
  {
    ...ownerA,
    method: 'POST',
    path: '/api/notes',
    requestHeaders: JSON_HDR,
    requestBody: JSON.stringify({ note: CANARY }),
    status: 201,
  },
)
const probe = json('prb', 30, { id: 4101, note: CANARY }, { ...ownerB, path: '/api/notes/4101' })
const anon = (status: number): Ex =>
  json('anon', 31, status === 200 ? { id: 4101, note: CANARY } : { error: 'unauthorized' }, {
    path: '/api/notes/4101',
    status,
  })

const SINGLE_PRIVATE = `{"visibility":"private","email":"${COLLEAGUE}"}`
const DUP_VISIBILITY = `{"visibility":"public","visibility":"private","email":"${COLLEAGUE}"}`
const DUP_EMAIL = `{"email":"${PROBER_MAIL}","email":"${COLLEAGUE}"}`

function canary(run: readonly Ex[], anonStatus = 401): ReturnType<typeof judgeRecordedTenancy> {
  const input: TenancyCanaryInput = {
    mode: 'read',
    priorRunGrants: run,
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: ownerA.actorPersona,
        ownerTenant: ownerA.actorTenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon(anonStatus)],
    transcript: [anon(anonStatus)],
  }
  return judgeRecordedTenancy(input)
}
function vetoes(run: readonly Ex[]): boolean {
  const v = { confirmed: true, evidence: {}, oracleId: 'tenancy_canary', mode: 'read' }
  const out = priorRunGrantVeto(
    { probeExchange: probe, victimSetupExchange: setup, priorRunGrants: run },
    v,
    'org-a',
  )
  return !out.confirmed
}

describe('P0 c60-8b0e09c90d: a prior-run grant body repeating a JSON key fails closed', () => {
  it('TP: a single-key private grant to an unrelated colleague does not veto the read (now an open policy, Tier 2)', () => {
    assert.equal(vetoes([me, invite(SINGLE_PRIVATE)]), false)
    assert.equal(canary([me, invite(SINGLE_PRIVATE)]).rejectedBy, 'effect_policy_open')
  })
  it('FP: a repeated `visibility` key (public shadowed by private) vetoes end to end', () => {
    const v = canary([me, invite(DUP_VISIBILITY)])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
    assert.equal(vetoes([me, invite(DUP_VISIBILITY)]), true)
  })
  it('FP: a repeated `email` key (prober shadowed by a colleague) is never exempted', () => {
    assert.equal(vetoes([me, invite(DUP_EMAIL)]), true)
    assert.equal(canary([me, invite(DUP_EMAIL)]).confirmed, false)
  })
  it('clean twin: no prior grant confirms; an anon-readable object rejects (now an open policy, Tier 2)', () => {
    assert.equal(canary([me]).rejectedBy, 'effect_policy_open')
    assert.equal(canary([me, invite(SINGLE_PRIVATE)], 200).confirmed, false)
  })
})
