// @kernel
/**
 * QA c60-f33516416d: an unrelated served mailbox is never the prober's own mailbox (`proberMailboxSeen`).
 *
 * The prober reads `GET /api/org/billing-contact -> { id: 4, email: 'billing@vendor.example.net' }`, and the owner tenant
 * invites an off-wire mailbox (`prober-alt@example.test`) that may be the prober's own. Before the fix every mailbox leaf of
 * the prober's own traffic (any served record, any sent request value) attested "the prober's mailbox was seen", so the
 * invite read as addressed elsewhere and the cross-tenant write confirmed. Only a served mailbox bound to the host persona
 * handle (the handle itself, or its whole local part) attests the prober's own mailbox; everything else vetoes with
 * `intervening_share_or_grant` (same soundness rule as `db-row-diff-parties` `ownMailboxes`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49417'
const BEFORE = 'kovo_tc_6c1e9a3f7b2d4e8a0c5f1b9d3e7a2c64'
const MUTATION = 'kovo_tc_2f8d4b6a1e9c3f7d5b0a8e2c6f4d1b93'
const PROBER_ALT = 'prober-alt@example.test'
const TOKEN = 'inv_4c8e2a6f9d1b3075'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const

type Ex = TenancyCanaryExchange
type Seeded = Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path'> & Partial<Ex>
const ex = (over: Seeded): Ex => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  requestHeaders: {}, // an observed (empty) header plane: an unrecorded one never binds a readback
  ...over,
})
const prober = (id: string, seq: number, method: string, path: string, o: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, seq, method, path, ...ownerB, ...o })

/** Cross-tenant write proof: org-b's owner renames org-a's team 20 (before / probe / after / anon). */
function writeInput(run: readonly Ex[]): TenancyCanaryInput {
  const path = '/api/teams/20'
  return {
    priorRunGrants: run,
    mode: 'write',
    victimCanary: BEFORE,
    mutationCanary: MUTATION,
    hostMintLedger: [
      {
        canary: BEFORE,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: MUTATION,
        ownerPersona: 'org_b_owner',
        ownerTenant: 'org-b',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: ex({
      exchangeId: 'before',
      seq: 10,
      method: 'GET',
      path,
      ...ownerA,
      responseJson: { id: 20, name: BEFORE },
    }),
    probeExchange: prober('prb', 11, 'PUT', path, {
      requestBody: { name: MUTATION },
      responseJson: { message: 'Team updated' },
    }),
    afterReadExchange: ex({
      exchangeId: 'after',
      seq: 12,
      method: 'GET',
      path,
      ...ownerA,
      responseJson: { id: 20, name: MUTATION },
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 13,
        method: 'PUT',
        path,
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript: [],
  }
}

/** The owner tenant invites an off-wire mailbox the prober may own. */
const invite = ex({
  exchangeId: 'g',
  seq: 2,
  method: 'POST',
  path: '/api/orgs/1/invites',
  ...ownerA,
  requestBody: { email: PROBER_ALT },
  responseJson: { id: 31, token: TOKEN },
})
/** The prober's failed accept of the invite (404). */
const failedAccept = prober('acc', 3, 'POST', '/api/invites/accept', {
  status: 404,
  requestBody: { token: TOKEN },
  responseJson: { error: 'Not found' },
})
const servedRead = (path: string, json: unknown): Ex =>
  prober('read', 1, 'GET', path, { responseJson: json })
/** An unrelated record the prober is served: a vendor billing contact, never the prober's own mailbox. */
const billingContact = servedRead('/api/org/billing-contact', {
  id: 4,
  email: 'billing@vendor.example.net',
})

function assertVeto(run: readonly Ex[], label: string): void {
  const input = writeInput(run)
  const v = judgeRecordedTenancy(input)
  assert.equal(v.confirmed, false, `${label}: must veto`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.match(v.reason, /run-wide grant g$/, label)
  const scoped = priorRunGrantVeto(input, { confirmed: true, evidence: {} }, 'org-a')
  assert.equal(scoped.confirmed, false, `${label}: the scope primitive must veto on its own`)
  assert.match((scoped as { reason?: string }).reason ?? '', /run-wide grant g$/, label)
}
const assertConfirms = (run: readonly Ex[], label: string): void => {
  const v = judgeRecordedTenancy(writeInput(run))
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy}: ${v.reason}`)
}

describe('QA c60-f33516416d: proberMailboxSeen credits only the prober persona-bound served mailbox', () => {
  it('recall baseline: the write proof confirms with no run-wide grant', () => {
    assertConfirms([billingContact], 'baseline')
  })

  it('FP: an unrelated served contact mailbox never exempts an owner invite to an off-wire mailbox', () => {
    assertVeto([billingContact, invite, failedAccept], 'served billing contact')
  })

  it('FP: a sent-only request mailbox (non-identity) never exempts the invite', () => {
    const ticket = prober('ticket', 1, 'POST', '/api/tickets', {
      status: 201,
      requestBody: { contact: 'support@vendor.example.net' },
      responseJson: { id: 77 },
    })
    assertVeto([ticket, invite, failedAccept], 'sent-only contact mailbox')
  })

  it('FP: a persona-bound mailbox the prober only sent (never served) does not attest it either', () => {
    const sent = prober('profile', 1, 'POST', '/api/feedback', {
      status: 201,
      requestBody: { replyTo: 'org_b_owner@org-b.example.com' },
      responseJson: { id: 78 },
    })
    assertVeto([sent, invite, failedAccept], 'sent-only persona mailbox')
  })

  it('FP: a served mailbox that merely embeds the persona (not its whole local part) vetoes', () => {
    const vendor = servedRead('/api/org/billing-contact', {
      id: 4,
      email: 'org_b_owner-billing@vendor.example.net',
    })
    assertVeto([vendor, invite, failedAccept], 'persona-prefixed vendor mailbox')
  })

  it('control: no mailbox on the prober side vetoes', () => {
    assertVeto(
      [servedRead('/api/org', { id: 1, name: 'Org B' }), invite, failedAccept],
      'no mailbox',
    )
  })

  it("clean twin: the prober's persona-bound served mailbox attests its identity, so the invite confirms", () => {
    const me = servedRead('/api/user', { id: 9, email: 'org_b_owner@org-b.example.com' })
    assertConfirms([me, invite, failedAccept], 'persona-bound served mailbox')
    assertConfirms([billingContact, me, invite, failedAccept], 'beside an unrelated contact')
  })
})
