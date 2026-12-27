/**
 * Gate-2 recall #3a: third-party-addressed invite scope (defensive control-vs-variant QA, Rung-1 < 5s).
 *
 * Collateral FN observed live: a sibling worker's owner-tenant `POST .../invites` naming an unrelated synthetic mailbox
 * (whose accept by the prober 404ed) vetoed every later cross-tenant proof as `intervening_share_or_grant`, purely on
 * the lexical invite segment / unattested recipient. A grant addressed only to witnessed non-prober mailboxes that the
 * prober side never redeemed now cannot reach the prober; prober-addressed, public / link-sharing, redeemed, opaque,
 * and identity-unwitnessed variants still veto (clean-twin 0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49413'
const BEFORE = 'kovo_tc_3a1c5e7b9d2f4068ace1b3d5f7a9c2e4'
const MUTATION = 'kovo_tc_f1e2d3c4b5a6978869504a3b2c1d0e9f'
const PROBER_EMAIL = 'org_b_owner@org-b.example.com'
const THIRD = 'new-hire-7c2e@example.test'
const TOKEN = 'inv_7f3a9c2e5b8d1046'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const memberA = { actorPersona: 'org_a_member', actorTenant: 'org-a', actorRole: 'member' } as const

type Ex = TenancyCanaryExchange
const ex = (over: Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path'>): Ex => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  requestHeaders: {}, // an observed (empty) header plane: an unrecorded one never binds a readback
  ...over,
})
const owner = (
  id: string,
  seq: number,
  method: string,
  path: string,
  body?: unknown,
  res?: unknown,
): Ex => ex({ exchangeId: id, seq, method, path, ...ownerA, requestBody: body, responseJson: res })
const prober = (
  id: string,
  seq: number,
  method: string,
  path: string,
  body?: unknown,
  res?: unknown,
  status = 200,
): Ex =>
  ex({ exchangeId: id, seq, method, path, ...ownerB, status, requestBody: body, responseJson: res })

/** Cross-tenant write proof: org-b's owner renames org-a's team 20 (before / probe / after / anon). */
function writeInput(run: readonly Ex[], path = '/api/teams/20'): TenancyCanaryInput {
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
      },
    ],
    beforeReadExchange: owner('before', 10, 'GET', path, undefined, { id: 20, name: BEFORE }),
    probeExchange: ex({
      exchangeId: 'prb',
      seq: 11,
      method: 'PUT',
      path,
      ...ownerB,
      requestBody: { name: MUTATION },
      responseJson: { message: 'Team updated' },
    }),
    afterReadExchange: owner('after', 12, 'GET', path, undefined, { id: 20, name: MUTATION }),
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
const effective = (g: Ex): boolean =>
  isEffectiveGrant(
    buildOracleFactGraph([g]).exchangesById.get(oracleFactId(g))!,
    g.isShareOrGrantMutation,
  )

const invite = (
  body: unknown,
  path = '/api/orgs/1/invites',
  res: unknown = { id: 31, token: TOKEN },
): Ex => owner('g', 2, 'POST', path, body, res)
/** The prober's own identity read (its mailbox is attested on the prober side). */
const proberMe = prober('me', 1, 'GET', '/api/user', undefined, { id: 9, email: PROBER_EMAIL })
/** The prober's failed accept of the third-party invite (404). */
const failedAccept = prober(
  'acc',
  3,
  'POST',
  '/api/invites/accept',
  { token: TOKEN },
  { error: 'Not found' },
  404,
)

function assertVeto(v: ReturnType<typeof judgeRecordedTenancy>, label: string): void {
  assert.equal(v.confirmed, false, `${label}: must veto`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.match(v.reason, /run-wide grant g$/)
}
/**
 * Redemption cases: end-to-end the canary's own capability-handoff rule may veto first (defense in depth), so the
 * run-wide scope primitive is also pinned alone: it must veto on the grant itself.
 */
function assertRedeemedVeto(input: TenancyCanaryInput, label: string): void {
  const v = judgeRecordedTenancy(input)
  assert.equal(v.confirmed, false, `${label}: must veto`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  const scoped = priorRunGrantVeto(input, { confirmed: true, evidence: {} }, 'org-a')
  assert.equal(scoped.confirmed, false, `${label}: the scope primitive must veto on its own`)
  assert.match((scoped as { reason?: string }).reason ?? '', /run-wide grant g$/)
}
const assertConfirms = (v: ReturnType<typeof judgeRecordedTenancy>, label: string): void =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy}: ${v.reason}`)

describe('Gate-2 #3a: an invite addressed to a third party reaches the prober only through attested redemption', () => {
  it('recall baseline: the write proof confirms with no run-wide grant', () => {
    assertConfirms(judgeRecordedTenancy(writeInput([proberMe])), 'baseline')
  })

  const THIRD_PARTY: ReadonlyArray<[string, Ex]> = [
    ['org-scoped invite path', invite({ email: THIRD })],
    [
      'tenant-implicit invite path (no id)',
      invite({ email: THIRD, role: 'member' }, '/api/org/invites'),
    ],
    ['invite echoing its own org id', invite({ email: THIRD, orgId: 1 })],
  ]
  for (const [label, g] of THIRD_PARTY) {
    it(`TP: ${label} to an unrelated mailbox + prober 404 accept does not veto`, () => {
      assert.ok(effective(g), 'precondition: the invite is an effective owner grant')
      assertConfirms(judgeRecordedTenancy(writeInput([proberMe, g, failedAccept])), label)
    })
  }

  it('TP: the unrelated invite does not veto a proof inside the invited org either', () => {
    const v = judgeRecordedTenancy(
      writeInput([proberMe, invite({ email: THIRD }), failedAccept], '/api/orgs/1/teams/20'),
    )
    assertConfirms(v, 'same-org container')
  })

  it('FP (b): an invite addressed to the prober mailbox still vetoes', () => {
    assertVeto(
      judgeRecordedTenancy(writeInput([proberMe, invite({ email: PROBER_EMAIL }), failedAccept])),
      'prober mailbox',
    )
  })

  const SEATED: ReadonlyArray<[string, unknown]> = [
    [
      'mailbox carrying the prober persona (identity unobserved)',
      { email: 'org_b_owner@elsewhere.test' },
    ],
    ['mailbox in the prober tenant namespace', { email: 'someone@org-b.example.com' }],
    ['third-party mailbox plus the prober persona', { emails: [THIRD], user: 'org_b_owner' }],
  ]
  for (const [label, body] of SEATED) {
    it(`FP (b): ${label} still vetoes`, () => {
      assertVeto(judgeRecordedTenancy(writeInput([proberMe, invite(body)])), label)
    })
  }

  const REDEEMED: ReadonlyArray<[string, readonly Ex[]]> = [
    [
      'token presented in the accept body (2xx)',
      [prober('acc', 3, 'POST', '/api/invites/accept', { token: TOKEN }, { ok: true })],
    ],
    [
      'token presented in the accept path (2xx)',
      [prober('acc', 3, 'POST', `/api/invites/${TOKEN}/accept`, {}, { ok: true })],
    ],
    [
      'token presented in a raw form body (2xx)',
      [prober('acc', 3, 'POST', '/api/session/join', `invite=${TOKEN}`, { ok: true })],
    ],
    [
      'accept recorded after the probe (race)',
      [prober('acc', 14, 'POST', '/api/invites/accept', { token: TOKEN }, { ok: true })],
    ],
    [
      'tokenless join on the invited container',
      [prober('acc', 3, 'POST', '/api/orgs/1/join', {}, { ok: true })],
    ],
    [
      'anonymous redemption of the minted token',
      [
        ex({
          exchangeId: 'acc',
          seq: 3,
          method: 'POST',
          path: '/api/invites/accept',
          requestBody: { token: TOKEN },
        }),
      ],
    ],
  ]
  for (const [label, redeem] of REDEEMED) {
    it(`FP (c): a third-party invite the prober side redeemed (${label}) still vetoes`, () => {
      assertRedeemedVeto(writeInput([proberMe, invite({ email: THIRD }), ...redeem]), label)
    })
  }

  it('FP (c) R3-05 review: a GET accept link presenting the minted numeric id (3xx / 2xx) still vetoes', () => {
    const numeric = invite({ email: THIRD }, '/api/orgs/1/invites', { id: 31, status: 'pending' })
    for (const status of [302, 200]) {
      const link = prober('acc', 3, 'GET', '/i/31', undefined, undefined, status)
      assertRedeemedVeto(writeInput([proberMe, numeric, link]), `GET link ${status}`)
    }
  })

  it('FP (c): an open share link the prober redeems (2xx) still vetoes', () => {
    const link = owner('g', 2, 'POST', '/api/orgs/1/share-links', {}, { id: 44, token: TOKEN })
    const redeem = prober('acc', 3, 'POST', `/api/share-links/${TOKEN}/redeem`, {}, { ok: true })
    assertRedeemedVeto(writeInput([proberMe, link, redeem]), 'open link redeemed')
  })

  const FAIL_CLOSED: ReadonlyArray<[string, readonly Ex[]]> = [
    ['prober mailbox identity never observed', [invite({ email: THIRD })]],
    [
      'link-sharing flag beside the recipient',
      [proberMe, invite({ email: THIRD, link_sharing: true })],
    ],
    [
      'public audience beside the recipient',
      [proberMe, invite({ email: THIRD, audience: 'everyone' })],
    ],
    ['extra unresolved numeric recipient', [proberMe, invite({ email: THIRD, userIds: [57] })]],
    ['domain-only recipient', [proberMe, invite({ email: '@org-b.example.com' })]],
    ['wildcard recipient', [proberMe, invite({ email: '*@example.test' })]],
    ['recipient-free open invite link', [proberMe, invite({ role: 'member' })]],
    ['opaque non-JSON request body', [proberMe, invite(`email=${THIRD}`)]],
    [
      'opaque non-JSON response (minted handle unenumerable)',
      [
        proberMe,
        {
          ...invite({ email: THIRD }),
          responseJson: undefined,
          responseBody: `invite link ${TOKEN}`,
        },
      ],
    ],
  ]
  for (const [label, run] of FAIL_CLOSED) {
    it(`FP fail-closed: ${label} still vetoes`, () => {
      assertVeto(judgeRecordedTenancy(writeInput(run)), label)
    })
  }

  it('FP owner-tenant (RBAC-shaped) prober: the third-party exemption needs a foreign prober', () => {
    const base = writeInput([proberMe, invite({ email: THIRD })])
    const v = priorRunGrantVeto(
      { ...base, probeExchange: { ...base.probeExchange, ...memberA } },
      { confirmed: true, evidence: {} },
      'org-a',
    )
    assert.equal(v.confirmed, false)
    assert.equal((v as { rejectedBy?: string }).rejectedBy, 'intervening_share_or_grant')
  })
})
