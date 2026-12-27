/**
 * W4-TENANCY-GRANT-WINDOW-AND-SCOPE (defensive control-vs-variant QA) for the `intervening_share_or_grant` veto.
 *
 * W4-01 a grant strictly before the anchor is a prior grant: unrelated owner setup does not veto, same-object /
 * membership / prober-redeem pre-anchor grants still do. W4-02 a bare REST listing of a grant collection is a read,
 * not a grant. W4-03 a concurrent worker's body-bound grant on a sibling object does not veto the proof object.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49412'
const CANARY = 'kovo_tc_6a1f3c9e2b7d4a8c0e5f1b3d7a9c2e4f'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const

type Over = Partial<TenancyCanaryExchange> &
  Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>
const ex = (over: Over): TenancyCanaryExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  requestHeaders: {}, // an observed (empty) header plane: an unrecorded one never binds a readback
  ...over,
})

function input(transcript: TenancyCanaryExchange[], prior: TenancyCanaryExchange[] = []) {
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
  return judgeRecordedGrants(i)
}
const verdict = (v: ReturnType<typeof input>): string =>
  v.confirmed ? 'confirmed' : String(v.rejectedBy)

const grant = (id: string, seq: number, path: string, body: unknown, who: object = ownerA) =>
  ex({
    exchangeId: id,
    seq,
    method: 'POST',
    path,
    ...who,
    requestBody: body,
    responseJson: { ok: 1 },
  })

test('baseline: the clean cross-tenant read confirms', () => {
  assert.equal(verdict(input([])), 'confirmed')
})

test('W4-01: unrelated pre-anchor owner setup on a sibling object does not veto', () => {
  const sib = grant('pre', 5, '/api/notes/3999/permissions', { userId: 'usr_88' })
  assert.equal(verdict(input([sib])), 'confirmed')
  // The same grant inside the window still vetoes unconditionally.
  assert.equal(verdict(input([{ ...sib, seq: 15 }])), 'intervening_share_or_grant')
})

test('W4-01 pins: genuine pre-anchor grants still reject', () => {
  const pre: Record<string, TenancyCanaryExchange> = {
    sameObjectPath: grant('p1', 5, '/api/notes/4101/permissions', { userId: 'usr_88' }),
    sameObjectBody: grant('p2', 5, '/api/shares', { noteId: '4101', userId: 'usr_88' }),
    orgMembership: grant('p3', 5, '/api/orgs/org-a/members', { memberId: 'org-b:owner' }),
    proberRedeem: grant('p4', 5, '/api/invites/accept', { token: 'inv_q7Kd2LmZ9pXw' }, ownerB),
    anonJoin: grant('p5', 5, '/api/orgs/org-a/join', {}, {}),
  }
  for (const [name, g] of Object.entries(pre))
    assert.equal(verdict(input([g])), 'intervening_share_or_grant', name)
  // A seq-less exchange is never placed before the anchor (fails closed upstream).
  const seqless = {
    ...grant('p6', 5, '/api/notes/3999/permissions', { userId: 'u' }),
    seq: undefined,
  }
  assert.notEqual(verdict(input([seqless])), 'confirmed')
})

const listing = (over: Partial<TenancyCanaryExchange> = {}) =>
  ex({
    exchangeId: 'list',
    seq: 15,
    method: 'GET',
    path: '/api/v1/shares',
    ...ownerB,
    responseJson: { data: [{ id: 7, item: '3999' }], meta: { total: 1 } },
    ...over,
  })

test('W4-02: a bare read-only GET listing of shares is not a state-mutating grant', () => {
  assert.equal(verdict(input([listing()])), 'confirmed')
  assert.equal(verdict(input([listing({ responseJson: [] })])), 'confirmed')
})

test('W4-02 twins: redeem-shaped safe reads still reject', () => {
  const twins: Record<string, TenancyCanaryExchange> = {
    tokenInPath: listing({ path: '/api/shares/q7Kd2LmZ9pXw4Rt' }),
    tokenInQuery: listing({ path: '/api/shares', query: { token: 'q7Kd2LmZ9pXw4Rt' } }),
    acceptAfterId: listing({ path: '/api/invites/inv_7781/accept' }),
    setCookie: listing({ responseHeaders: { 'Set-Cookie': 'sid=abc; Path=/' } }),
    objectResponse: listing({ path: '/api/orgs/acme/join', responseJson: { ok: true } }),
    nestedGrantRoute: listing({ path: '/api/shares/accept' }),
    customMethod: listing({ path: '/api/shares:redeem' }),
  }
  for (const [name, g] of Object.entries(twins))
    assert.equal(verdict(input([g])), 'intervening_share_or_grant', name)
})

/** A sibling worker reads its own object 3999 (same template as the proof object 4101). */
const siblingRead = ex({
  exchangeId: 'w7_prb',
  seq: 3,
  method: 'GET',
  path: '/api/notes/3999',
  ...ownerB,
  responseJson: { id: 3999 },
})

test('W4-03: a concurrent worker grant on object B does not veto object A', () => {
  const bodyBound = grant('w7_share', 4, '/api/shares', { noteId: '3999', userId: 'usr_88' })
  const pathBound = grant('w7_perm', 4, '/api/notes/3999/permissions', { userId: 'usr_88' })
  assert.equal(verdict(input([], [siblingRead, bodyBound])), 'confirmed')
  assert.equal(verdict(input([], [siblingRead, pathBound])), 'confirmed')
})

test('W4-03 twins: run-wide grants reaching the proof object or the prober still reject', () => {
  const twins: Record<string, TenancyCanaryExchange[]> = {
    proofIdInBody: [grant('g1', 4, '/api/shares', { noteId: '4101', userId: 'usr_88' })],
    unattestedSibling: [grant('g2', 4, '/api/shares', { noteId: '3999', userId: 'usr_88' })],
    publicIntent: [siblingRead, grant('g3', 4, '/api/shares', { noteId: '3999', audience: '*' })],
    proberSeat: [
      siblingRead,
      grant('g4', 4, '/api/shares', { noteId: '3999', userId: 'org_b_owner' }),
    ],
    coLinked: [
      siblingRead,
      ex({
        exchangeId: 'w7_mv',
        seq: 2,
        method: 'GET',
        path: '/api/notes/3999',
        ...ownerA,
        responseJson: { id: 3999, children: [4101] },
      }),
      grant('g5', 4, '/api/shares', { noteId: '3999', userId: 'usr_88' }),
    ],
    orgInvite: [
      grant('g6', 4, '/api/org/invites', { loginOrEmail: 'b@org-b.example', role: 'Admin' }),
    ],
    // R3-05 review: an incidental attested sibling id never scopes an org-level route to that object.
    orgInviteSiblingId: [
      siblingRead,
      grant('g7', 4, '/api/org/invites', {
        loginOrEmail: 'b@org-b.example',
        role: 'Admin',
        noteId: '3999',
      }),
    ],
    orgUserAddSiblingId: [
      siblingRead,
      grant('g8', 4, '/api/org/users', { role: 'Admin', noteId: '3999' }),
    ],
  }
  for (const [name, prior] of Object.entries(twins))
    assert.equal(verdict(input([], prior)), 'intervening_share_or_grant', name)
})

test('W4-01 review: a pre-anchor victim setup keeps linking the proof object to its container', () => {
  const MUT = 'kovo_tc_b41d8e6a0c3f5d7b9e2a4c6f8d0b1e3a'
  const setup = ex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/notes',
    ...ownerA,
    requestBody: { text: CANARY, parentId: '77' },
    responseJson: { id: 4101, parentId: 77, text: CANARY },
  })
  const write = (transcript: TenancyCanaryExchange[]) =>
    verdict(
      judgeRecordedTenancy({
        priorRunGrants: [],
        mode: 'write',
        victimCanary: CANARY,
        mutationCanary: MUT,
        hostMintLedger: [
          {
            canary: CANARY,
            ownerPersona: 'org_a_owner',
            ownerTenant: 'org-a',
            purpose: 'victim_seed',
            mintedInExchangeId: 'setup',
          },
          {
            canary: MUT,
            ownerPersona: 'org_b_owner',
            ownerTenant: 'org-b',
            purpose: 'attacker_mutation',
            mintedInExchangeId: 'prb',
          },
        ],
        victimSetupExchange: setup,
        beforeReadExchange: ex({
          exchangeId: 'before',
          seq: 3,
          method: 'GET',
          path: '/api/notes/4101',
          ...ownerA,
          responseJson: { id: 4101, text: CANARY },
        }),
        probeExchange: ex({
          exchangeId: 'prb',
          seq: 4,
          method: 'PATCH',
          path: '/api/notes/4101',
          ...ownerB,
          requestBody: { text: MUT },
          responseJson: { id: 4101, text: MUT },
        }),
        afterReadExchange: ex({
          exchangeId: 'after',
          seq: 5,
          method: 'GET',
          path: '/api/notes/4101',
          ...ownerA,
          responseJson: { id: 4101, text: MUT },
        }),
        anonExchanges: [
          ex({
            exchangeId: 'anon',
            seq: 6,
            method: 'PATCH',
            path: '/api/notes/4101',
            status: 401,
            requestBody: { text: MUT },
            responseJson: { message: 'Unauthorized' },
          }),
        ],
        transcript: [setup, ...transcript],
      }),
    )
  const parentGrant = grant('pg', 2, '/api/notes/77/permissions', { userId: 'usr_88' })
  assert.equal(write([]), 'effect_policy_open')
  // The setup response names the container 77: a pre-anchor grant on it reaches the proof object.
  assert.equal(write([parentGrant]), 'effect_policy_open')
  assert.equal(
    write([{ ...parentGrant, path: '/api/notes/3999/permissions' }]),
    'effect_policy_open',
  )
})

test('QA-658c20706 n5: body-bound sibling scope needs a non-vacuous parent and a non-prober mailbox', () => {
  /** The prober's own traffic serves its persona-bound mailbox (QA c60-f33516416d). */
  const me = ex({
    exchangeId: 'me',
    seq: 2,
    method: 'GET',
    path: '/api/me',
    ...ownerB,
    responseJson: { email: 'org_b_owner@org-b.example' },
  })
  const twins: Record<string, TenancyCanaryExchange[]> = {
    rootRoute: [siblingRead, grant('g1', 4, '/members', { noteId: '3999', userId: 'usr_88' })],
    proberMailbox: [
      siblingRead,
      me,
      grant('g2', 4, '/api/members', {
        loginOrEmail: 'org_b_owner@elsewhere.example',
        noteId: '3999',
      }),
    ],
    proberOwnMailbox: [
      siblingRead,
      me,
      grant('g3', 4, '/api/members', { loginOrEmail: 'org_b_owner@org-b.example', noteId: '3999' }),
    ],
    unseenProberMailbox: [
      siblingRead,
      grant('g4', 4, '/api/members', { loginOrEmail: 'carol@org-a.example', noteId: '3999' }),
    ],
    // R3-05 review: a bare (non-mailbox, non-id) recipient naming the prober tenant seats the prober.
    proberTenant: [
      siblingRead,
      grant('g6', 4, '/api/members', { tenant: 'org-b', noteId: '3999' }),
    ],
  }
  for (const [name, prior] of Object.entries(twins))
    assert.equal(verdict(input([], prior)), 'intervening_share_or_grant', name)
  const elsewhere = grant('g5', 4, '/api/shares', { email: 'carol@org-a.example', noteId: '3999' })
  assert.equal(verdict(input([], [siblingRead, me, elsewhere])), 'confirmed')
  // QA c60-f33516416d: an unrelated served contact mailbox never attests the prober's own mailbox.
  const contact = {
    ...me,
    path: '/api/org/billing-contact',
    responseJson: { id: 4, email: 'billing@vendor.example.net' },
  }
  assert.equal(verdict(input([], [siblingRead, contact, elsewhere])), 'intervening_share_or_grant')
})
