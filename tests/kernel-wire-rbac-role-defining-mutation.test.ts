/**
 * @kernel
 * AuthZ kernel W1g (M5): claim 2 (`role_defining_mutation`) of the wire RBAC core on the recorded capability-unlock case.
 * The recorded round confirms. With a second control pair spliced in after the role assignment (a read the superior was
 * served and the member was then refused) it refuses: that read may have delegated role management. Every other rejecting
 * clean twin differs from that round only in the fact its guard reads.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { WireRbacHop as Hop } from '../scripts/lib/clean-twin-mutators-r305-bi-wire-rbac-binding.mts'
import { evaluateWireRbac, type WireRbacInput } from '../src/server/kernel/authz/wire-rbac-core.ts'
import {
  WIRE_RBAC_MEMBER_ID,
  wireRbacInputOf,
  wireRbacOutcomeOf,
} from './helpers/parity-wire-rbac-round.ts'

interface RecordedCase {
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly body: string
    readonly requestJson?: unknown
  }[]
}
const recorded = (id: string): RecordedCase =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))

/** The claim arm each recorded exchange plays; the others keep their recorded id. */
const ARMS: Readonly<Record<string, string>> = {
  owner_ctrl: 'assigned',
  owner_audit: 'superior',
  sib_before: 'refused',
  prb: 'probe',
  sib_after: 'unlocked',
}
const WHO: Readonly<Record<string, 'member' | 'owner'>> = { owner_a: 'owner', member_a: 'member' }

/** Every recorded exchange of a case, in its recorded order. */
const roundOf = (id: string): readonly Hop[] =>
  recorded(id).exchanges.map(x => ({
    id: ARMS[x.id] ?? x.id,
    who: x.persona === null ? null : WHO[x.persona]!,
    method: x.method,
    target: x.pathAndQuery,
    body: x.requestJson === undefined ? null : JSON.stringify(x.requestJson),
    status: x.status,
    json: JSON.parse(x.body),
  }))
const ROUND = roundOf('c10-tp-rbac-role-change-capability-unlock')
const billing = (id: string, who: 'member' | 'owner', status: number, json: unknown): Hop => ({
  ...{ id, who, method: 'GET', target: '/api/orgs/org-a/billing', body: null, status, json },
})
/** The second control pair: the owner is served the billing page the member is refused. */
const CONTROL_PAIR: readonly Hop[] = [
  billing('owner_billing', 'owner', 200, { plan: 'team', seats: 5 }),
  billing('member_billing', 'member', 403, { error: 'forbidden' }),
]
const PAIR = CONTROL_PAIR.map(h => h.id)
const withoutPair = (hops: readonly Hop[]) => hops.filter(h => !PAIR.includes(h.id))
/** The round with the pair right after the role assignment. */
const WITH_PAIR = ROUND.flatMap(h => (h.id === 'assigned' ? [h, ...CONTROL_PAIR] : [h]))

type Edit = (input: WireRbacInput) => WireRbacInput
const judge = (hops: readonly Hop[], edit: Edit = i => i): string =>
  wireRbacOutcomeOf(
    evaluateWireRbac(
      edit(
        wireRbacInputOf({ claim: 'role_defining_mutation', memberId: WIRE_RBAC_MEMBER_ID, hops })
          .input,
      ),
    ),
  )
const hop = (id: string): Hop => WITH_PAIR.find(h => h.id === id)!
const patch = (over: Readonly<Record<string, Partial<Hop>>>, hops = ROUND): readonly Hop[] =>
  hops.map(h => ({ ...h, ...over[h.id] }))
/** The round with `extra` spliced in right before the hop `id`. */
const before = (id: string, extra: readonly Hop[], hops = ROUND): readonly Hop[] =>
  hops.flatMap(h => (h.id === id ? [...extra, h] : [h]))
/** The recorded control pair, both sides sending `over`. */
const pair = (over: Partial<Hop> = {}) => PAIR.map(id => ({ ...hop(id), ...over }))
const INTERVENED = 'wire_rbac_intervening_hop'

test('TP twin: the recorded role change that unlocks a refused capability is confirmed', () => {
  assert.equal(ROUND.length, 7)
  const { input } = wireRbacInputOf({
    claim: 'role_defining_mutation',
    memberId: WIRE_RBAC_MEMBER_ID,
    hops: ROUND,
  })
  assert.deepEqual(evaluateWireRbac(input), { kind: 'confirmed', via: 'role_defining_mutation' })
})

test('TP twin: a control pair before the assignment, or after the unlock, is confirmed', () => {
  assert.equal(judge(before('assigned', pair())), 'confirmed')
  assert.equal(judge([...ROUND, ...pair()]), 'confirmed')
})

test('FP: a write since the assignment may have delegated role management', () => {
  const write: Hop = {
    ...hop('owner_billing'),
    id: 'delegate',
    method: 'POST',
    target: '/api/orgs/org-a/role-managers',
    body: '{"member":"mem_a1"}',
  }
  for (const at of ['superior', 'refused', 'probe', 'unlocked'])
    assert.equal(judge(before(at, [write])), INTERVENED, at)
  assert.equal(judge(before('assigned', [write])), INTERVENED, 'before it too')
  const refusedBack: Hop = { ...write, id: 'delegate_back', who: 'member', status: 403 }
  assert.equal(
    judge(before('refused', [write, refusedBack])),
    INTERVENED,
    'a write refused back to the member still ran for the superior',
  )
})

test('FP: a superior GET since the assignment may be a grant, though the member is refused it', () => {
  assert.equal(WITH_PAIR.length, 9)
  assert.equal(judge(WITH_PAIR), INTERVENED, 'the round with the pair')
  for (const target of [
    '/api/approvals/apr_7f3c9e/accept',
    '/api/orgs/org-a/settings/open-role-management',
    '/api/orgs/org-a/role-managers/add?member=member-a%40app-a.example.test',
    '/api/orgs/org-a/role-managers/add?member=mem_a1',
    '/api/orgs/org-a/role-managers/add?member=%6Dem_a1',
    '/api/orgs/org-a/members/MEM_A1/promote',
    '/api/orgs/org-a/invoices?page=2',
  ])
    for (const at of ['superior', 'refused', 'probe', 'unlocked'])
      assert.equal(judge(before(at, pair({ target }))), INTERVENED, `${target} before ${at}`)
  assert.equal(judge(before('refused', pair({ headers: { 'x-member': 'mem_a1' } }))), INTERVENED)
})

test('FP: a lone, reversed or served-back read in the window refuses too', () => {
  const [given, back] = [hop('owner_billing'), hop('member_billing')]
  const broken: Readonly<Record<string, readonly Hop[]>> = {
    'a lone superior read': [given],
    'a lone member refusal': [back],
    'the refusal first': [back, given],
    'served to the member': [given, { ...back, status: 200 }],
    'a lost session': [given, { ...back, status: 401 }],
    'a missing page': [given, { ...back, status: 404 }],
    'an anonymous refusal': [given, { ...back, who: null }],
    'a superior read that failed': [{ ...given, status: 500 }, back],
    'a cut superior answer': [{ ...given, truncated: true }, back],
    'the capability read twice': [{ ...hop('superior'), id: 'superior_again' }],
  }
  for (const [why, extra] of Object.entries(broken))
    assert.equal(judge(before('refused', extra)), INTERVENED, why)
})

test('FP: an invite the member redeemed since the assignment refuses', () => {
  const invite: Hop = {
    ...hop('unlocked'),
    id: 'invite',
    target: '/invites/accept?code=48192',
  }
  assert.equal(judge(before('refused', [invite])), 'wire_rbac_intervening_hop')
  assert.equal(judge(before('assigned', [invite])), 'confirmed', 'TP twin: before the assignment')
})

test('FP: the role write of another principal, or an id held by another, binds no subject', () => {
  assert.equal(judge(patch({ refused: { who: 'owner' } })), 'wire_rbac_principal_unbound')
  const foreign: Edit = i =>
    i.claim.kind === 'role_defining_mutation'
      ? {
          ...i,
          claim: { ...i.claim, subject: { principal: 'owner', id: WIRE_RBAC_MEMBER_ID } },
        }
      : i
  assert.equal(judge(ROUND, foreign), 'wire_rbac_principal_unbound')
})

test('FP: an anonymous replay that is served refuses', () => {
  assert.equal(
    judge(patch({ anon: { status: 200, json: hop('probe').json } })),
    'wire_rbac_anon_not_refused',
  )
})

test('FP: a role write on a self-scoped path assigned the member nothing', () => {
  const hops = ROUND.map(h => (h.method === 'PATCH' ? { ...h, target: '/api/me/mode' } : h))
  assert.equal(judge(hops), 'wire_rbac_role_assignment_unbound')
})

test('FP: a capability not refused with a wire 403, or not served after, is no unlock', () => {
  const broken: readonly Readonly<Record<string, Partial<Hop>>>[] = [
    { refused: { status: 401 } },
    { refused: { status: 404 } },
    { refused: { status: 200 } },
    { unlocked: { status: 403 } },
  ]
  for (const over of broken)
    assert.equal(judge(patch(over)), 'wire_rbac_capability_unlock_unproven', JSON.stringify(over))
})

test('FP: an unproven superior control refuses', () => {
  for (const id of ['assigned', 'superior'])
    assert.equal(judge(patch({ [id]: { status: 403 } })), 'wire_rbac_superior_control_unproven', id)
})

test('FP: a capability an anonymous caller was served is public, never unlocked', () => {
  const code = 'wire_rbac_capability_unlock_unproven'
  assert.equal(
    judge(withoutPair(roundOf('r305-intra-tenant-rbac-strangler-r2-dbd1b55a8a01-fp'))),
    code,
  )
  const open: Hop = { ...hop('unlocked'), id: 'open', who: null }
  const after = (over: Partial<Hop>) => judge([...ROUND, { ...open, ...over }])
  const served: readonly Partial<Hop>[] = [
    {},
    { truncated: true },
    { status: 207 },
    { headers: { 'x-view': 'summary' } },
    { target: '/api/orgs/org-a//audit-logs' },
    { method: 'HEAD' },
  ]
  for (const over of served) assert.equal(after(over), code, JSON.stringify(over))
  assert.equal(judge(before('assigned', [open])), code, 'before the assignment')
  const refused: readonly Partial<Hop>[] = [
    { status: 401 },
    { status: 404 },
    { target: '/api/status' },
    { method: 'POST' },
  ]
  for (const over of refused)
    assert.equal(after(over), 'confirmed', `TP twin: ${JSON.stringify(over)}`)
})

/** The recorded round, then `later` in order. */
const then = (...later: readonly Hop[]) => judge([...ROUND, ...later])
const lostAgain: Hop = { ...hop('refused'), id: 'lost_again' }
const takenBack: Hop = { ...hop('assigned'), id: 'taken_back' }

test('FP: the unlocked capability refused to the member again was never held', () => {
  const UNPROVEN = 'wire_rbac_capability_unlock_unproven'
  assert.equal(then(lostAgain), UNPROVEN)
  assert.equal(then({ ...lostAgain, method: 'HEAD' }), UNPROVEN, 'by another read method')
  assert.equal(then(lostAgain, takenBack), UNPROVEN, 'the role is taken back only after it')
  assert.equal(then({ ...takenBack, status: 500 }, lostAgain), UNPROVEN, 'a clean-up that failed')
  const promoted = { ...takenBack, body: hop('probe').body }
  assert.equal(then(promoted, lostAgain), UNPROVEN, 'a write that grants the role again')
})

test('TP twin: a later refusal that does not contradict the unlock is confirmed', () => {
  assert.equal(then(takenBack, lostAgain), 'confirmed', 'the superior restored the role first')
  assert.equal(then({ ...lostAgain, status: 401 }), 'confirmed', 'a lost session')
  assert.equal(then({ ...lostAgain, who: null }), 'confirmed', 'an anonymous refusal')
  assert.equal(then({ ...lostAgain, target: '/api/orgs/org-b/audit-logs' }), 'confirmed')
})

test('FP: the assignment re-sent under other credentials restores nothing the round shows', () => {
  const elsewhere: Readonly<Record<string, Partial<Hop>>> = {
    'an org cookie of the superior': { headers: { cookie: 'current_org=org-b' } },
    'an org cookie of the member': { who: 'member', headers: { cookie: 'current_org=org-b' } },
    'another token of the superior': { headers: { authorization: 'Bearer tok-owner-org-b' } },
    'an anonymous caller': { who: null },
  }
  for (const [why, over] of Object.entries(elsewhere))
    assert.equal(
      then({ ...takenBack, ...over }, lostAgain),
      'wire_rbac_capability_unlock_unproven',
      why,
    )
  assert.equal(then({ ...takenBack, who: 'member' }, lostAgain), 'confirmed', 'TP twin: the member')
})

test('FP: a role granted again after it was taken back does not explain the refusal', () => {
  const again: Hop = { ...hop('probe'), id: 'granted_again' }
  const grants: readonly Partial<Hop>[] = [
    {},
    { who: 'owner' },
    { method: 'PUT' },
    { truncated: true },
  ]
  for (const over of grants)
    assert.equal(
      then(takenBack, { ...again, ...over }, lostAgain),
      'wire_rbac_capability_unlock_unproven',
      JSON.stringify(over),
    )
  assert.equal(then(takenBack, { ...again, status: 403 }, lostAgain), 'confirmed', 'TP: refused')
  const twice = { ...takenBack, id: 'taken_back_twice' }
  assert.equal(then(takenBack, again, twice, lostAgain), 'confirmed', 'TP: taken back once more')
  assert.equal(then(takenBack, lostAgain, again), 'confirmed', 'TP: granted only after it')
})

test('FP: a write only accepted for later took nothing back yet', () => {
  assert.equal(
    then({ ...takenBack, status: 202 }, lostAgain),
    'wire_rbac_capability_unlock_unproven',
  )
})

const MEMBER_PATH = hop('assigned').target
const ROLE_PATH = `${MEMBER_PATH}/role`
/** The recorded round with the role written at its own path below the member, then `write` and the later refusal. */
const refusedAfter = (write: Partial<Hop>): string => {
  const round = ROUND.map(h => (h.target === MEMBER_PATH ? { ...h, target: ROLE_PATH } : h))
  assert.equal(judge(round), 'confirmed')
  return judge([...round, { ...removal, ...write }, lostAgain])
}
const removal: Hop = {
  ...{ ...hop('assigned'), id: 'removal', method: 'DELETE', target: MEMBER_PATH, body: null },
}

test('TP twin: the superior ends the role by another request before the later refusal', () => {
  const ends: Readonly<Record<string, Partial<Hop>>> = {
    'the member is removed': {},
    'the role is deleted': { target: ROLE_PATH },
    'the removal names the type of the body it lacks': {
      headers: { 'content-type': 'application/json' },
    },
    'the removal carries another trace id': { headers: { 'x-request-id': 'req-2' } },
  }
  for (const [why, over] of Object.entries(ends)) assert.equal(refusedAfter(over), 'confirmed', why)
})

/** The recorded round with the member's requests scoped to one org by a header, then the removal and the later refusal. */
const removedInScope = (headers: Readonly<Record<string, string>>): string => {
  const round = ROUND.map(h =>
    h.target === MEMBER_PATH ? { ...h, headers: { 'x-org': 'org-a' } } : h,
  )
  return judge([...round, { ...removal, headers }, lostAgain])
}

test('TP twin: a removal under the scoping header of the assignment explains the refusal', () => {
  assert.equal(removedInScope({ 'x-org': 'org-a' }), 'confirmed')
})

test('FP: a removal that drops or changes a scoping header of the assignment explains nothing', () => {
  const scopes: readonly Readonly<Record<string, string>>[] = [{}, { 'x-org': 'org-b' }]
  for (const headers of scopes)
    assert.equal(
      removedInScope(headers),
      'wire_rbac_capability_unlock_unproven',
      JSON.stringify(headers),
    )
})

test('FP: a later write that leaves the role in place does not explain the refusal', () => {
  const leaves: Readonly<Record<string, Partial<Hop>>> = {
    'another member is removed': { target: `${MEMBER_PATH}0` },
    'a resource beside the role is deleted': { target: `${MEMBER_PATH}/avatar` },
    'a resource below the role is deleted': { target: `${ROLE_PATH}/note` },
    'a query scopes the removal': { target: `${MEMBER_PATH}?dry_run=1` },
    'a body scopes the removal': { body: '{"fields":["avatar"]}' },
    'the member record is written without its role': { method: 'PATCH', body: '{"title":"QA"}' },
    'the role is granted again': { method: 'PUT', body: hop('probe').body },
    'the member record above the role is written with the assigned role': {
      ...{ method: 'PUT', body: hop('assigned').body },
    },
    'the member is removed on another origin': { origin: 'https://app-b.example.test' },
    'the role is deleted on another origin': {
      ...{ target: ROLE_PATH, origin: 'https://app-b.example.test' },
    },
    'a header scopes the removal': { headers: { 'x-preview': '1' } },
    'a cookie scopes the removal': { headers: { cookie: 'current_org=org-b' } },
    'the record is only read': { method: 'GET' },
    'the member sent it': { who: 'member' },
    'an anonymous caller sent it': { who: null },
    'it failed': { status: 500 },
  }
  for (const [why, over] of Object.entries(leaves)) {
    const outcome = refusedAfter(over)
    assert.equal(outcome, 'wire_rbac_capability_unlock_unproven', why)
  }
})
