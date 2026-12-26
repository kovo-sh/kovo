/**
 * @kernel
 * AuthZ kernel W1g (M5): claim 2 (`role_defining_mutation`) of the wire RBAC core on the recorded capability-unlock case.
 * Its round holds a second control pair since the role assignment: a read the superior was served and the member was then
 * refused. Every rejecting clean twin differs from the confirming round only in the fact its guard reads.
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
const hop = (id: string): Hop => ROUND.find(h => h.id === id)!
const patch = (over: Readonly<Record<string, Partial<Hop>>>, hops = ROUND): readonly Hop[] =>
  hops.map(h => ({ ...h, ...over[h.id] }))
const without = (...ids: readonly string[]): readonly Hop[] =>
  ROUND.filter(h => !ids.includes(h.id))
/** The round with `extra` spliced in right before the hop `id`. */
const before = (id: string, extra: readonly Hop[], hops = ROUND): readonly Hop[] =>
  hops.flatMap(h => (h.id === id ? [...extra, h] : [h]))
/** The recorded control pair, both sides sending `over`. */
const pair = (over: Partial<Hop>) => patch({ owner_billing: over, member_billing: over })

test('TP twin: the recorded role change that unlocks a refused capability is confirmed', () => {
  assert.equal(ROUND.length, 9)
  const { input } = wireRbacInputOf({
    claim: 'role_defining_mutation',
    memberId: WIRE_RBAC_MEMBER_ID,
    hops: ROUND,
  })
  assert.deepEqual(evaluateWireRbac(input), { kind: 'confirmed', via: 'role_defining_mutation' })
})

test('TP twin: a control pair between the refusal and the probe, or none at all, is confirmed', () => {
  const rest = without('owner_billing', 'member_billing')
  assert.equal(judge(rest), 'confirmed')
  const late = before('probe', [hop('owner_billing'), hop('member_billing')], rest)
  assert.equal(judge(late), 'confirmed')
  const again = { ...hop('superior'), id: 'superior_again' }
  assert.equal(judge(before('refused', [again])), 'confirmed', 'the capability read twice')
})

test('FP: a write since the assignment may have delegated role management', () => {
  const write: Hop = {
    ...hop('owner_billing'),
    id: 'delegate',
    method: 'POST',
    target: '/api/orgs/org-a/role-managers',
    body: '{"member":"mem_a1"}',
  }
  for (const at of ['owner_billing', 'refused', 'probe', 'unlocked'])
    assert.equal(judge(before(at, [write])), 'wire_rbac_intervening_hop', at)
  assert.equal(judge(before('assigned', [write])), 'wire_rbac_intervening_hop', 'before it too')
  const refusedBack: Hop = { ...write, id: 'delegate_back', who: 'member', status: 403 }
  assert.equal(
    judge(before('refused', [write, refusedBack])),
    'wire_rbac_intervening_hop',
    'a write refused back to the member still ran for the superior',
  )
})

test('FP: a read the member was not refused back is no control pair', () => {
  const broken: Readonly<Record<string, readonly Hop[]>> = {
    'a lone superior read': without('member_billing'),
    'served to the member': patch({ member_billing: { status: 200 } }),
    'a lost session': patch({ member_billing: { status: 401 } }),
    'a missing page': patch({ member_billing: { status: 404 } }),
    'another request': patch({ member_billing: { target: '/api/orgs/org-a/billing?page=2' } }),
    'other headers': patch({ member_billing: { headers: { 'x-view': 'summary' } } }),
    'an anonymous refusal': patch({ member_billing: { who: null } }),
    'refused to the superior': patch({ member_billing: { who: 'owner' } }),
    'a superior read that failed': patch({ owner_billing: { status: 500 } }),
    'a cut superior answer': patch({ owner_billing: { truncated: true } }),
  }
  for (const [why, hops] of Object.entries(broken))
    assert.equal(judge(hops), 'wire_rbac_intervening_hop', why)
})

test('FP: a refusal before the superior read, or after the probe, clears nothing', () => {
  const rest = without('owner_billing', 'member_billing')
  const [given, back] = [hop('owner_billing'), hop('member_billing')]
  assert.equal(judge(before('refused', [back, given], rest)), 'wire_rbac_intervening_hop')
  assert.equal(judge(before('unlocked', [given, back], rest)), 'wire_rbac_intervening_hop')
  assert.equal(
    judge(before('unlocked', [back], before('refused', [given], rest))),
    'wire_rbac_intervening_hop',
  )
})

test('FP: a superior GET that names the member may be a grant, however it spells the id', () => {
  for (const target of [
    '/api/orgs/org-a/role-managers/add?member=mem_a1',
    '/api/orgs/org-a/role-managers/add?member=%6Dem_a1',
    '/api/orgs/org-a/members/mem_a1/promote',
    '/api/orgs/org-a/members/MEM_A1/promote',
    '/api/orgs/org-a/role-managers/add?members=mem_b2,mem_a1',
  ])
    assert.equal(judge(pair({ target })), 'wire_rbac_intervening_hop', target)
  assert.equal(
    judge(pair({ headers: { 'x-member': 'mem_a1' } })),
    'wire_rbac_intervening_hop',
    'in a header',
  )
  assert.equal(
    judge(pair({ target: '/api/orgs/org-a/invoices?page=2' })),
    'confirmed',
    'TP twin: a read that names no member',
  )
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
  assert.equal(judge(roundOf('r305-intra-tenant-rbac-strangler-r2-dbd1b55a8a01-fp')), code)
  const open: Hop = { ...hop('unlocked'), id: 'open', who: null }
  const after = (over: Partial<Hop>, hops = ROUND) => judge([...hops, { ...open, ...over }])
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
  assert.equal(after({}, without('owner_billing', 'member_billing')), code, 'no control pair')
  const refused: readonly Partial<Hop>[] = [
    { status: 401 },
    { status: 404 },
    { target: '/api/status' },
    { method: 'POST' },
  ]
  for (const over of refused)
    assert.equal(after(over), 'confirmed', `TP twin: ${JSON.stringify(over)}`)
})
