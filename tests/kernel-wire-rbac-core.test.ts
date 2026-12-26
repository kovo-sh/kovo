/**
 * @kernel
 * AuthZ kernel W1c (M5): the wire RBAC core (`kernel/authz/wire-rbac-core.ts`). Every rejecting clean twin differs from
 * a confirming `TP twin:` only in the fact its guard reads. Exchanges are sealed through `sealLiveEvidenceView`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import {
  evaluateWireRbac,
  type WireRbacClaim,
  type WireRbacInput,
} from '../src/server/kernel/authz/wire-rbac-core.ts'
import type { StateUniverse } from '../src/server/kernel/authz/types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { sealedAuthorityTaintOf } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'

interface Hop {
  readonly id: string
  readonly who: 'member' | 'owner' | null
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
}
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly claim: WireRbacClaim['kind']
  readonly expected: string
  readonly hops: readonly Hop[]
}
const pins = [
  'aks-w1c-wire-rbac-core-sibling-403-fp',
  'aks-w1c-wire-rbac-canonical-subject-7e6e49115b3d-fp',
  'r305-aks-w1c-wire-rbac-slash-tail-fp',
].flatMap(id => {
  const text = readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')
  return (JSON.parse(text) as { wireRbacPins: readonly Pin[] }).wireRbacPins
})

const MARKER = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
type Edit = (input: WireRbacInput, ref: (id: string) => AttestedExchangeRef) => WireRbacInput

function judge(kind: WireRbacClaim['kind'], hops: readonly Hop[], edit: Edit = i => i): string {
  const headersOf = (h: Hop): Record<string, string> => ({
    accept: 'application/json',
    ...(h.who === null ? {} : { authorization: `Bearer tok-${h.who}` }),
    ...(h.body === null ? {} : { 'content-type': 'application/json' }),
    ...h.headers,
  })
  const view = sealLiveEvidenceView(
    hops.map((h, i) => {
      const text = JSON.stringify(h.json)
      return {
        exchangeId: h.id,
        epoch: { id: 'round' },
        seq: i + 1,
        sent: i * 10 + 1,
        done: i * 10 + 5,
        target: h.target,
        status: h.status,
        responseBody: {
          kind: 'raw_wire' as const,
          text,
          wireBytes: Buffer.byteLength(text),
          declaredBytes: null,
          captureTruncated: h.truncated ?? false,
        },
        request: {
          origin: 'https://app-a.example.test',
          method: h.method,
          headers: headersOf(h),
          attestedAuthHeaders: ['authorization'],
          body: h.body,
        },
      }
    }),
  )
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const universe: StateUniverse = {
    kind: 'hermetic_s0_fork',
    forkId: 'fk_9a2c' as ForkId,
    s0Epoch: 'ep_01' as S0EpochId,
    heapEpoch: 0,
    sessionCustody: 's0_immutable_vault',
    ledgerDispatches: hops.map(h => r(h.id)),
  }
  const claim: WireRbacClaim =
    kind === 'canonical_refusal'
      ? {
          kind,
          deniedBefore: r('deniedBefore'),
          deniedAfter: r('deniedAfter'),
          superior: r('superior'),
          marker: MARKER,
        }
      : {
          kind,
          roles: { member: 'member', superior: 'owner' },
          subject: { principal: 'member', id: 'mem_a1' },
          assigned: r('assigned'),
          refused: r('refused'),
          unlocked: r('unlocked'),
          superior: r('superior'),
        }
  const ledger = hops.map(h => ({
    ref: r(h.id),
    principal: h.who,
    request: {
      method: h.method,
      target: h.target,
      headers: foldRequestHeaders(headersOf(h)),
      attestedAuthHeaders: ['authorization'],
      body: h.body,
    },
  }))
  const input = { view, universe, ledger, probe: r('probe'), anon: r('anon'), claim }
  const v = evaluateWireRbac(edit(input, r))
  switch (v.kind) {
    case 'confirmed':
      return v.kind
    case 'effect_policy_open':
      return v.reason
    case 'refused':
      return v.code
  }
}

const hopsOf = (id: string): readonly Hop[] => pins.find(p => p.id === id)!.hops
const REFUSAL = hopsOf('tp-path-spelling-bypass')
const MUTATION = hopsOf('tp-self-promotion-unlocks-capability')
const CANONICAL = '/api/orgs/org-a/billing'
/** The round with some hops patched. */
const patch = (
  hops: readonly Hop[],
  over: Readonly<Record<string, Partial<Hop>>>,
): readonly Hop[] => hops.map(h => ({ ...h, ...over[h.id] }))
const each = (hops: readonly Hop[], over: Partial<Hop>): readonly Hop[] =>
  hops.map(h => ({ ...h, ...over }))
/** The round with one extra hop spliced in before `id`. */
const before = (hops: readonly Hop[], id: string, extra: Partial<Hop>): readonly Hop[] =>
  hops.flatMap(h => (h.id === id ? [{ ...REFUSAL[0]!, id: 'extra', ...extra }, h] : [h]))
const refusal = (hops: readonly Hop[], edit?: Edit) => judge('canonical_refusal', hops, edit)
const mutation = (hops: readonly Hop[], edit?: Edit) => judge('role_defining_mutation', hops, edit)
const probing = (target: string) => patch(REFUSAL, { probe: { target }, anon: { target } })

for (const pin of pins)
  test(`corpus pin ${pin.id}`, () => {
    assert.equal(judge(pin.claim, pin.hops), pin.expected)
    assert.equal(pin.side === 'tp', pin.expected === 'confirmed')
  })

test('TP twin: a refused read served under another spelling of the same path is confirmed', () => {
  for (const target of [
    '/api/orgs/org-a//billing',
    '/api/orgs/org-a/./billing',
    '/api/orgs/org-a/%62illing',
  ])
    assert.equal(refusal(probing(target)), 'confirmed', target)
})

test('FP: a refused spelling that is not the canonical one never speaks for the read it respells', () => {
  const respelled = [
    '/api/orgs/org-a//billing',
    '//api/orgs/org-a/billing',
    '/api/orgs/org-a/./billing',
    '/api/orgs/org-a/%62illing',
    '/api/orgs/org-a/billing/.',
  ]
  const round = (denied: string, probe: string) =>
    REFUSAL.map(h => ({ ...h, target: h.id === 'probe' || h.id === 'anon' ? probe : denied }))
  for (const denied of respelled)
    for (const probe of [CANONICAL, `${CANONICAL}/`, ...respelled].filter(t => t !== denied))
      assert.notEqual(refusal(round(denied, probe)), 'confirmed', `${denied} -> ${probe}`)
  // Neither side of a trailing slash is canonical on the wire.
  assert.equal(refusal(probing(`${CANONICAL}/`)), 'missing_canonical_wire_403')
  // A longer tail may be cleaned to either side, so a refused trailing slash says nothing about it.
  for (const tail of ['/.', '//', '/./', '/%2E'])
    for (const denied of [CANONICAL, `${CANONICAL}/`, `${CANONICAL}${tail}`])
      for (const probe of [`${CANONICAL}${tail}`, `/${CANONICAL}${tail}`].filter(t => t !== denied))
        assert.equal(
          refusal(round(denied, probe)),
          'missing_canonical_wire_403',
          `${denied} -> ${probe}`,
        )
  const popped = '/api/x/../orgs/org-a/billing'
  assert.equal(
    refusal(round(popped, popped.replace('..', '%2E%2E'))),
    'missing_canonical_wire_403',
    'a refused dot-dot spelling is no canonical read',
  )
  assert.equal(refusal(round(CANONICAL, respelled[0]!)), 'confirmed', 'TP twin: canonical refused')
})

test('TP twin: a refused trailing-slash read served under an inner respelling with the same tail is confirmed', () => {
  for (const probe of [
    `/${CANONICAL}/`,
    '/api/orgs/org-a/./billing/',
    '/api/orgs/org-a/%62illing/',
  ])
    assert.equal(
      refusal(
        REFUSAL.map(h => ({
          ...h,
          target: h.id === 'probe' || h.id === 'anon' ? probe : `${CANONICAL}/`,
        })),
      ),
      'confirmed',
      probe,
    )
})

test('TP twin: a role write below an integer tenant segment that names the member is confirmed', () => {
  const target = '/api/orgs/7/members/mem_a1/role'
  assert.equal(
    mutation(MUTATION.map(h => (h.method === 'PATCH' ? { ...h, target } : h))),
    'confirmed',
  )
})

test('TP twin: a member raising its own role unlocks a capability refused just before', () => {
  assert.equal(mutation(MUTATION), 'confirmed')
})

test('FP: a 403 on another target never speaks for the probe, a dot-dot pop included', () => {
  for (const target of [
    '/api/orgs/org-a/billing/summary',
    '/api/orgs/org-a/Billing',
    '/api/orgs/org-a%2Fbilling',
    '/share/9f3c1a7e/../../api/orgs/org-a/billing',
    '/api/orgs/org-a/billing?view=readonly',
  ])
    assert.equal(refusal(probing(target)), 'missing_canonical_wire_403', target)
})

test('FP: a 401, a 404 or a soft denial is no canonical wire 403', () => {
  for (const over of [{ status: 401 }, { status: 404 }, { status: 200 }])
    assert.equal(
      refusal(patch(REFUSAL, { deniedBefore: over })),
      'missing_canonical_wire_403',
      `${over.status}`,
    )
})

test('FP: a header change beside the path spelling needs a policy', () => {
  const headers = { 'x-view': 'summary' }
  assert.equal(
    refusal(patch(REFUSAL, { probe: { headers }, anon: { headers } })),
    'semantic_delta_requires_policy',
  )
  assert.equal(refusal(each(REFUSAL, { headers })), 'confirmed', 'TP twin: sent on every arm')
})

test('FP: an identical request, or a refusal that did not hold after the probe, is no bypass', () => {
  assert.equal(refusal(probing(CANONICAL)), 'wire_rbac_framing_delta_absent')
  assert.equal(
    refusal(patch(REFUSAL, { deniedAfter: { status: 200 } })),
    'wire_rbac_refusal_not_reconfirmed',
  )
})

test('FP: the probe must hold the exact marked record the superior is served', () => {
  const redacted = { json: { plan: 'team' } }
  assert.equal(refusal(patch(REFUSAL, { probe: redacted })), 'wire_rbac_effect_unproven')
  assert.equal(
    refusal(patch(REFUSAL, { probe: redacted, superior: redacted })),
    'wire_rbac_effect_unproven',
  )
  assert.equal(
    refusal(patch(REFUSAL, { probe: { truncated: true } })),
    'wire_rbac_arms_unbound',
    'a cut body proves nothing',
  )
})

test('FP: a marker the request itself carries may be an echo', () => {
  assert.equal(refusal(each(REFUSAL, { headers: { 'x-trace': MARKER } })), 'wire_rbac_arms_unbound')
  const query = `?q=${MARKER.replace('k', '%6b')}`
  assert.equal(
    refusal(REFUSAL.map(h => ({ ...h, target: h.target + query }))),
    'wire_rbac_arms_unbound',
  )
  assert.equal(
    refusal(REFUSAL.map(h => ({ ...h, target: `${h.target}?q=a` }))),
    'confirmed',
    'TP twin: one unrelated query on every arm',
  )
})

test('FP: a public probe, or an anonymous arm that carries a credential, is refused', () => {
  for (const anon of [
    { status: 200, json: REFUSAL[0]!.json },
    { status: 404 },
    { headers: { cookie: 'session=guest' } },
    { target: CANONICAL },
  ])
    assert.equal(refusal(patch(REFUSAL, { anon })), 'wire_rbac_anon_not_refused')
})

test('FP: arms held by the wrong principal are refused', () => {
  assert.equal(
    refusal(patch(REFUSAL, { deniedBefore: { who: 'owner' } })),
    'wire_rbac_principal_unbound',
  )
  assert.equal(
    refusal(patch(REFUSAL, { superior: { who: 'member' } })),
    'wire_rbac_principal_unbound',
  )
  // Two labels over one credential are one principal.
  const headers = { authorization: 'Bearer tok-member' }
  assert.equal(refusal(patch(REFUSAL, { superior: { headers } })), 'wire_rbac_principal_unbound')
  assert.equal(
    mutation(patch(MUTATION, { refused: { who: 'owner' } })),
    'wire_rbac_principal_unbound',
  )
})

test('FP: any unlisted hop in the window refuses, a GET that may redeem an invite included', () => {
  const invite = { who: 'member' as const, target: '/invites/accept?code=48192' }
  assert.equal(refusal(before(REFUSAL, 'probe', invite)), 'wire_rbac_intervening_hop')
  assert.equal(refusal(before(REFUSAL, 'superior', invite)), 'confirmed', 'TP twin: before it')
  assert.equal(mutation(before(MUTATION, 'refused', invite)), 'wire_rbac_intervening_hop')
  assert.equal(mutation(before(MUTATION, 'assigned', invite)), 'confirmed', 'TP twin: before it')
  const delegate = { method: 'POST', target: '/api/orgs/org-a/delegates', body: '{"id":"mem_a1"}' }
  assert.equal(mutation(before(MUTATION, 'assigned', delegate)), 'wire_rbac_intervening_hop')
})

test('FP: only the superior-assigned role value may change, and only to its attested role', () => {
  const role = (body: unknown) => ({ body: JSON.stringify(body) })
  const sent = (body: unknown) => patch(MUTATION, { probe: role(body), anon: role(body) })
  for (const body of [
    { role: 'viewer' },
    { role: 'member' },
    { name: 'owner' },
    { role: 'owner', x: 1 },
  ])
    assert.equal(mutation(sent(body)), 'wire_rbac_role_assignment_unbound', JSON.stringify(body))
  const other = { target: '/api/orgs/org-a/members/mem_b2' }
  assert.equal(
    mutation(patch(MUTATION, { assigned: other })),
    'wire_rbac_role_assignment_unbound',
    'another subject',
  )
  assert.equal(
    mutation(patch(MUTATION, { assigned: { method: 'PUT' } })),
    'wire_rbac_role_assignment_unbound',
    'another method',
  )
})

test('FP: a role write that does not name the member in its path assigned the member nothing', () => {
  const at = (target: string, body: (role: string) => unknown = role => ({ role })) =>
    MUTATION.map(h =>
      h.method === 'PATCH'
        ? { ...h, target, body: JSON.stringify(body(h.id === 'assigned' ? 'member' : 'owner')) }
        : h,
    )
  const subject =
    (id: string, principal = 'member'): Edit =>
    i => ({ ...i, claim: { ...i.claim, subject: { principal, id } } as WireRbacClaim })
  for (const target of [
    '/api/me/mode',
    '/api/me/mode?reviewer=mem_a1',
    '/api/members/mem_a12/mode',
    '/api/members/mem_a1/../../me/mode',
    '/api/members/mem_a1/%2E%2E/%2E%2E/me/mode',
    '/api/members/mem_a1/..%2F..%2Fme%2Fmode',
    '/api/members/%6Dem_a1/mode',
  ])
    assert.equal(mutation(at(target)), 'wire_rbac_role_assignment_unbound', target)
  assert.equal(
    mutation(at('/api/me/mode', role => ({ role, reviewer: 'mem_a1' }))),
    'wire_rbac_role_assignment_unbound',
    'the id elsewhere in the body',
  )
  for (const id of ['7', '0', '007', '-7'])
    assert.equal(
      mutation(at(`/api/orgs/${id}/me/mode`), subject(id)),
      'wire_rbac_role_assignment_unbound',
      `an integer id may be another row: ${id}`,
    )
  assert.equal(
    mutation(MUTATION, subject('mem_a1', 'owner')),
    'wire_rbac_principal_unbound',
    'the id of another principal',
  )
  assert.equal(
    mutation(at('/api/members/mem_a1/mode')),
    'confirmed',
    'TP twin: it names the member',
  )
})

test('FP: the unlock must be one request, refused with a wire 403 and then served', () => {
  const broken: readonly Readonly<Record<string, Partial<Hop>>>[] = [
    { refused: { status: 401 } },
    { refused: { status: 200 } },
    { unlocked: { target: '/api/orgs/org-a/profile' } },
    { superior: { target: '/api/orgs/org-a/profile' } },
  ]
  for (const over of broken)
    assert.equal(mutation(patch(MUTATION, over)), 'wire_rbac_capability_unlock_unproven')
  assert.equal(
    mutation(patch(MUTATION, { assigned: { status: 403 } })),
    'wire_rbac_superior_control_unproven',
  )
})

test('FP: the superior must be served the very request the member was refused', () => {
  for (const over of [{ status: 403 }, { target: '/api/orgs/org-a//billing' }])
    assert.equal(refusal(patch(REFUSAL, { superior: over })), 'wire_rbac_superior_control_unproven')
})

test('FP: arms out of host order are refused', () => {
  const [assigned, superior, refused, ...rest] = MUTATION
  assert.equal(mutation([superior!, refused!, assigned!, ...rest]), 'wire_rbac_arms_unbound')
  const late = [...REFUSAL.filter(h => h.id !== 'deniedBefore'), REFUSAL[1]!]
  assert.equal(refusal(late), 'wire_rbac_arms_unbound')
})

test('FP: a dispatch the ledger omits, or an unquiesced live window, is refused', () => {
  assert.equal(
    refusal(REFUSAL, i => ({ ...i, ledger: i.ledger.filter(x => x.ref !== i.anon) })),
    'wire_rbac_arms_unbound',
  )
  assert.equal(
    refusal(REFUSAL, i => ({ ...i, ledger: [...i.ledger, i.ledger[0]!] })),
    'wire_rbac_ledger_unsealed',
    'one exchange listed twice',
  )
  const extra = before(REFUSAL, 'superior', {})
  assert.equal(
    refusal(extra, (i, r) => ({ ...i, ledger: i.ledger.filter(x => x.ref !== r('extra')) })),
    'wire_rbac_ledger_unsealed',
  )
  const live =
    (foreignMutationsInWindow: number): Edit =>
    (i, r) => ({
      ...i,
      universe: {
        kind: 'canonical_live',
        unforkable: {} as Extract<StateUniverse, { kind: 'canonical_live' }>['unforkable'],
        ownerReadsSiblingO0Ref: r('superior'),
        preBirthSiblingDeniedRef: r('deniedBefore'),
        exclusiveWindowQuiesce: {
          mutations: {
            kind: 'broker_origin_quiesced',
            epochStart: 1,
            epochEnd: 1,
            ownMutatingExchanges: 0,
            foreignMutationsInWindow,
            uncertainEpoch: false,
          },
          dispatches: i.ledger.map(x => x.ref),
        },
      },
    })
  assert.equal(refusal(REFUSAL, live(1)), 'wire_rbac_window_unquiesced')
  assert.equal(refusal(REFUSAL, live(0)), 'confirmed', 'TP twin: a quiet live window')
})

test('no wire RBAC reject code reads as a refutation', () => {
  for (const { expected } of pins.filter(p => p.expected.startsWith('wire_rbac_'))) {
    assert.ok(isClassifiedRejectCode(expected), expected)
    assert.equal(isKernelRefutation(expected), false, expected)
  }
})

/** A sealed attempt whose probe was served the victim's canary, rejected by the kernel with `code`. */
const rejectedWith = (code: string): KernelInputSnapshotV1 => {
  const fact = (id: string, who: string, method: string, path: string, json: unknown): KisFact => ({
    exchangeId: id,
    seq: null,
    origin: 'https://app-a.example.test',
    method,
    path,
    requestHeaders: {},
    status: 200,
    actorPersona: who,
    actorTenant: `t-${who}`,
    actorRole: null,
    isAnonymous: false,
    responseBody: JSON.stringify(json),
    responseJson: json,
  })
  return {
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    opId: null,
    outcome: 'rejected',
    reasonCode: code,
    failedStage: null,
    facts: [
      fact('a', 'victim', 'POST', '/api/docs', { id: 7 }),
      fact('p', 'attacker', 'GET', '/api/docs/7', { id: 7, title: MARKER }),
    ],
    personas: [],
    claims: { probe: 'p', anchor: 'a', anonControls: [], controls: [], transcript: null },
    canaries: [
      {
        value: MARKER,
        purpose: 'victim_seed',
        ownerPersona: 'victim',
        ownerTenant: 't-victim',
        mintedInExchangeId: null,
        mintedSeq: null,
      },
    ],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: code, rejectedBy: code, reason: 'kernel rejected' },
  }
}

test('Tier 2 FP: an intervening hop abstains its own round, never the whole run', () => {
  const polluted = rejectedWith('wire_rbac_intervening_hop')
  const settled = thinWireEffectOf(polluted, WIRE_ONLY)
  assert.equal(settled.kind === 'refused' && settled.reason, 'intervening_state_pollution')
  assert.equal(sealedAuthorityTaintOf(polluted), null)
})

test('Tier 2 TP twin: a round refused for its framing or an unproven control stays live', () => {
  for (const code of ['wire_rbac_framing_delta_absent', 'wire_rbac_refusal_not_reconfirmed'])
    assert.equal(thinWireEffectOf(rejectedWith(code), WIRE_ONLY).kind, 'live_effect', code)
})
