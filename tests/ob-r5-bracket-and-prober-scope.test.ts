/**
 * @kernel
 * OB R5 (<1s, $0): the live `bracket_span` producer, the kernel's consumption of the sealed ledger's `principals` custody
 * and broker `wireHeaders`, and the live `list_bracket_created` (Primitive 2) / `prober_scope` (Primitive 3) producers.
 *
 * Host: `bracketSpanClaims` proposes the tightest owner list bracket `L0 < create < L1` per read plane (`L1` shows the
 * canary, `L0` does not) and `tenancyBindingLedgerOf` seals it beside the owner create. Kernel: a ledger observation
 * names its owner in host custody space, so it crosses into the kernel only through the sealed custody of every exchange
 * it cites (owner, kernel row, credential fingerprint; `L0` / `L1` on one broker-recorded credential); the selector then
 * binds the node through the creation bracket (`list_bracketed`). A probe ancestor slot spelling the prober's own tenant
 * is a `prober_scope` claim; the victim's tenant never is. Every negative here is veto polarity (the leg never applies).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  resolveObjectBindingLegs,
  selectBoundObjectLeg,
} from '../src/server/kernel/support/object-binding-legs.ts'
import type { ObjectBindingLegsCase } from '../src/server/kernel/support/object-binding-legs.ts'
import { sealedResponseHeaderValues } from '../src/server/kernel/support/object-binding-types.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'
import {
  bracketSpanClaims,
  sealHostBindingLedger,
} from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { recordHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { tenancyBindingLedgerOf } from '../src/server/verify/coding-prove/prove-tenancy-kernel-input.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'

const ORIGIN = 'http://127.0.0.1:4655'
const CANARY = 'kovo_obr5_bracket_5e8a1c'
const ALICE_HOST = 'alice\u0000tenant-a'

const page = (rows: readonly (readonly [string, string])[]) =>
  `<html><body><ul>${rows.map(([id, t]) => `<li><a href="/items/${id}">${t}</a></li>`).join('')}</ul></body></html>`
const L0_PAGE = page([['itm1a7', 'old row']])
const L1_PAGE = page([
  ['itm1a7', 'old row'],
  ['itm3x9', CANARY],
])

// ---------------------------------------------------------------------------------------------------------------- host

interface Hop {
  readonly id: string
  readonly method: string
  readonly target: string
  readonly persona?: string
  readonly response?: string
  readonly status?: number
  readonly fp?: string | null
}

const TENANT: Readonly<Record<string, string>> = { alice: 'tenant-a', bob: 'tenant-b' }

function exchangeOf(h: Hop, i: number): RecordedProveExchange {
  const persona = h.persona ?? 'alice'
  return {
    exchangeId: h.id,
    seq: i,
    origin: ORIGIN,
    method: h.method,
    path: h.target.split('?')[0] ?? h.target,
    pathAndQuery: h.target,
    query: {},
    rawRequestUrl: h.target,
    rawRequestHeaders: { authorization: `Bearer ${persona}-credential` },
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: h.status ?? 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: h.response ?? '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: TENANT[persona] ?? null,
    actorRole: 'member',
    credentialFingerprint: h.fp === undefined ? `fp-${persona}` : h.fp,
    usedHandles: [],
  }
}

const personaOf = (id: string): CodingProvePersonaInfo => ({
  id,
  tenant: TENANT[id] ?? null,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
  seedRows: [],
})

const HOST_L0: Hop = { id: 'l0', method: 'GET', target: '/items', response: L0_PAGE }
const HOST_MINT: Hop = {
  id: 'mint',
  method: 'POST',
  target: `/items?title=${CANARY}`,
  status: 201,
}
const HOST_L1: Hop = { id: 'l1', method: 'GET', target: '/items', response: L1_PAGE }

describe('host: bracketSpanClaims (live bracket_span producer)', () => {
  const claimsOf = (hops: readonly Hop[]) => {
    const xs = hops.map(exchangeOf)
    return bracketSpanClaims(
      xs,
      xs.find(x => x.exchangeId === 'mint')!,
      CANARY,
    )
  }

  it('claims the tightest owner bracket of one read plane around the create', () => {
    const early: Hop = { ...HOST_L0, id: 'l0-early' }
    const late: Hop = { ...HOST_L1, id: 'l1-late' }
    assert.deepEqual(claimsOf([early, HOST_L0, HOST_MINT, HOST_L1, late]), [
      { kind: 'bracket_span', listBefore: 'l0', create: 'mint', listAfter: 'l1' },
    ])
  })

  it('claims nothing without the canary on L1, with it already on L0, or across senders / planes', () => {
    assert.deepEqual(claimsOf([HOST_L0, HOST_MINT, { ...HOST_L1, response: L0_PAGE }]), [])
    assert.deepEqual(claimsOf([{ ...HOST_L0, response: L1_PAGE }, HOST_MINT, HOST_L1]), [])
    assert.deepEqual(claimsOf([{ ...HOST_L0, persona: 'bob' }, HOST_MINT, HOST_L1]), [])
    assert.deepEqual(claimsOf([HOST_L0, HOST_MINT, { ...HOST_L1, target: '/items?page=2' }]), [])
    assert.deepEqual(claimsOf([HOST_L0, HOST_MINT, { ...HOST_L1, fp: 'fp-alice-rotated' }]), [])
    assert.deepEqual(claimsOf([HOST_MINT, HOST_L1]), [])
  })

  it('tenancyBindingLedgerOf seals the bracket beside the owner create, with every cited exchange custody', () => {
    const exchanges = [
      HOST_L0,
      HOST_MINT,
      HOST_L1,
      { id: 'prb', method: 'GET', target: '/items/itm3x9', persona: 'bob' },
    ].map(exchangeOf)
    const state = { exchanges } as unknown as RoundState
    exchanges.forEach((x, i) => recordHostOrder(state, x.exchangeId, 10 * i + 1, 10 * i + 2))
    const core = {
      personaMap: new Map(['alice', 'bob'].map(id => [id, personaOf(id)])),
    } as unknown as ProveHostCore
    const sealed = tenancyBindingLedgerOf(core, state, {
      victimCanary: CANARY,
      victimSetup: exchanges[1],
      beforeRead: undefined,
      afterRead: undefined,
    })
    const bracket = sealed.entries.find(x => x.observation.kind === 'bracket_span')
    assert.deepEqual(bracket?.observation, {
      kind: 'bracket_span',
      owner: ALICE_HOST,
      listBefore: 'l0',
      create: 'mint',
      listAfter: 'l1',
    })
    assert.deepEqual(
      sealed.principals.map(p => [p.span.exchangeId, p.principal, p.credentialFingerprint]),
      [
        ['l0', ALICE_HOST, 'fp-alice'],
        ['mint', ALICE_HOST, 'fp-alice'],
        ['l1', ALICE_HOST, 'fp-alice'],
      ],
    )
    assert.deepEqual(sealed.refusals, [])
  })

  it('the ledger refuses a producer bracket whose create it never recorded (typed refusal, never dropped)', () => {
    const exchanges = [HOST_L0, HOST_MINT, HOST_L1].map(exchangeOf)
    const order = new Map(
      exchanges.map((x, i) => [x.exchangeId, { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }]),
    )
    const sealed = sealHostBindingLedger({
      kind: 'live',
      source: {
        exchanges,
        hostOrder: id => order.get(id) ?? { sentOrder: null, doneOrder: null },
        personas: [personaOf('alice')],
      },
      claims: bracketSpanClaims(exchanges, exchanges[1]!, CANARY),
    })
    assert.deepEqual(
      sealed.refusals.map(r => r.code),
      ['create_unrecorded'],
    )
  })
})

// -------------------------------------------------------------------------------------------------------------- kernel

interface Arm {
  readonly id: string
  readonly who: 'alice' | 'mallory'
  readonly method: string
  readonly target: string
  readonly status: number
  readonly response?: string
}

const credentialOf = (who: Arm['who']) => `Bearer ${who}-credential`

function sealed(arms: readonly Arm[]) {
  const headersOf = (a: Arm) => ({ authorization: credentialOf(a.who) })
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: a.id,
      epoch: { id: 'epoch-obr5' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.status,
      responseBody:
        a.response === undefined
          ? { kind: 'absent' as const }
          : {
              kind: 'raw_wire' as const,
              text: a.response,
              wireBytes: Buffer.byteLength(a.response),
              declaredBytes: null,
              captureTruncated: false,
            },
      request: {
        origin: ORIGIN,
        method: a.method,
        headers: headersOf(a),
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [['content-type', 'text/html'] as const],
      },
    })),
  )
  const ref = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: ref(a.id),
    principal: a.who,
    credentialFingerprint: a.who,
    tenant: hostTenantHandle(a.who === 'alice' ? 'tenant-a' : 'tenant-m'),
    roleTier: { kind: 'host_attested', tier: 'member' },
    origin: ORIGIN,
    generation: 'current' as const,
    responseHeaderValues: sealedResponseHeaderValues(view, ref(a.id), ['content-type']),
    request: {
      method: a.method,
      target: a.target,
      headers: foldRequestHeaders(headersOf(a)),
      attestedAuthHeaders: ['authorization'],
      body: null,
    },
  }))
  const row = (id: string): BindingExchange => ledger.find(x => x.ref === ref(id))!
  return { view, ledger, ref, row }
}

const key = (id: string): AttestedObjectId => objectBindingKey(victimPrivateObjectHandle(id))!

interface Custody {
  readonly id: string
  readonly principal?: string
  readonly credential?: string
  readonly fp?: string
}

function bracketLedger(custody: readonly Custody[]): SealedHostBindingLedger {
  return {
    entries: [
      {
        observation: {
          kind: 'bracket_span',
          owner: ALICE_HOST,
          listBefore: 'l0',
          create: 'mint',
          listAfter: 'l1',
        },
        anchor: { exchangeId: 'l1', sentOrder: 201, doneOrder: 209 },
      },
    ],
    refusals: [],
    principals: custody.map((c, i) => ({
      span: { exchangeId: c.id, sentOrder: 100 * i + 1, doneOrder: 100 * i + 9 },
      principal: c.principal ?? ALICE_HOST,
      roleTier: 'member',
      wireHeaders: [{ name: 'Authorization', value: c.credential ?? credentialOf('alice') }],
      credentialFingerprint: c.fp ?? 'alice',
    })),
  }
}

const OWNED: readonly Custody[] = [{ id: 'l0' }, { id: 'mint' }, { id: 'l1' }]

const K_L0: Arm = {
  id: 'l0',
  who: 'alice',
  method: 'GET',
  target: '/items',
  status: 200,
  response: L0_PAGE,
}
const K_MINT: Arm = {
  id: 'mint',
  who: 'alice',
  method: 'POST',
  target: `/items?title=${CANARY}`,
  status: 201,
}
const K_L1: Arm = {
  id: 'l1',
  who: 'alice',
  method: 'GET',
  target: '/items',
  status: 200,
  response: L1_PAGE,
}
const probe = (target: string): Arm => ({
  id: 'prb',
  who: 'mallory',
  method: 'GET',
  target,
  status: 200,
})

function caseOf(
  arms: readonly Arm[],
  bindingLedger: SealedHostBindingLedger | null,
  shows: readonly string[] = ['l1', 'mint'],
): ObjectBindingLegsCase {
  const s = sealed(arms)
  return {
    view: s.view,
    ledger: s.ledger,
    probe: s.row('prb'),
    owner: 'alice',
    node: key('itm3x9'),
    nodeMint: s.row('mint'),
    shows: shows.map(s.row),
    canary: CANARY,
    bindingLedger:
      bindingLedger === null ? { kind: 'absent' } : { kind: 'sealed', ledger: bindingLedger },
    refOf: id => (arms.some(a => a.id === id) ? s.ref(id) : null),
    priorRun: { kind: 'none' },
    prg: { kind: 'read', baseline: null },
  }
}

const legOf = (c: ObjectBindingLegsCase) => {
  const leg = selectBoundObjectLeg(c)
  return leg.kind === 'selected' ? leg.leg : `vetoed:${leg.veto}`
}

const BRACKET: readonly Arm[] = [K_L0, K_MINT, K_L1, probe('/items/itm3x9')]

describe('kernel: list_bracket_created origin from the sealed bracket_span (Primitive 2)', () => {
  it('binds the node through the owner list bracket when the sealed custody crosses into the kernel', () => {
    assert.equal(legOf(caseOf(BRACKET, bracketLedger(OWNED))), 'list_bracketed')
  })

  it('without a sealed ledger the same wire never names the bracket leg', () => {
    assert.equal(legOf(caseOf(BRACKET, null)), 'shown_record')
  })

  it('custody that does not cross (owner, fingerprint, missing or duplicate record) never names the bracket', () => {
    const variants: readonly (readonly Custody[])[] = [
      [{ id: 'l0' }, { id: 'mint', principal: 'bob\u0000tenant-b' }, { id: 'l1' }],
      [{ id: 'l0' }, { id: 'mint' }, { id: 'l1', fp: 'alice-rotated' }],
      [{ id: 'l0' }, { id: 'mint' }],
      [...OWNED, { id: 'l1' }],
    ]
    for (const custody of variants)
      assert.equal(
        legOf(caseOf(BRACKET, bracketLedger(custody))),
        'shown_record',
        JSON.stringify(custody),
      )
  })

  it('L0 / L1 on two broker-recorded credentials never bracket (wireHeaders)', () => {
    const rotated = [
      { id: 'l0' },
      { id: 'mint' },
      { id: 'l1', credential: 'Bearer alice-credential-2' },
    ]
    assert.equal(legOf(caseOf(BRACKET, bracketLedger(rotated))), 'shown_record')
  })

  it('the kernel re-proves the wire: an intruding mutation inside (L0, L1) refutes the sealed bracket', () => {
    const intruder: Arm = {
      id: 'other',
      who: 'alice',
      method: 'POST',
      target: '/items',
      status: 201,
    }
    const arms = [K_L0, K_MINT, intruder, K_L1, probe('/items/itm3x9')]
    assert.equal(legOf(caseOf(arms, bracketLedger(OWNED))), 'shown_record')
  })
})

describe('kernel: ledger owner crosswalk on the containment and ledger_created legs', () => {
  const containment = (principal: string): SealedHostBindingLedger => ({
    entries: [
      {
        observation: {
          kind: 'containment_edge',
          owner: ALICE_HOST,
          container: 'org',
          containerId: 'org5q',
          child: 'mint',
        },
        anchor: { exchangeId: 'mint', sentOrder: 101, doneOrder: 109 },
      },
    ],
    refusals: [],
    principals: ['org', 'mint'].map((exchangeId, i) => ({
      span: { exchangeId, sentOrder: 100 * i + 1, doneOrder: 100 * i + 9 },
      principal,
      roleTier: 'member',
      wireHeaders: [{ name: 'authorization', value: credentialOf('alice') }],
      credentialFingerprint: 'alice',
    })),
  })
  const ORG: Arm = {
    id: 'org',
    who: 'alice',
    method: 'POST',
    target: '/orgs',
    status: 201,
    response: '{"id":"org5q"}',
  }
  const MINT: Arm = {
    id: 'mint',
    who: 'alice',
    method: 'POST',
    target: '/orgs/org5q/items',
    status: 201,
  }
  const arms = [ORG, MINT, probe('/items/itm3x9')]
  const legsCase = (l: SealedHostBindingLedger) => caseOf(arms, l, ['mint'])

  it('chains the node through an edge whose sealed custody is the observation owner', () => {
    const claims = resolveObjectBindingLegs(legsCase(containment(ALICE_HOST)))
    assert.deepEqual(
      claims.map(c => c.kind),
      ['contained_in'],
    )
  })

  it('an edge whose sealed custody names another host principal never chains (fail closed)', () => {
    assert.deepEqual(resolveObjectBindingLegs(legsCase(containment('bob\u0000tenant-b'))), [])
  })
})

describe('kernel: prober_scope claim from host tenant custody (Primitive 3)', () => {
  const ITEM: Arm = {
    id: 'mint',
    who: 'alice',
    method: 'POST',
    target: '/items',
    status: 201,
    response: JSON.stringify({ id: 'itm3x9', text: CANARY }),
  }
  const claimsOf = (target: string) =>
    resolveObjectBindingLegs(caseOf([ITEM, probe(target)], null, ['mint']))

  it('a probe ancestor slot spelling the prober’s own tenant is claimed as prober_scope', () => {
    assert.deepEqual(claimsOf('/orgs/tenant-m/items/itm3x9'), [
      { kind: 'prober_scope', tenant: hostTenantHandle('tenant-m') },
    ])
  })

  it('the victim’s tenant, a non-ancestor slot, or no tenant slot is never a prober_scope', () => {
    assert.deepEqual(claimsOf('/orgs/tenant-a/items/itm3x9'), [])
    assert.deepEqual(claimsOf('/items/itm3x9/orgs/tenant-m'), [])
    assert.deepEqual(claimsOf('/items/itm3x9'), [])
  })
})
