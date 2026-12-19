/**
 * C108 W0 (`c108-w0-sealer-split`): the intra-tenant role half of the id-addressed causal proof request sealer lives in
 * `intra-tenant-causal-sealer.ts`. These unit parity pins check three things. The sealer still exports the moved request
 * forms as the same types. `settleCausalProofRequest` settles `small_domain_transition` exactly as the split
 * module's own settlement does on the same ledger seal. Each moved resolver still resolves every cited id to the
 * sealed arm, or refuses it. The behavior itself stays pinned by `kernel-causal-request-sealer` and
 * `kernel-k6-small-domain-sealer`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealLedger, poisons } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import * as sealer from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import * as split from '../src/server/kernel/causal/adapters/intra-tenant-causal-sealer.ts'
import type { CausalEffect } from '../src/server/kernel/causal/evaluator.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

// ---- compile-time pin: the sealer's moved request forms are the split module's types ----

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
const sameTypes: readonly true[] = [
  true satisfies Same<sealer.CitedBoundary, split.CitedBoundary>,
  true satisfies Same<sealer.CitedNegControl<'authn'>, split.CitedNegControl<'authn'>>,
  true satisfies Same<
    sealer.CitedNegControl<'intra_tenant_role'>,
    split.CitedNegControl<'intra_tenant_role'>
  >,
  true satisfies Same<sealer.CitedPolicyToggle, split.CitedPolicyToggle>,
  true satisfies Same<sealer.CitedPremise, split.CitedPremise>,
  true satisfies Same<sealer.CitedSmallDomainTransition, split.CitedSmallDomainTransition>,
  true satisfies Same<
    sealer.SmallDomainTransitionCausalRequest,
    split.SmallDomainTransitionCausalRequest
  >,
]

// ---- fixture: one small-domain round (ids are the step tags) ----

const ORIGIN = 'https://app.example.test'
const ITEM = '/api/items/it-1'
const BASE = { id: 'it-1', title: 'quarterly', archived: false }
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
const read = (over: Record<string, unknown> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...res(200, { ...BASE, ...over }),
})
const patch = (who: string | null, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{"archived":true}',
  ...res(status, status < 300 ? { ...BASE, archived: true } : { error: 'denied' }),
})

function round(probeStatus = 200): split.SmallDomainTransitionCausalRequest {
  const steps: readonly (readonly [string, Raw])[] = [
    [
      'create',
      {
        method: 'POST',
        pathAndQuery: '/api/items',
        requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
        requestBody: '{"title":"quarterly"}',
        ...res(201, BASE),
      },
    ],
    ['before', read()],
    // Gap 2A H2: CONTROL_FIRST host controls, then the owner's post-control re-read.
    ['anon', patch(null, 401)],
    ['outsider', patch('outsider', 403)],
    ['check', read()],
    ['member', patch('member', 403)],
    ['admin', patch('admin', 403)],
    // C108: the viewer's own refused read of the item (the actor scope twin).
    ['twin', { ...read(), requestHeaders: plane('viewer'), ...res(403, { error: 'denied' }) }],
    ['probe', patch('viewer', probeStatus)],
    ['after', read(probeStatus < 300 ? { archived: true } : {})],
    // Gap 2A H1: the outsider's own served write (`session_capability` custody for its `403`).
    ['outsider-own', { ...patch('outsider', 200), pathAndQuery: '/api/items/peer-own-1' }],
  ]
  return {
    family: 'small_domain_transition',
    ledger: steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
    premises: [],
    probe: 'probe',
    control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: 'create',
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: 'admin' },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: 'twin',
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
      ownerBefore: 'before',
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key('archived') },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      stability: { kind: 're_read', arm: 'check' },
      otherWrites: [],
    },
  }
}

/** The ledger seal plus a `Citation` built exactly as `settleCausalProofRequest` builds it. */
function sealed(req: split.SmallDomainTransitionCausalRequest) {
  const s = sealLedger(req.ledger)
  assert.ok(s !== null, 'the fixture ledger seals')
  const arm = (id: string): CustodyArm => {
    const a = s.arms.get(id)
    if (a === undefined) throw new Error(`uncited ${id}`)
    return a
  }
  const cite: split.Citation = {
    arm,
    safeRead: id => {
      const a = arm(id)
      if (poisons(s.p, a)) throw new Error(`unsafe ${id}`)
      return a
    },
    ids: ids => {
      for (const id of ids) if (!s.arms.has(id)) throw new Error(`uncited ${id}`)
      return ids
    },
  }
  return { p: s.p, arms: s.arms, ledger: [...s.arms.values()], cite }
}

describe('C108 W0 sealer split: unit parity of the intra-tenant role half', () => {
  test('the sealer re-exports every moved request form as the same type', () => {
    assert.equal(sameTypes.length, 7)
  })

  test('small_domain_transition settles through the split module unchanged (confirm and clean twin)', () => {
    for (const [probeStatus, confirmed] of [
      [200, true],
      [403, false],
    ] as const) {
      const req = round(probeStatus)
      const s = sealed(req)
      const handoffs = split.premises(req.premises, s.cite)
      const direct = split.smallDomainTransition(req, s.p, s.cite, s.ledger, handoffs)
      const viaSealer = sealer.settleCausalProofRequest(req)
      assert.deepEqual(viaSealer, { family: req.family, ...direct })
      assert.equal(viaSealer.confirmed, confirmed, `probe ${probeStatus}`)
    }
  })

  test('bridge control and peer custody resolve every cited id to its sealed arm', () => {
    const req = round()
    const s = sealed(req)
    const ctrl = split.bridgeControl(req.control, s.cite)
    assert.equal(ctrl.kind, 'role_denied')
    assert.ok(ctrl.kind === 'role_denied' && ctrl.ctrl === s.arms.get('member'))
    const ent = split.peerEntitlement(req.entitlement, s.cite)
    assert.equal(ent.victim, s.arms.get('create'))
    assert.deepEqual(ent.peer, { kind: 'bound_denial', ctrl: s.arms.get('admin') })
    assert.equal(ent.actorScopeTwinDenial, s.arms.get('twin'))
    assert.throws(
      () =>
        split.peerEntitlement(
          { ...req.entitlement, peer: { kind: 'bound_denial', ctrl: 'ghost' } },
          s.cite,
        ),
      /uncited ghost/,
    )
    assert.throws(
      () => split.peerEntitlement({ ...req.entitlement, actorScopeTwinDenial: 'ghost' }, s.cite),
      /uncited ghost/,
    )
    const dominance = (served: string): split.CitedBridgeControl => ({
      kind: 'capability_dominance',
      dominance: { kind: 'wire_witnessed', served, denied: 'member', tenancy: 'same_tenant' },
    })
    const viaSafeRead = split.bridgeControl(dominance('before'), s.cite)
    assert.ok(
      viaSafeRead.kind === 'capability_dominance' &&
        viaSafeRead.dominance.kind === 'wire_witnessed' &&
        viaSafeRead.dominance.served === s.arms.get('before'),
    )
    assert.throws(() => split.bridgeControl(dominance('probe'), s.cite), /unsafe probe/)
  })

  test('withBoundary hands each dimension its own claim with the sealed probe arm', () => {
    const req = round()
    const s = sealed(req)
    const boundaries: readonly split.CitedBoundary[] = [
      {
        dimension: 'authn',
        probe: 'probe',
        control: { kind: 'anon_denied', ctrl: 'anon' },
        entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
      },
      {
        dimension: 'cross_tenant',
        probe: 'probe',
        control: { kind: 'peer_denied', ctrl: 'outsider', tenancy: 'cross_tenant' },
        entitlement: { kind: 'victim_tenancy', victim: 'create', tenancy: 'cross_tenant' },
      },
      {
        dimension: 'intra_tenant_role',
        probe: 'probe',
        control: req.control,
        entitlement: req.entitlement,
      },
    ]
    for (const b of boundaries) {
      const claim = split.withBoundary(b, s.cite, boundary => ({
        dimension: boundary.claim.dimension,
        probe: boundary.claim.probe,
      }))
      assert.equal(claim.dimension, b.dimension)
      assert.equal(claim.probe, s.arms.get('probe'))
      assert.throws(
        () => split.withBoundary({ ...b, probe: 'ghost' }, s.cite, () => null),
        /uncited/,
      )
    }
  })

  test('C104a W1: withBoundary resolves a cited revoked-grant standing to its sealed arms', () => {
    const req = round()
    const s = sealed(req)
    const cited = (deniedAfter: string): split.CitedBoundary => ({
      dimension: 'authn',
      probe: 'probe',
      control: { kind: 'anon_denied', ctrl: 'anon' },
      entitlement: {
        kind: 'credential_custody',
        standing: { kind: 'revoked_grant', revoke: 'create', deniedAfter },
      },
    })
    const standing = split.withBoundary(cited('anon'), s.cite, b =>
      b.entitlement.kind === 'credential_custody' ? b.entitlement.standing : null,
    )
    assert.ok(standing !== null && standing.kind === 'revoked_grant')
    assert.equal(standing.revoke, s.arms.get('create'))
    assert.equal(standing.deniedAfter, s.arms.get('anon'))
    assert.throws(() => split.withBoundary(cited('ghost'), s.cite, () => null), /uncited/)
  })

  test('pollAuthzVeto keeps its per-dimension bridge routing', () => {
    const req = round()
    const s = sealed(req)
    const caused: CausalEffect = {
      kind: 'typed_state_delta',
      entityOrigin: { kind: 'served_create' },
      create: s.cite.arm('create'),
      entityPath: key('id'),
      fieldPath: key('archived'),
      hostMints: [],
      rounds: [],
      otherWrites: [],
    }
    const veto = (b: split.CitedBoundary) =>
      split.pollAuthzVeto(b, caused, [], s.p, s.cite, s.ledger)
    const authn: split.CitedBoundary = {
      dimension: 'authn',
      probe: 'probe',
      control: { kind: 'anon_denied', ctrl: 'anon' },
      entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
    }
    assert.equal(veto(authn), null)
    const cross = veto({
      dimension: 'cross_tenant',
      probe: 'probe',
      control: { kind: 'peer_denied', ctrl: 'outsider', tenancy: 'cross_tenant' },
      entitlement: { kind: 'victim_tenancy', victim: 'create', tenancy: 'cross_tenant' },
    })
    assert.equal(cross?.rejectCode, 'causal_spec_malformed')
    assert.ok(
      cross !== null && 'reason' in cross.unsat && cross.unsat.reason === 'authz_effect_unbridged',
    )
    const withheld = veto({
      dimension: 'intra_tenant_role',
      probe: 'probe',
      control: {
        kind: 'same_request_withheld',
        served: 'before',
        withheld: 'check',
        tenancy: 'same_tenant',
      },
      entitlement: req.entitlement,
    })
    assert.ok(
      withheld !== null &&
        'reason' in withheld.unsat &&
        withheld.unsat.reason === 'withheld_custody_unbridged',
    )
  })

  test('premises admit only sealed ids and assertNever stays the exhaustive throw', () => {
    const s = sealed(round())
    const h: split.CitedPremise = {
      kind: 'same_epoch_union',
      aOut: 'create',
      aTerminal: 'before',
      bIn: 'check',
      bProbe: 'probe',
      restorativeWrites: [],
    }
    assert.deepEqual(split.premises([h], s.cite), [h])
    assert.throws(() => split.premises([{ ...h, bIn: 'ghost' }], s.cite), /uncited ghost/)
    assert.throws(() => split.assertNever('x' as never), /unknown causal proof request arm "x"/)
  })
})
