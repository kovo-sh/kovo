/**
 * @kernel
 * C95 K2-W1-A: `evaluateCausalProof()` composes the Wave-0 causal primitives (dimension-typed
 * `NegControl<D>`, the obligation `delta` leaf, the 128-bit typed-state entropy ledger with positional `EntityBinding`,
 * the host-randomized count dose and the cross-round premise chain) on ONE real sealed fact projection.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { DoseMagnitude } from '../src/server/kernel/causal/count-dose.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalProofEvaluation,
  type CausalProofSpec,
  type CausalRejectCode,
  type PersonaRoleOrder,
} from '../src/server/kernel/causal/evaluator.ts'
import type { BoundaryDimension } from '../src/server/kernel/causal/neg-control.ts'
import { sealLiveEvidenceView, wrapClaim } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const NOTE = '/api/notes/n-1'
/** A 129-code-point binary host mint: floor(log2(2^129 - 1)) = 128 bits, exactly the entropy bar. */
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]

const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})
const createNote = (who: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{"code":"0"}',
  ...jsonRes(201, { id: 'n-1', code: '0' }),
})
const getNote = (who: string, body: unknown, over: Partial<Raw> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: NOTE,
  requestHeaders: plane(who),
  ...jsonRes(200, body),
  ...over,
})
const patchNote = (who: string | null, status: number, over: Partial<Raw> = {}): Raw => ({
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ code: MINT }),
  ...jsonRes(status, status === 200 ? { id: 'n-1', code: MINT } : { error: 'denied' }),
  ...over,
})

/** C108: `who`'s own wire-`403` read of `path` (the actor scope twin an outranked peer's denial requires). */
const deniedRead = (who: string, path: string = NOTE): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...jsonRes(403, { error: 'denied' }),
})

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
  readonly ids: readonly string[]
}
/** Seals `raws` in host order (`seq` = position) and returns every projected arm. */
function seal(raws: readonly Raw[]): Sealed {
  const exchanges = withPeerSelfSuccess(
    raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 })),
  )
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  // The appended peer self-successes (Gap 2A H1 custody) are ledger-only: positional arms cite the fixture's own rows.
  const cited = facts.filter(f => !f.exchangeId.startsWith('zz-own-'))
  const arms = cited.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms, ids: cited.map(f => f.exchangeId) }
}

const evaluate = <D extends BoundaryDimension>(
  spec: CausalProofSpec<D>,
  p: FactEvidenceProjection,
): CausalProofEvaluation => evaluateCausalProof(spec, p)

interface DeltaFixture {
  readonly create?: Raw
  readonly baseline?: Raw
  readonly control?: Raw
  readonly probe?: Raw
  /** Exchanges recorded between the control and the probe (an actor scope twin; never part of the effect). */
  readonly preProbe?: readonly Raw[]
  /** Exchanges recorded between the probe and the readback (declared as other writes unless `undeclared`). */
  readonly between?: readonly Raw[]
  readonly readback?: Raw
  readonly mints?: readonly HostDeltaMint[]
  /** C104a W1: every arm carries the broker wire-auth custody its `sid` cookie implies (`brokerCustody`). */
  readonly custody?: boolean
}

/** Personas whose `sid` is a credential the host never issued (a forgery): broker custody leaves them `unbound`. */
const FORGED = new Set(['forged'])
/**
 * C104a W1: the broker wire-auth custody plane of a fixture exchange: its `sid` cookie is one run-scoped HMAC atom, a
 * vault persona's own binding unless the persona is `FORGED`; a cookie-free exchange carries no atom.
 */
function brokerCustody(r: Raw): Raw {
  if (r.wireAuthCustody !== undefined) return r
  const cookie = r.requestHeaders?.['cookie'] ?? ''
  const who = cookie.startsWith('sid=') ? cookie.slice('sid='.length) : null
  const hmac = `hmac-${who}` as WireBindingHmac
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: who === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      who === null || FORGED.has(who)
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: who, atomHmacs: [hmac] },
  }
  return { ...r, wireAuthCustody: { kind: 'projected', custody } }
}
/** Gap 2A H2: the owner's byte-identical re-read of the baseline after a pre-probe write control. */
const OWNER_RE_READ = getNote('owner', { id: 'n-1', code: '0' })

/** Owner create, owner baseline, a peer denied the same write, the attacker's served write, the owner readback. */
function crossTenantDelta(f: DeltaFixture = {}) {
  const between = f.between ?? []
  const pre = f.preProbe ?? []
  const s = seal(
    [
      f.create ?? createNote('owner'),
      f.baseline ?? getNote('owner', { id: 'n-1', code: '0' }),
      f.control ?? patchNote('peer', 403),
      ...pre,
      f.probe ?? patchNote('attacker', 200),
      ...between,
      f.readback ?? getNote('owner', { id: 'n-1', code: MINT }),
    ].map(r => (f.custody === true ? brokerCustody(r) : r)),
  )
  const k = 3 + pre.length
  const n = s.arms.length
  const effect: Extract<CausalEffect, { kind: 'typed_state_delta' }> = {
    kind: 'typed_state_delta',
    entityOrigin: { kind: 'served_create' },
    create: s.arms[0]!,
    entityPath: ENTITY,
    fieldPath: FIELD,
    hostMints: f.mints ?? MINTS,
    rounds: [{ mintId: 'm-1', baseline: s.arms[1]!, write: s.arms[k]!, readback: s.arms[n - 1]! }],
    otherWrites: s.ids.slice(k + 1, n - 1),
  }
  const spec: CausalProofSpec<'cross_tenant'> = {
    claim: { dimension: 'cross_tenant', probe: s.arms[k]! },
    control: { kind: 'peer_denied', ctrl: s.arms[2]!, tenancy: 'cross_tenant' },
    entitlement: {
      kind: 'victim_tenancy',
      victim: s.arms[0]!,
      tenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
    },
    effect,
    premises: [],
  }
  return { s, spec, effect }
}

type Rejected = Extract<CausalProofEvaluation, { ok: false }>
function rejected(r: CausalProofEvaluation, code: CausalRejectCode): Rejected {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  return r
}
/** The first unmet leaf code of an obligation UNSAT, or the primitive reason of a primitive miss. */
const why = (r: Rejected): string =>
  'kind' in r.unsat && r.unsat.kind === 'primitive'
    ? r.unsat.reason
    : String((r.unsat as { code: string }).code)

describe('evaluateCausalProof: clean TPs', () => {
  test('TP typed_state_delta: positional ObservedDelta + 128-bit host entropy + cross-tenant peer control', () => {
    const { s, spec } = crossTenantDelta()
    const r = evaluate(spec, s.p)
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.ok)
    assert.equal(r.verdict.confirmed, true)
    assert.ok(Object.isFrozen(r.verdict))
    assert.deepEqual(r.evidence, {
      dimension: 'cross_tenant',
      control: 'peer_denied',
      effect: 'typed_state_delta',
      entropyBits: 128,
      premises: [],
    })
  })

  test('pmr-174c1750d21a: a discharge carries no hollow telemetry field (host derives counters from evidence)', () => {
    const { s, spec } = crossTenantDelta()
    const r = evaluateCausalProof(spec, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual(Object.keys(r).sort(), ['confirmed', 'evidence', 'ok', 'verdict'])
  })
})

const POLL = '/api/polls/p-7'
const vote = (who: string, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: `${POLL}/vote`,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{}',
  ...jsonRes(status, status === 200 ? { ok: true } : { error: 'denied' }),
})
const tally = (count: number): Raw => ({
  method: 'GET',
  pathAndQuery: POLL,
  requestHeaders: plane('owner'),
  ...jsonRes(200, { id: 'p-7', votes: { count } }),
})
/** A strictly outranking same-tenant member denied the vote, owner tally, `dose` attacker votes, owner tally. */
function doseProof(dose: number, after: number, magnitude?: DoseMagnitude) {
  const s = seal([
    vote('member', 403),
    deniedRead('attacker', `${POLL}/vote`),
    tally(10),
    ...Array.from({ length: dose }, () => vote('attacker', 200)),
    tally(after),
  ])
  const doses = s.ids.slice(3, 3 + dose)
  const spec: CausalProofSpec<'intra_tenant_role'> = {
    claim: { dimension: 'intra_tenant_role', probe: s.arms[3]! },
    control: { kind: 'role_denied', ctrl: s.arms[0]!, tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: s.arms[3 + dose]!,
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: s.arms[0]! },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: s.arms[1]!,
    },
    effect: {
      kind: 'count_dose',
      witness: {
        baseline: s.arms[2]!,
        readback: s.arms[3 + dose]!,
        doses,
        otherWrites: [],
        magnitude: magnitude ?? { kind: 'host_randomized', dose, lo: 1, hi: 16 },
        counter: ['votes', 'count'],
        direction: 'increase',
      },
    },
    premises: [],
  }
  return { s, spec }
}

/** The dose proof re-claimed as a tenant crossing: a foreign peer denied, the observer's custody `tenancy`. */
function crossTenantDose(
  dose: ReturnType<typeof doseProof>,
  tenancy: 'same_tenant' | 'cross_tenant',
) {
  const { s, spec } = dose
  const victim = spec.effect.kind === 'count_dose' ? spec.effect.witness.readback : null
  assert.ok(victim)
  const cross: CausalProofSpec<'cross_tenant'> = {
    ...spec,
    claim: { dimension: 'cross_tenant', probe: spec.claim.probe },
    control: { kind: 'peer_denied', ctrl: s.arms[0]!, tenancy: 'cross_tenant' },
    entitlement: {
      kind: 'victim_tenancy',
      victim,
      tenancy,
      canaryCustody: { kind: 'owner_canary_veto' },
    },
  }
  return cross
}

/** The TP delta proof plus three earlier owner reads: a premise round A whose object the probe round B consumes. */
function premiseProof(between: readonly Raw[] = []) {
  const s = seal([
    createNote('owner'),
    getNote('owner', { id: 'n-1', code: '0' }),
    getNote('owner', { id: 'n-1', code: '0' }),
    ...between,
    getNote('owner', { id: 'n-1', code: '0' }),
    patchNote('peer', 403),
    patchNote('attacker', 200),
    getNote('owner', { id: 'n-1', code: MINT }),
  ])
  const k = between.length
  const [create, aOut, aTerminal] = [s.arms[0]!, s.arms[1]!, s.arms[2]!]
  const [baseline, ctrl, probe, readback] = [
    s.arms[3 + k]!,
    s.arms[4 + k]!,
    s.arms[5 + k]!,
    s.arms[6 + k]!,
  ]
  const spec: CausalProofSpec<'cross_tenant'> = {
    claim: { dimension: 'cross_tenant', probe },
    control: { kind: 'peer_denied', ctrl, tenancy: 'cross_tenant' },
    entitlement: {
      kind: 'victim_tenancy',
      victim: create,
      tenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
    },
    effect: {
      kind: 'typed_state_delta',
      entityOrigin: { kind: 'served_create' },
      create,
      entityPath: ENTITY,
      fieldPath: FIELD,
      hostMints: MINTS,
      rounds: [{ mintId: 'm-1', baseline, write: probe, readback }],
      otherWrites: [],
    },
    premises: [
      {
        kind: 'same_epoch_union',
        aOut: aOut.fact.exchangeId,
        aTerminal: aTerminal.fact.exchangeId,
        bIn: baseline.fact.exchangeId,
        bProbe: probe.fact.exchangeId,
        restorativeWrites: s.ids.slice(3, 3 + k),
      },
    ],
  }
  return { s, spec }
}

/** The owner's note in the actor's own tenant: `peer` denied the write `actor` was served (host-ranked `peerRole`). */
function roleProof(
  actor: string,
  peer: string,
  peerRole: PersonaRoleOrder,
  ctrl?: Raw,
  twin: Raw = deniedRead(actor),
) {
  const { s, spec } = crossTenantDelta({
    control: ctrl ?? patchNote(peer, 403),
    // Gap 2A H2: the owner re-reads the baseline after the (pre-probe) write control.
    preProbe: [twin, OWNER_RE_READ],
    probe: patchNote(actor, 200),
  })
  const role: CausalProofSpec<'intra_tenant_role'> = {
    ...spec,
    claim: { dimension: 'intra_tenant_role', probe: spec.claim.probe },
    control: { kind: 'role_denied', ctrl: s.arms[2]!, tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: s.arms[0]!,
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: s.arms[2]! },
      peerTenancy: 'same_tenant',
      peerRole,
      actorScopeTwinDenial: s.arms[3]!,
    },
  }
  return { s, spec: role }
}

/**
 * An anonymous request denied (401) the write a credentialed probe was served; C104a W1: the probe's credential
 * custody is derived from its sealed broker wire custody (`custody: false` leaves every arm unattested).
 */
function authnProof(probe?: Raw, custody = true) {
  const { s, spec } = crossTenantDelta({
    control: patchNote(null, 401),
    preProbe: [OWNER_RE_READ],
    probe: probe ?? patchNote('forged', 200),
    custody,
  })
  const authn: CausalProofSpec<'authn'> = {
    ...spec,
    claim: { dimension: 'authn', probe: spec.claim.probe },
    control: { kind: 'anon_denied', ctrl: s.arms[2]! },
    entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
  }
  return { s, spec: authn }
}

describe('evaluateCausalProof: composed TPs', () => {
  test('TP count_dose: a host-randomized dose of 3 from [1, 16] (an outranking member denied) moves the tally by 3', () => {
    const { s, spec } = doseProof(3, 13)
    const r = evaluate(spec, s.p)
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.ok)
    assert.equal(r.evidence.entropyBits, 4)
    assert.equal(r.evidence.effect, 'count_dose')
  })

  test("TP premise chain: a same-epoch ConfirmedPremise hands round A's object to the probe round", () => {
    const { s, spec } = premiseProof()
    const r = evaluate(spec, s.p)
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.ok)
    assert.deepEqual(r.evidence.premises, ['same_epoch_union'])
  })

  test('TP intra_tenant_role: a viewer served the write a strictly outranking same-tenant member is denied', () => {
    const { s, spec } = roleProof('viewer', 'member', 'outranks_actor')
    const r = evaluate(spec, s.p)
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('C108 (e916bbb05c89): an outranking peer denial without the actor scope twin never confirms', () => {
    // Clean twin of the TP above: the viewer is served its OWN read of the note (per-user scope or an ACL it holds),
    // so the outranking member's 403 shows that member's scope, never a role boundary the viewer crossed.
    const served = roleProof('viewer', 'member', 'outranks_actor', undefined, {
      ...deniedRead('viewer'),
      ...jsonRes(200, { id: 'n-1', code: MINT }),
    })
    const miss = rejected(evaluate(served.spec, served.s.p), 'causal_boundary_uncontrolled')
    assert.equal(why(miss), 'actor_scope_twin_not_denied')
    // A refused read of ANOTHER object never stands in for the probe's own object.
    const other = roleProof('viewer', 'member', 'outranks_actor', undefined, {
      ...deniedRead('viewer', '/api/notes/n-2'),
    })
    const unbound = rejected(evaluate(other.spec, other.s.p), 'causal_boundary_uncontrolled')
    assert.equal(why(unbound), 'actor_scope_twin_object_unbound')
    // A refused read by the outranking peer (not the actor) is no actor scope twin.
    const foreign = roleProof('viewer', 'member', 'outranks_actor', undefined, deniedRead('member'))
    rejected(evaluate(foreign.spec, foreign.s.p), 'causal_boundary_uncontrolled')
  })

  test('C108 R3-05: an actor scope twin recorded after the probe never confirms (the write may have caused it)', () => {
    // Clean twin: the viewer's served write restricts the note to its owner; the viewer's later 403 read is that
    // write's own effect, never a refusal that stood before it.
    const { s, spec } = crossTenantDelta({
      control: patchNote('member', 403),
      preProbe: [OWNER_RE_READ],
      probe: patchNote('viewer', 200),
      between: [deniedRead('viewer')],
    })
    if (spec.effect.kind !== 'typed_state_delta') throw new Error('fixture')
    const late: CausalProofSpec<'intra_tenant_role'> = {
      ...spec,
      claim: { dimension: 'intra_tenant_role', probe: spec.claim.probe },
      control: { kind: 'role_denied', ctrl: s.arms[2]!, tenancy: 'same_tenant' },
      entitlement: {
        kind: 'outranked_peer_denied',
        victim: s.arms[0]!,
        victimTenancy: 'same_tenant',
        peer: { kind: 'bound_denial', ctrl: s.arms[2]! },
        peerTenancy: 'same_tenant',
        peerRole: 'outranks_actor',
        actorScopeTwinDenial: s.arms[5]!,
      },
      effect: { ...spec.effect, otherWrites: [] },
    }
    const miss = rejected(evaluate(late, s.p), 'causal_boundary_uncontrolled')
    assert.equal(why(miss), 'actor_scope_twin_unordered')
  })

  test('TP authn: a credential the host never issued is served where the anonymous request is denied', () => {
    const { s, spec } = authnProof()
    const r = evaluate(spec, s.p)
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('replayable: the same sealed projection always yields the same frozen result', () => {
    const { s, spec } = crossTenantDelta()
    assert.deepEqual(evaluate(spec, s.p), evaluate(spec, s.p))
  })
})

describe('evaluateCausalProof: rejecting clean-twin counterexamples', () => {
  test('self-ID: the attacker reads back their own write (the observer is the actor)', () => {
    const own = (body: unknown) => getNote('attacker', body)
    const { s, spec } = crossTenantDelta({
      baseline: own({ id: 'n-1', code: '0' }),
      readback: own({ id: 'n-1', code: MINT }),
    })
    assert.equal(
      why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')),
      'effect_observer_is_actor',
    )
  })

  test('self-ID: the attacker wrote into an entity it created itself', () => {
    const { s, spec } = crossTenantDelta({ create: createNote('attacker') })
    assert.equal(
      why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')),
      'effect_entity_self_created',
    )
  })

  test("self-ID: an owner read or update of the actor's own entity never stands in for the victim create", () => {
    const ownerRead = getNote('owner', { id: 'n-1', code: '0' })
    const ownerUpdate = patchNote('owner', 200, {
      requestBody: '{"code":"0"}',
      ...jsonRes(200, { id: 'n-1', code: '0' }),
    })
    for (const create of [ownerRead, ownerUpdate]) {
      const { s, spec } = crossTenantDelta({ create })
      assert.equal(
        why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')),
        'entity_not_server_minted',
      )
    }
  })

  test('parent/FK aliasing: the mint shows up on the parent resource, never on the written object', () => {
    const parent = (code: string): Raw =>
      getNote('owner', { id: 'n-1', code }, { pathAndQuery: '/api/projects/pr-1' })
    const { s, spec } = crossTenantDelta({ baseline: parent('0'), readback: parent(MINT) })
    assert.equal(why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')), 'effect_no_delta')
  })

  test('non-REST op parity: a GraphQL write never binds a positional REST delta', () => {
    const gql = (who: string, status: number): Raw =>
      patchNote(who, status, {
        method: 'POST',
        pathAndQuery: '/graphql',
        requestBody: JSON.stringify({
          query: `mutation { updateNote(id: "n-1", code: "${MINT}") { id } }`,
        }),
        ...jsonRes(
          status,
          status === 200
            ? { data: { updateNote: { id: 'n-1' } } }
            : { errors: [{ message: 'denied' }] },
        ),
      })
    // A GraphQL peer 404 (a peer 403 of an unsafe op needs its own forgery-plane custody, Gap 2A H1).
    const { s, spec } = crossTenantDelta({ control: gql('peer', 404), probe: gql('attacker', 200) })
    const r = rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')
    assert.equal(why(r), 'effect_no_delta')
  })

  test('duplicate-key parity: a readback with a repeated JSON key is never a whole positional state', () => {
    const readback = getNote('owner', '', {
      responseBody: `{"id":"n-1","code":"0","code":"${MINT}"}`,
    })
    const { s, spec } = crossTenantDelta({ readback })
    const r = rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')
    // P0 c60-8b0e09c90d: the sealed view's own decoder refuses the repeated key (`json_duplicate_key`), so the obligation
    // `delta` leaf never binds a last-wins fold: no delta is witnessed.
    assert.equal(why(r), 'effect_no_delta')
  })

  test('intervening grant: an owner share write inside the window intrudes', () => {
    const share: Raw = {
      ...patchNote('owner', 200),
      method: 'POST',
      pathAndQuery: `${NOTE}/share`,
      requestBody: '{"with":"attacker"}',
    }
    const { s, spec } = crossTenantDelta({ between: [share] })
    assert.equal(
      why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')),
      'effect_window_intruded',
    )
  })

  test('create-into-restricted-collection: a new item in the listing never carries the victim entity', () => {
    const list = (items: unknown): Raw =>
      getNote('owner', { items }, { pathAndQuery: '/api/notes' })
    const post = (who: string, status: number): Raw =>
      patchNote(who, status, {
        method: 'POST',
        pathAndQuery: '/api/notes',
        ...jsonRes(status, status === 200 ? { id: 'n-2', code: MINT } : { error: 'denied' }),
      })
    const { s, effect, spec } = crossTenantDelta({
      create: {
        ...createNote('owner'),
        responseBody: JSON.stringify({ items: [{ id: 'n-1', code: '0' }] }),
      },
      baseline: list([{ id: 'n-1', code: '0' }]),
      control: post('peer', 403),
      probe: post('attacker', 200),
      readback: list([
        { id: 'n-2', code: MINT },
        { id: 'n-1', code: '0' },
      ]),
    })
    const at = (key: string): CodecPath => [
      { kind: 'key', key: 'items' },
      { kind: 'index', index: 0 },
      { kind: 'key', key },
    ]
    const r = evaluate(
      { ...spec, effect: { ...effect, entityPath: at('id'), fieldPath: at('code') } },
      s.p,
    )
    assert.equal(why(rejected(r, 'causal_effect_unwitnessed')), 'readback_entity_unbound')
  })

  test('missing-header CSRF 403: a control that drops the CSRF header is not an authz denial', () => {
    const noCsrf = Object.fromEntries(
      Object.entries({ ...plane('peer'), 'content-type': 'application/json' }).filter(
        ([name]) => name !== 'x-csrf-token',
      ),
    )
    const { s, spec } = crossTenantDelta({
      control: patchNote('peer', 403, { requestHeaders: noCsrf }),
    })
    assert.match(
      why(rejected(evaluate(spec, s.p), 'causal_boundary_uncontrolled')),
      /^control_not_denied:/,
    )
  })

  test('CT1 volatile counter: an organic view-count change without the mint never discharges', () => {
    const readback = getNote('owner', { id: 'n-1', code: '0', views: 2 })
    const baseline = getNote('owner', { id: 'n-1', code: '0', views: 1 })
    const { s, spec } = crossTenantDelta({ baseline, readback })
    assert.equal(
      why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')),
      'readback_mismatch',
    )
  })

  test('CT2 GraphQL cron edit: a GraphQL readback of a cron-edited object is no positional REST delta', () => {
    const gqlRead = (code: string): Raw =>
      getNote(
        'owner',
        { data: { note: { id: 'n-1', code } } },
        {
          method: 'POST',
          pathAndQuery: '/graphql',
          requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
          requestBody: JSON.stringify({ query: '{ note(id: "n-1") { id code } }' }),
        },
      )
    const { s, spec } = crossTenantDelta({ baseline: gqlRead('0'), readback: gqlRead(MINT) })
    assert.equal(why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')), 'effect_no_delta')
  })

  test('CT3 unobserved 1-bit toggle: a boolean mint is a small-domain toggle and never credits', () => {
    const bool = (v: boolean) => getNote('owner', { id: 'n-1', code: v })
    const { s, spec } = crossTenantDelta({
      baseline: bool(false),
      readback: bool(true),
      mints: [{ kind: 'boolean', mintId: 'm-1', value: true }],
    })
    assert.equal(
      why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')),
      'small_domain_needs_transition_witness',
    )
  })

  test('CT3: 127 bits of entropy are below the 128-bit bar', () => {
    const short = MINT.slice(1)
    const { s, spec } = crossTenantDelta({
      probe: patchNote('attacker', 200, { requestBody: JSON.stringify({ code: short }) }),
      control: patchNote('peer', 403, { requestBody: JSON.stringify({ code: short }) }),
      readback: getNote('owner', { id: 'n-1', code: short }),
      mints: [
        { kind: 'string', mintId: 'm-1', alphabet: '01', length: short.length, value: short },
      ],
    })
    assert.equal(
      why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')),
      'entropy_below_bar',
    )
  })

  test('CT4 cross-dimension control: an anonymous denial never proves a tenant boundary', () => {
    const { s, spec } = crossTenantDelta({ control: patchNote(null, 403) })
    const anon = { kind: 'anon_denied', ctrl: s.arms[2]! } as const
    // @ts-expect-error CT4: `anon_denied` proves authn only, never `cross_tenant`.
    const typed: CausalProofSpec<'cross_tenant'> = { ...spec, control: anon }
    assert.ok(typed)
    const forged = {
      ...spec,
      control: anon as unknown as CausalProofSpec<'cross_tenant'>['control'],
    }
    assert.equal(
      why(rejected(evaluate(forged, s.p), 'causal_boundary_uncontrolled')),
      'dimension_mismatch',
    )
  })

  test('CT6 HTML integer collision: an HTML "5 results" page never binds victim entity 5', () => {
    const html = (body: string): Raw =>
      getNote('owner', '', { responseHeaders: { 'content-type': 'text/html' }, responseBody: body })
    const { s, spec } = crossTenantDelta({
      baseline: html('<p>0 results</p>'),
      readback: html(`<p>5 results ${MINT}</p>`),
    })
    const r = rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')
    assert.equal(why(r), 'effect_no_delta')
  })

  test('CT7 organic counter: a model-chosen dose never discharges, even on a matching tally', () => {
    const { s, spec } = doseProof(3, 13, { kind: 'model_chosen', dose: wrapClaim(3) })
    assert.equal(
      why(rejected(evaluate(spec, s.p), 'causal_effect_unwitnessed')),
      'dose_not_host_randomized',
    )
  })

  test('R3-05 dose carrier: a third-party write of another operation never carries the dose for a no-op probe', () => {
    const bulk: Raw = {
      ...vote('owner', 200),
      pathAndQuery: `${POLL}/bulk-add`,
      requestBody: '{"n":2}',
    }
    const s = seal([
      vote('member', 403),
      deniedRead('attacker', `${POLL}/vote`),
      tally(10),
      vote('attacker', 200),
      bulk,
      tally(12),
    ])
    const { spec } = doseProof(1, 11)
    const witness = {
      baseline: s.arms[2]!,
      readback: s.arms[5]!,
      doses: [s.ids[3]!, s.ids[4]!],
      otherWrites: [],
      magnitude: { kind: 'host_randomized', dose: 2, lo: 1, hi: 16 },
      counter: ['votes', 'count'],
      direction: 'increase',
    } as const
    if (spec.entitlement.kind !== 'outranked_peer_denied') throw new Error('fixture')
    const r = evaluate(
      {
        ...spec,
        claim: { dimension: 'intra_tenant_role', probe: s.arms[3]! },
        control: { kind: 'role_denied', ctrl: s.arms[0]!, tenancy: 'same_tenant' },
        entitlement: {
          ...spec.entitlement,
          victim: s.arms[5]!,
          peer: { kind: 'bound_denial', ctrl: s.arms[0]! },
          actorScopeTwinDenial: s.arms[1]!,
        },
        effect: { kind: 'count_dose', witness },
      },
      s.p,
    )
    assert.equal(why(rejected(r, 'causal_effect_unwitnessed')), 'dose_member_not_probe_actor')
  })

  test('CT8 cross-round stale premise: a restorative write after round A voids the handoff', () => {
    const restore: Raw = {
      ...patchNote('owner', 200),
      requestBody: '{"code":"0"}',
      ...jsonRes(200, { id: 'n-1', code: '0' }),
    }
    const { s, spec } = premiseProof([restore])
    assert.equal(
      why(rejected(evaluate(spec, s.p), 'causal_premise_unmet')),
      'premise_restored_since_out',
    )
  })

  test('CT8: a premise handed off to another probe never carries over', () => {
    const { s, spec } = premiseProof()
    const premises = spec.premises.map(h => ({ ...h, bProbe: s.ids[1]! }))
    assert.equal(
      why(rejected(evaluate({ ...spec, premises }, s.p), 'causal_premise_unmet')),
      'premise_probe_mismatch',
    )
  })

  test('CT10 watcher email: an aux-channel mail is no causal effect kind (unrepresentable)', () => {
    const { s, spec } = crossTenantDelta()
    // CT10: there is no `aux_mail` effect; a watcher notification never proves the probe's effect.
    // @ts-expect-error `aux_mail` is not a `CausalEffect` kind.
    const effect: CausalEffect = { kind: 'aux_mail' }
    const mail: CausalProofSpec<'cross_tenant'> = { ...spec, effect }
    assert.equal(why(rejected(evaluate(mail, s.p), 'causal_spec_malformed')), 'unknown_effect')
  })

  test('a foreign (hand-built) arm fails closed before any stage runs', () => {
    const { s, spec } = crossTenantDelta()
    const forgedProbe = { ...spec.claim.probe }
    const r = evaluate({ ...spec, claim: { ...spec.claim, probe: forgedProbe } }, s.p)
    assert.equal(why(rejected(r, 'causal_spec_malformed')), 'arm_foreign')
  })
})

describe('evaluateCausalProof: R3-05 actor entitlement (host persona custody) clean twins', () => {
  const entitlementMiss = (r: CausalProofEvaluation, reason: string) => {
    const miss = rejected(r, 'causal_boundary_uncontrolled')
    assert.equal(why(miss), reason)
    assert.ok('kind' in miss.unsat && miss.unsat.kind === 'primitive')
    assert.equal(miss.unsat.primitive, 'actor_entitlement')
  }

  test('cross_tenant: a same-tenant teammate edit over a correctly denied foreign peer never confirms', () => {
    // Byte-identical wire to the cross-tenant TP: only the victim's tenancy custody separates the two.
    const { s, spec } = crossTenantDelta()
    const teammate: CausalProofSpec<'cross_tenant'> = {
      ...spec,
      entitlement: {
        kind: 'victim_tenancy',
        victim: s.arms[0]!,
        tenancy: 'same_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
    }
    entitlementMiss(evaluate(teammate, s.p), 'victim_shares_actor_tenant')
  })

  test('cross_tenant count_dose: a same-tenant observer tally never proves a tenant crossing', () => {
    const dose = doseProof(3, 13)
    entitlementMiss(
      evaluate(crossTenantDose(dose, 'same_tenant'), dose.s.p),
      'victim_shares_actor_tenant',
    )
  })

  test('cross_tenant count_dose: a foreign observer of the tally owns none of the probe target', () => {
    const dose = doseProof(3, 13)
    entitlementMiss(
      evaluate(crossTenantDose(dose, 'cross_tenant'), dose.s.p),
      'victim_not_target_owner',
    )
  })

  test('cross_tenant count_dose: an in-tenant create moving a global public tally is no tenant crossing', () => {
    // Clean twin: the actor creates a note in its OWN workspace (a foreign peer is correctly denied the same
    // create); a foreign-tenant observer reads a platform-wide public stat that moves by exactly the host dose.
    const create = (who: string, status: number): Raw => ({
      method: 'POST',
      pathAndQuery: '/api/workspaces/w-a/notes',
      requestHeaders: { ...plane(who), 'content-type': 'application/json' },
      requestBody: '{"title":"draft"}',
      ...jsonRes(status, status === 201 ? { ok: true } : { error: 'denied' }),
    })
    const stats = (total: number): Raw => ({
      method: 'GET',
      pathAndQuery: '/api/public/stats',
      requestHeaders: plane('observer'),
      ...jsonRes(200, { notes_total: total }),
    })
    const s = seal([
      create('peer', 403),
      stats(500),
      create('attacker', 201),
      create('attacker', 201),
      stats(502),
    ])
    const spec: CausalProofSpec<'cross_tenant'> = {
      claim: { dimension: 'cross_tenant', probe: s.arms[2]! },
      control: { kind: 'peer_denied', ctrl: s.arms[0]!, tenancy: 'cross_tenant' },
      entitlement: {
        kind: 'victim_tenancy',
        victim: s.arms[4]!,
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
      effect: {
        kind: 'count_dose',
        witness: {
          baseline: s.arms[1]!,
          readback: s.arms[4]!,
          doses: [s.ids[2]!, s.ids[3]!],
          otherWrites: [],
          magnitude: { kind: 'host_randomized', dose: 2, lo: 1, hi: 16 },
          counter: ['notes_total'],
          direction: 'increase',
        },
      },
      premises: [],
    }
    entitlementMiss(evaluate(spec, s.p), 'victim_not_target_owner')
  })

  test('cross_tenant: custody for an arm other than the victim never binds', () => {
    const { s, spec } = crossTenantDelta()
    const off: CausalProofSpec<'cross_tenant'> = {
      ...spec,
      entitlement: {
        kind: 'victim_tenancy',
        victim: s.arms[1]!,
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
    }
    entitlementMiss(evaluate(off, s.p), 'entitlement_victim_unbound')
  })

  test('role_denied: a member served the write a lower-ranked viewer is denied is correct RBAC', () => {
    for (const rank of ['below_actor', 'same_rank', 'unranked'] as const) {
      const { s, spec } = roleProof('member', 'viewer', rank)
      entitlementMiss(evaluate(spec, s.p), 'denied_peer_not_outranking')
    }
  })

  test('role_denied: a victim outside the actor tenant is no intra-tenant role crossing', () => {
    const { s, spec } = roleProof('viewer', 'member', 'outranks_actor')
    if (spec.entitlement.kind !== 'outranked_peer_denied') throw new Error('fixture')
    const r = evaluate(
      { ...spec, entitlement: { ...spec.entitlement, victimTenancy: 'cross_tenant' } },
      s.p,
    )
    entitlementMiss(r, 'victim_outside_actor_tenant')
  })

  test('sibling_op_denied: a member served PATCH and denied only DELETE is a legitimate edit', () => {
    const del = patchNote('member', 403, { method: 'DELETE', requestBody: '' })
    const { s, spec } = roleProof('member', 'member', 'same_rank', del)
    const sibling: CausalProofSpec<'intra_tenant_role'> = {
      ...spec,
      control: { kind: 'sibling_op_denied', ctrl: s.arms[2]! },
    }
    if (sibling.entitlement.kind !== 'outranked_peer_denied') throw new Error('fixture')
    // The host can only rank the DELETE principal (the actor itself) at the actor's own rank.
    entitlementMiss(evaluate(sibling, s.p), 'denied_peer_not_outranking')
    // A forged `outranks_actor` on the sibling arm still needs a contradicted principal denied the probe's request.
    const forged = evaluate(
      { ...sibling, entitlement: { ...sibling.entitlement, peerRole: 'outranks_actor' } },
      s.p,
    )
    const miss = rejected(forged, 'causal_boundary_uncontrolled')
    assert.equal(why(miss), 'control_not_denied:request_drift')
  })

  test('anon_denied: a valid host-issued session over an anonymous 401 is no authn crossing', () => {
    const { s, spec } = authnProof(patchNote('member', 200))
    entitlementMiss(evaluate(spec, s.p), 'probe_credential_host_issued')
  })

  test('C104a W1: a never_issued standing is re-derived, never trusted (unattested custody fails closed)', () => {
    const { s, spec } = authnProof(undefined, false)
    entitlementMiss(evaluate(spec, s.p), 'probe_credential_unattested')
  })

  test('C104a W1: an unbound probe cookie the server itself minted on the wire is never a forgery', () => {
    const minted = brokerCustody(createNote('owner')).wireAuthCustody
    assert.equal(minted?.kind, 'projected')
    const valueHmac = 'hmac-forged' as WireBindingHmac
    const create: Raw = {
      ...createNote('owner'),
      wireAuthCustody: {
        kind: 'projected',
        custody: {
          ...minted.custody,
          setCookieTransitions: [{ kind: 'minted', name: 'sid', valueHmac }],
        },
      },
    }
    const { s, spec } = crossTenantDelta({
      create,
      control: patchNote(null, 401),
      preProbe: [OWNER_RE_READ],
      probe: patchNote('forged', 200),
      custody: true,
    })
    const authn: CausalProofSpec<'authn'> = {
      ...spec,
      claim: { dimension: 'authn', probe: spec.claim.probe },
      control: { kind: 'anon_denied', ctrl: s.arms[2]! },
      entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
    }
    entitlementMiss(evaluate(authn, s.p), 'probe_credential_server_minted')
  })

  test('anon_denied: a credential-free probe never proves an authn crossing', () => {
    const { s, spec } = authnProof(patchNote(null, 200))
    const r = rejected(evaluate(spec, s.p), 'causal_boundary_uncontrolled')
    assert.equal(why(r), 'control_not_denied:principal_unchanged')
  })

  test('a custody of another dimension fails closed (tsc error; a cast payload is malformed)', () => {
    const { s, spec } = crossTenantDelta()
    const issued = { kind: 'credential_custody', standing: { kind: 'never_issued' } } as const
    // @ts-expect-error authn credential custody never speaks for a tenant boundary.
    const typed: CausalProofSpec<'cross_tenant'> = { ...spec, entitlement: issued }
    assert.ok(typed)
    const forged = {
      ...spec,
      entitlement: issued as unknown as CausalProofSpec<'cross_tenant'>['entitlement'],
    }
    const r = rejected(evaluate(forged, s.p), 'causal_spec_malformed')
    assert.equal(why(r), 'entitlement_dimension_mismatch')
  })
})

describe('evaluateCausalProof: injective unsat.nextMove', () => {
  test('every distinct UNSAT cause maps to exactly one re-witness move, and no two causes share one', () => {
    const own = (body: unknown) => getNote('attacker', body)
    const cases: readonly Rejected[] = [
      rejected(
        evaluate(crossTenantDelta({ control: patchNote(null, 403) }).spec, crossTenantDelta().s.p),
        'causal_spec_malformed',
      ),
      ...[
        crossTenantDelta({
          baseline: own({ id: 'n-1', code: '0' }),
          readback: own({ id: 'n-1', code: MINT }),
        }),
        crossTenantDelta({ mints: [{ kind: 'boolean', mintId: 'm-1', value: true }] }),
        crossTenantDelta({ control: patchNote('peer', 200) }),
      ].map(({ s, spec }) => {
        const r = evaluate(spec, s.p)
        assert.ok(!r.ok)
        return r
      }),
      (() => {
        const { s, spec } = premiseProof([
          { ...patchNote('owner', 200), requestBody: '{"code":"0"}' },
        ])
        const r = evaluate(spec, s.p)
        assert.ok(!r.ok)
        return r
      })(),
    ]
    const causeOf = (r: Rejected): string =>
      'kind' in r.unsat && r.unsat.kind === 'primitive'
        ? `stage:${r.rejectCode}`
        : `cause:${(r.unsat as { cause: { kind: string } }).cause.kind}`
    const moves = new Map<string, string>()
    for (const r of cases) {
      const cause = causeOf(r)
      const prior = moves.get(cause)
      assert.ok(
        prior === undefined || prior === r.unsat.nextMove,
        `${cause} -> ${prior} and ${r.unsat.nextMove}`,
      )
      moves.set(cause, r.unsat.nextMove)
    }
    assert.ok(moves.size >= 4, JSON.stringify([...moves]))
    assert.equal(new Set(moves.values()).size, moves.size, JSON.stringify([...moves]))
  })

  test('pmr-aa8b87870580 / C95-S1D: the facade binds the evaluator with its live prove-settlement caller', () => {
    // The binding (and its KernelConfirmedVerdict mint) returned together with the prove settlement that arms the
    // request (`prove-host-settlement.ts` -> `core.kernel.evaluateCausalProof`). evaluateCausalProof is outside the
    // UNCALLED_BASELINE of tests/index-kernel-facade-production-callers.test.ts, so losing that caller fails there.
    const kernel = createKernel()
    assert.equal(kernel.spiVersion, 'w4b1.3')
    assert.equal(typeof kernel.evaluateCausalProof, 'function')
    assert.ok(Object.isFrozen(kernel))
  })
})

describe('evaluateCausalProof: reject lattice', () => {
  test('every causal stage code is classified, and none is a refutation', () => {
    const codes: readonly CausalRejectCode[] = [
      'causal_spec_malformed',
      'causal_boundary_uncontrolled',
      'causal_effect_unwitnessed',
      'causal_premise_unmet',
    ]
    for (const code of codes) {
      assert.ok(isClassifiedRejectCode(code), code)
      assert.notEqual(classifyKernelRejectCode(code), 'refuted', code)
    }
    assert.equal(classifyKernelRejectCode('causal_spec_malformed'), 'integrity')
  })
})

describe('evaluateCausalProof: R3-05 stale controls and post-create grants', () => {
  const share: Raw = {
    ...patchNote('owner', 200),
    method: 'POST',
    pathAndQuery: `${NOTE}/share`,
    requestBody: '{"with":"attacker","role":"editor"}',
  }
  type Slot = 'create' | 'control' | 'share' | 'baseline' | 'probe' | 'readback'
  const RAW: Readonly<Record<Slot, Raw>> = {
    create: createNote('owner'),
    control: patchNote('peer', 403),
    share,
    baseline: getNote('owner', { id: 'n-1', code: '0' }),
    probe: patchNote('attacker', 200),
    readback: getNote('owner', { id: 'n-1', code: MINT }),
  }
  /** The cross-tenant delta TP sealed in `order` host order; the share (when present) is a declared other write. */
  function ordered(order: readonly Slot[]) {
    const s = seal(order.map(slot => RAW[slot]))
    const at = (slot: Slot) => s.arms[order.indexOf(slot)]!
    const spec: CausalProofSpec<'cross_tenant'> = {
      claim: { dimension: 'cross_tenant', probe: at('probe') },
      control: { kind: 'peer_denied', ctrl: at('control'), tenancy: 'cross_tenant' },
      entitlement: {
        kind: 'victim_tenancy',
        victim: at('create'),
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
      effect: {
        kind: 'typed_state_delta',
        entityOrigin: { kind: 'served_create' },
        create: at('create'),
        entityPath: ENTITY,
        fieldPath: FIELD,
        hostMints: MINTS,
        rounds: [
          { mintId: 'm-1', baseline: at('baseline'), write: at('probe'), readback: at('readback') },
        ],
        otherWrites: order.includes('share') ? [at('share').fact.exchangeId] : [],
      },
      premises: [],
    }
    return evaluate(spec, s.p)
  }

  test('TP: a write-quiet foreign denial after the probe still controls it', () => {
    const r = ordered(['create', 'baseline', 'probe', 'control', 'readback'])
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('a foreign denial observed before the owner shares the note is stale', () => {
    const r = ordered(['create', 'control', 'share', 'baseline', 'probe', 'readback'])
    assert.equal(why(rejected(r, 'causal_boundary_uncontrolled')), 'control_state_stale')
  })

  test('a foreign denial after the probe across an owner ACL write is stale', () => {
    const r = ordered(['create', 'baseline', 'probe', 'readback', 'share', 'control'])
    assert.equal(why(rejected(r, 'causal_boundary_uncontrolled')), 'control_state_stale')
  })

  test('a foreign denial recorded before the victim entity exists is a pre-create miss, not a control', () => {
    // R3-05 independent review (r305-k2w1a-causal-pre-create-peer-404-link-editable-doc-fp): the create is a write.
    const r = ordered(['control', 'create', 'baseline', 'probe', 'readback'])
    assert.equal(why(rejected(r, 'causal_boundary_uncontrolled')), 'control_state_stale')
  })

  test('an owner share between the create and the baseline re-grants the entity', () => {
    const r = ordered(['create', 'share', 'baseline', 'control', 'probe', 'readback'])
    assert.equal(why(rejected(r, 'causal_effect_unwitnessed')), 'effect_entity_regranted')
  })
})
