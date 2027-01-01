/**
 * C95 K2-W2: auth-lifecycle Wave-2 causal adapters (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). Same contract as `./non-authz-causal-adapter.ts`: family gates only veto, and the only confirm is an
 * `evaluateCausalProof` discharge of the composed `authn` spec on the same sealed projection.
 *
 *  - `temporal_revocation` (composes, `authn`): lives in the pure sibling `./temporal-revocation-adapter.ts`
 *    (2B-Pre-4k3), re-exported here for the sealer; that module imports nothing from this one (acyclic).
 *  - `jwt_oauth_bypass` (composes, `authn`): a host-forged wire JWT is the probe's SOLE credential atom in its declared
 *    carrier. Any other credential header (`ambient_credential_present`) or any extra atom in the carrier may be what
 *    the server authenticated (C-44: a query / body slot token rides beside no credential header at all). On a discharged spec the pure sibling `./jwt-forgery-gate.ts` (P2-2B-2) judges the
 *    forgery custody: an unserved JWS whose JOSE structure witnesses the technique, and a same-request garbage-token
 *    control that is auth-denied (a non-401/403 denial only when proven leak-free). A repeated header name fails
 *    fact-graph integrity before any adapter runs (QA-36471066E n1).
 *  - `mixed_op_race` (`effect_controlled`): >= 2 distinct sealed racers with lossless raw request bodies are exactly the
 *    leaf's burst slots and the cited twin arms its sequential slots; every slot outcome, whole readback document and
 *    (single winner) slot canary custody is read off the sealed wire, never taken from the leaf input. The leaf judges the race against its
 *    sequential single-winner twin (no principal boundary: the twin is the control). QA-36471066E n4: every tick, span,
 *    request text and read classification the leaf reads is its sealed exchange's own (host order stamps, request line).
 */
import { credentialHeaderEntries } from '../../support/request-credentials.ts'
import {
  foldSealedOutcome,
  slotRequestOf,
  type CustodyArm,
  type FactEvidenceProjection,
  type TypedOutcome,
} from '../../support/typed-outcome.ts'
import {
  isRequestSlot,
  jwsIn,
  readJws,
  readRequestSlot,
  requestSlotJws,
  type JwtWireCarrier,
} from '../../support/jwt-wire-carrier.ts'
import { boundedCanonicalEqual } from '../../support/bounded-json-walk.ts'
import type {
  CanaryRaceSlot,
  RaceReadback,
  RaceRun,
  RaceSlot,
} from '../effects/event-plane-race-effect.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type DimensionBoundedEffect,
} from '../evaluator.ts'
import type { NegControl } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import {
  adapterMiss,
  armsForeign,
  assertNever,
  requestCarries,
  type CausalAdapterEvaluation,
} from './non-authz-causal-adapter.ts'
import {
  carrierLine,
  companionsAblated,
  jwtForgeryGate,
  unbaselinedForgeryMiss,
  type WireJwtForgery,
} from './jwt-forgery-gate.ts'
import {
  losslessBody,
  sealedBody,
  stampsOf,
  targetOrderUncovered,
  type MixedOpRaceEvidence,
} from './mixed-op-race-target-order.ts'
import { requestLine } from './temporal-revocation-adapter.ts'

export {
  adaptTemporalRevocation,
  mapRevocationScope,
  type RevocationScope,
  type TemporalRevocationEvidence,
} from './temporal-revocation-adapter.ts'
export type {
  ColdRestartAttestation,
  TemporalRestartBoundary,
} from './temporal-revocation-restart.ts'

// ---- jwt_oauth_bypass ----

export type { JwtTokenCustody, LegacyJwtTamperKind, WireJwtForgery } from './jwt-forgery-gate.ts'
export type { JwtWireCarrier as WireJwtCarrier } from '../../support/jwt-wire-carrier.ts'

export interface JwtOauthBypassEvidence {
  readonly family: 'jwt_oauth_bypass'
  readonly probe: CustodyArm
  /** CC0405-D3: the genuine credential's served request every round is judged against (a read effect names the same arm). */
  readonly baseline: CustodyArm
  readonly carrier: JwtWireCarrier
  readonly forgery: WireJwtForgery
  readonly control: NegControl<'authn'>
  /** A forged write's effect, or (2B-Pre-2k2) the forged read of a host-issued baseline's private leaf. */
  readonly effect:
    | CausalEffect
    | Extract<DimensionBoundedEffect, { readonly kind: 'baseline_private_leaf_read' }>
  readonly premises: readonly PremiseHandoff[]
}

/** The evaluator's own discharge of a forged round, before the forgery gate: never a confirmation by itself. */
function dischargeForgedJwt(
  e: Omit<JwtOauthBypassEvidence, 'baseline'>,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const fam = 'jwt_oauth_bypass'
  const unowned = armsForeign(p, fam, [e.probe], [])
  if (unowned !== null) return unowned
  if (e.forgery.kind !== 'host_forged' || e.forgery.token.length === 0)
    return adapterMiss(
      'causal_boundary_uncontrolled',
      fam,
      'jwt_not_host_forged',
      'host_forge_credential',
    )
  const slot = isRequestSlot(e.carrier) ? e.carrier : null
  const carried = carriedTokenGap(p, e.probe, e.carrier, e.forgery)
  if (carried !== null)
    return adapterMiss('causal_boundary_uncontrolled', fam, carried, 'isolate_credential_atom')
  return evaluateCausalProof(
    {
      claim: { dimension: 'authn', probe: e.probe },
      control: e.control,
      entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
      effect: e.effect,
      premises: e.premises,
    },
    p,
    slot,
  )
}

/**
 * CC0405-D3: a recorded write request that cites no genuine baseline (the live type has no such form) never confirms: an
 * evaluator miss keeps its own reason, and a discharged round is refused by `unbaselinedForgeryMiss`.
 */
export function refuseUnbaselinedJwt(
  e: Omit<JwtOauthBypassEvidence, 'baseline'>,
  p: FactEvidenceProjection,
): Extract<CausalAdapterEvaluation, { readonly ok: false }> {
  const r = dischargeForgedJwt(e, p)
  if (!r.ok) return r
  if (e.forgery.kind !== 'host_forged')
    return adapterMiss(
      'causal_boundary_uncontrolled',
      'jwt_oauth_bypass',
      'jwt_not_host_forged',
      'host_forge_credential',
    )
  const { probe, carrier, forgery, control } = e
  const anon = control.kind === 'anon_denied' ? control.ctrl : null
  return unbaselinedForgeryMiss(p, { probe, carrier, forgery, anon, withheld: null, canary: null })
}

export function adaptJwtOauthBypass(
  e: JwtOauthBypassEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const fam = 'jwt_oauth_bypass'
  const r = dischargeForgedJwt(e, p)
  // P2-2A6: judged on a discharged spec only, so every evaluator miss keeps its own typed reason.
  if (!r.ok || e.forgery.kind !== 'host_forged') return r
  const leaf = e.effect.kind === 'baseline_private_leaf_read' ? e.effect : null
  const gateAs = (forgery: typeof e.forgery) =>
    jwtForgeryGate(p, {
      probe: e.probe,
      carrier: e.carrier,
      forgery,
      anon: e.control.kind === 'anon_denied' ? e.control.ctrl : null,
      baseline: leaf?.baseline ?? e.baseline,
      withheld: leaf?.withheld ?? null,
      canary: leaf?.canary ?? null,
    })
  const gate = gateAs(e.forgery)
  if (gate !== null) return gate
  // The wire token, never the script's `tamperKind` label, decides `alg_none`: a token whose JOSE header does not
  // unambiguously name a non-`none` alg must ALSO witness `alg_none` (a strict conjunction, never a relabelled accept).
  if (e.forgery.technique !== 'alg_none' && readJws(e.forgery.token)?.unsecured === false) return r
  const unsecured =
    e.forgery.technique === 'alg_none' ? null : gateAs({ ...e.forgery, technique: 'alg_none' })
  if (unsecured !== null) return unsecured
  // `alg_none` forges only against a signed genuine baseline JWS (an unsigned one makes it the app's own scheme), and
  // only a private-leaf read's baseline is the probe's own request: a write probe's `alg_none` fails closed.
  if (leaf === null)
    return adapterMiss(
      'causal_boundary_uncontrolled',
      fam,
      'alg_none_baseline_uncited',
      'cite_projected_arms',
    )
  return r
}

/**
 * Why the forged token is not the probe's one credential, alone in its declared carrier (`null`: it is). A header
 * carrier is the sole credential header atom, or (CC0405-D3) rides beside companion cookies the invalid-credential
 * control ablates (`companionsAblated`); a query / body slot (C-44) rides beside no credential header at all, reads
 * losslessly (a repeated key is ambiguous) and holds the request's only copy of the token. On every carrier no header
 * (S3-D: of any name, credential or not), query or body part carries a second distinct JWS the server may have verified
 * instead.
 */
function carriedTokenGap(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  carrier: JwtWireCarrier,
  forgery: Extract<WireJwtForgery, { readonly kind: 'host_forged' }>,
): 'ambient_credential_present' | 'carrier_atom_mismatch' | 'carrier_plane_ambiguous' | null {
  const { token } = forgery
  const entries = credentialHeaderEntries(probe.fact)
  const request = slotRequestOf(p, probe)
  if (isRequestSlot(carrier)) {
    if (entries.length !== 0) return 'ambient_credential_present'
    const slot = readRequestSlot(carrier, request)
    if (slot.kind === 'ambiguous') return 'carrier_plane_ambiguous'
    if (slot.kind === 'absent' || slot.token !== token) return 'carrier_atom_mismatch'
    if (slot.rest.includes(token)) return 'carrier_plane_ambiguous'
  } else if (!companionsAblated(p, probe, carrier, forgery)) {
    if (entries.length !== 1) return 'ambient_credential_present'
    const [name, value] = entries[0]!
    const [wantName, wantValue] = carrierLine(carrier, token)
    if (name.trim().toLowerCase() !== wantName || value.trim() !== wantValue)
      return 'carrier_atom_mismatch'
  }
  // Every credential header was read whole above; every other header is read for a JWS of its own.
  const read = new Set(entries.map(([n]) => n))
  const besides = Object.entries(probe.fact.requestHeaders).filter(([n]) => !read.has(n))
  const carried = [
    ...requestSlotJws(request).map(j => j.token),
    ...besides.flatMap(([, value]) => jwsIn(value)),
  ]
  return carried.every(t => t === token) ? null : 'carrier_plane_ambiguous'
}

// ---- mixed_op_race ----

export type { MixedOpRaceEvidence } from './mixed-op-race-target-order.ts'

/** Two outcome readings agree on everything the race leaf reads (kind, status, a refusal's well-formedness). */
function sameReading(a: TypedOutcome, b: TypedOutcome): boolean {
  if (a.kind !== b.kind || a.status !== b.status) return false
  return a.kind !== 'refused' || (b.kind === 'refused' && a.wellFormed === b.wellFormed)
}

/**
 * The run's slots are exactly `arms` in order, each reading its outcome off the sealed wire, and (QA-F25EF5CEB) each
 * slot's `requestText` is its sealed whole request body, never caller bytes.
 */
function slotsSealed(
  p: FactEvidenceProjection,
  slots: readonly RaceSlot[],
  arms: readonly CustodyArm[],
): boolean {
  return (
    slots.length === arms.length &&
    slots.every((slot, i) => {
      const arm = arms[i]
      if (arm === undefined || slot.id !== arm.fact.exchangeId) return false
      if (sealedBody(p, arm) !== slot.requestText) return false
      // QA-36471066E n4: the slot span is the sealed host order of its own exchange.
      const h = stampsOf(arm)
      if (h === null || slot.sentTick !== h.sent || slot.doneTick !== h.done) return false
      const sealed = foldSealedOutcome(p.view, arm.ref)
      return sealed.kind !== 'unsealed' && sameReading(sealed.outcome, slot.outcome)
    })
  )
}

/**
 * QA-F25EF5CEB: one declared `operationKey` is one sealed operation (the leaf's twin coverage reads the declared key),
 * and a conserved-quantity twin sends exactly the burst's sealed request bodies (no canary sets them apart).
 */
function slotRequestsConsistent(p: FactEvidenceProjection, e: MixedOpRaceEvidence): boolean {
  const inv = e.race.invariant
  const runs: readonly (readonly [readonly RaceSlot[], readonly CustodyArm[]])[] = [
    [inv.burst.slots, e.racers],
    ...inv.sequential.map((run, i) => [run.slots, e.twins[i] ?? []] as const),
  ]
  const declared = new Map<string, string>()
  const sealedOps = new Map<string, string>()
  for (const [slots, arms] of runs)
    for (const [i, slot] of slots.entries()) {
      const op = arms[i]?.fact.operationKey
      if (op === undefined) return false
      if ((declared.get(slot.operationKey) ?? op) !== op) return false
      if ((sealedOps.get(op) ?? slot.operationKey) !== slot.operationKey) return false
      declared.set(slot.operationKey, op)
      sealedOps.set(op, slot.operationKey)
    }
  if (inv.kind !== 'conserved_quantity') return true
  const bodies = (arms: readonly CustodyArm[]) =>
    JSON.stringify(arms.map(a => sealedBody(p, a) ?? '').sort())
  return e.twins.every(t => bodies(t) === bodies(e.racers))
}

/**
 * A whole readback's document is the sealed exchange's own complete JSON response, never a last-wins fold of a
 * repeated key (truncated / unobserved readbacks are the leaf's to fail closed). QA-36471066E n4: the readback is a
 * sealed decoded read, its request text is the sealed request line, and its tick is the stamp that brackets the run
 * fail-closed: a baseline's done (it finished before any slot was sent), a settled read's sent (it began after).
 */
function readbackSealed(
  p: FactEvidenceProjection,
  r: RaceReadback,
  edge: 'done' | 'sent',
  arm: CustodyArm | undefined,
): boolean {
  if (r.kind === 'unobserved') return true
  if (arm === undefined || !p.owns(arm) || arm.fact.exchangeId !== r.id) return false
  const h = stampsOf(arm)
  if (h === null || r.tick !== h[edge]) return false
  if (r.kind === 'truncated') return true
  const op = p.view.decodedOperation(arm.ref)
  if (!op.ok || !op.value.isReadOperation || requestLine(p, arm) !== r.requestText) return false
  if (p.view.envelope(arm.ref).kind !== 'complete') return false
  const walked = p.view.walkPayload(arm.ref, 'response', '')
  if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted') return false
  const json = p.view.responseJson(arm.ref)
  return (
    !('kind' in json) &&
    r.document.kind === 'json' &&
    boundedCanonicalEqual(p.view.read(json), r.document.root)
  )
}

/**
 * QA-36471066E n4: every run's readbacks and every declared other write are sealed arms. An other write's tick is its
 * sealed send stamp, its request text its sealed request line, and its whole sealed span lies outside every run's
 * outer span (baseline sent .. settled done); the runs' outer spans are pairwise disjoint too.
 */
function leafSpansUnbound(p: FactEvidenceProjection, e: MixedOpRaceEvidence): boolean {
  const byId = new Map(e.leafArms.map(a => [a.fact.exchangeId, a] as const))
  const inv = e.race.invariant
  const runs: readonly RaceRun<RaceSlot>[] = [inv.burst, ...inv.sequential]
  const armOf = (r: RaceReadback) => (r.kind === 'unobserved' ? undefined : byId.get(r.id))
  const spans: (readonly [number, number])[] = []
  for (const run of runs) {
    const [b, a] = [armOf(run.baseline), armOf(run.settled)]
    if (!readbackSealed(p, run.baseline, 'done', b)) return true
    if (!readbackSealed(p, run.settled, 'sent', a)) return true
    const [hb, ha] = [b && stampsOf(b), a && stampsOf(a)]
    if (hb && ha) spans.push([hb.sent, ha.done])
  }
  const disjoint = (lo: number, hi: number) => (s: readonly [number, number]) =>
    hi < s[0] || lo > s[1]
  if (spans.some(([lo, hi], i) => spans.some((s, j) => j > i && !disjoint(lo, hi)(s)))) return true
  return !e.race.otherWrites.every(w => {
    const arm = byId.get(w.id)
    const h = arm && p.owns(arm) ? stampsOf(arm) : null
    if (arm === undefined || h === null || w.tick !== h.sent) return false
    return requestLine(p, arm) === w.requestText && spans.every(disjoint(h.sent, h.done))
  })
}

/** Each slot canary rides its own slot's sealed request and no other slot's (wire custody of the winner mark). */
function canariesIsolated(
  p: FactEvidenceProjection,
  run: RaceRun<CanaryRaceSlot>,
  arms: readonly CustodyArm[],
): boolean {
  return run.slots.every((slot, i) =>
    arms.every((arm, j) => requestCarries(p, arm, slot.canary.value) === (i === j)),
  )
}

/**
 * The leaf's burst and sequential twins are exactly the cited sealed slots, each outcome the sealed wire's own reading,
 * every whole readback the sealed response document, and (single winner) every canary rides only its own slot.
 */
function raceUnbound(p: FactEvidenceProjection, e: MixedOpRaceEvidence): boolean {
  const inv = e.race.invariant
  const runs: readonly (readonly [RaceRun<RaceSlot>, readonly CustodyArm[]])[] = [
    [inv.burst, e.racers],
    ...inv.sequential.map((run, i): [RaceRun<RaceSlot>, readonly CustodyArm[]] => [
      run,
      e.twins[i] ?? [],
    ]),
  ]
  if (e.twins.length !== inv.sequential.length) return true
  if (!runs.every(([run, arms]) => slotsSealed(p, run.slots, arms))) return true
  if (leafSpansUnbound(p, e)) return true
  switch (inv.kind) {
    case 'single_winner':
      return (
        !canariesIsolated(p, inv.burst, e.racers) ||
        !inv.sequential.every((run, i) => canariesIsolated(p, run, e.twins[i] ?? []))
      )
    case 'conserved_quantity':
      return false
    default:
      return assertNever(inv)
  }
}

/**
 * PPIR-W0: the quiet-window floor. Every unnamed poisoning ledger exchange (a write, a redirect, a `Set-Cookie` or
 * statusless read) is host-stamped and its whole sealed span lies outside every run's outer span (baseline sent ..
 * settled done; an unstamped or unobserved bound is unbounded). An unstamped exchange cannot be excluded: it intrudes.
 */
function windowsIntruded(e: MixedOpRaceEvidence): boolean {
  const byId = new Map(e.leafArms.map(a => [a.fact.exchangeId, a] as const))
  const stamp = (r: RaceReadback) => {
    const arm = r.kind === 'unobserved' ? undefined : byId.get(r.id)
    return arm === undefined ? null : stampsOf(arm)
  }
  const inv = e.race.invariant
  const spans = [inv.burst, ...inv.sequential].map(
    run => [stamp(run.baseline)?.sent ?? -Infinity, stamp(run.settled)?.done ?? Infinity] as const,
  )
  return e.ledgerWrites.some(w => {
    const h = stampsOf(w)
    return h === null || spans.some(([lo, hi]) => !(h.done < lo || h.sent > hi))
  })
}

export function adaptMixedOpRace(
  e: MixedOpRaceEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const fam = 'mixed_op_race'
  const cited = [...e.racers, ...e.twins.flat(), ...e.leafArms, ...e.ledgerWrites]
  const unowned = armsForeign(p, fam, cited, [])
  if (unowned !== null) return unowned
  const ids = [...e.racers, ...e.twins.flat()].map(r => r.fact.exchangeId)
  if (ids.some((id, i) => ids.indexOf(id) !== i))
    return adapterMiss('causal_spec_malformed', fam, 'racers_not_distinct', 'cite_projected_arms')
  // QA-F25EF5CEB: every twin slot too (a lossy twin may hide the request that made it serial).
  if (![...e.racers, ...e.twins.flat()].every(r => losslessBody(p, r)))
    return adapterMiss(
      'causal_effect_unwitnessed',
      fam,
      'racer_body_lossy',
      'capture_lossless_body',
    )
  if (raceUnbound(p, e) || !slotRequestsConsistent(p, e))
    return adapterMiss('causal_spec_malformed', fam, 'race_unbound', 'cite_projected_arms')
  if (windowsIntruded(e))
    return adapterMiss(
      'causal_effect_unwitnessed',
      fam,
      'intervening_mutations_not_excluded',
      'cite_projected_arms',
    )
  const r = evaluateCausalProof(
    {
      boundary: 'effect_controlled',
      probe: e.racers[0],
      effect: { kind: 'mixed_op_race', input: e.race },
      premises: e.premises,
    },
    p,
  )
  // Judged on a discharged spec only, so every leaf miss keeps its own typed reason.
  return r.ok && targetOrderUncovered(p, e)
    ? adapterMiss(
        'causal_boundary_uncontrolled',
        fam,
        'sequential_order_uncovered',
        'cite_projected_arms',
      )
    : r
}
