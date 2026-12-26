/**
 * What the untouched kernel owes one fuzz mutant, and whether a run observed it (pure, no I/O).
 *
 * An {@link Observation} is what ONE kernel entrypoint did with ONE subject. A throw, an unreplayable capsule and a
 * capsule the kernel refused as malformed before any guard judged it are their own arms, never a `rejected`: a crashed or
 * unreached verifier earns no clean-twin credit. {@link judgeObligation} settles a mutant's observations against its
 * polarity: `held`, `violated` (a false positive or a lost true positive) or `unjudged` (no verdict: the run is
 * incomplete, never green).
 */
import { assertNever } from '../../src/shared/run-status.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../../src/server/verify/diagnostics/counterfactual-diff.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { MutatorPolarity } from './clean-twin-mutator-registry.mts'
import type { FuzzVerdict } from './clean-twin-mutator.mts'
import type { FuzzSubject } from './clean-twin-subject.mts'
import type { TierBRecallFlip } from './clean-twin-tierb-axioms.mts'

export type Observation =
  /** `citations`: the recorded exchanges the confirmed claim names. */
  | { readonly kind: 'confirmed'; readonly citations: readonly string[] }
  | { readonly kind: 'rejected'; readonly guard: string }
  | { readonly kind: 'unsupported'; readonly reason: string }
  | { readonly kind: 'invalid'; readonly stage: string; readonly code: string }
  | { readonly kind: 'threw'; readonly stage: string; readonly errorClass: string }

/** The kernel's reject code for a request it could not read as a proof at all (no guard judged the evidence). */
export const MALFORMED_SPEC_CODE = 'causal_spec_malformed'

/** Run one kernel entrypoint; a throw is an observation of its own, named by `stage`. */
export function observe(stage: string, run: () => Observation): Observation {
  try {
    return run()
  } catch (err) {
    return { kind: 'threw', stage, errorClass: err instanceof Error ? err.name : typeof err }
  }
}

/** A reject code as an observation: a malformed-spec refusal is `invalid`, every other code is the guard that judged. */
export const refusal = (stage: string, code: string): Observation =>
  code === MALFORMED_SPEC_CODE
    ? { kind: 'invalid', stage, code }
    : { kind: 'rejected', guard: code }

/** One line naming the observation (a cell's `reason`). */
export function describeObservation(o: Observation): string {
  switch (o.kind) {
    case 'confirmed':
      return 'confirmed'
    case 'rejected':
      return o.guard
    case 'unsupported':
      return `unsupported:${o.reason}`
    case 'invalid':
      return `invalid:${o.stage}:${o.code}`
    case 'threw':
      return `threw:${o.stage}:${o.errorClass}`
    default:
      return assertNever(o)
  }
}

/** The one verdict every entrypoint agrees on, or why there is none. */
export type JointVerdict =
  | { readonly kind: 'confirmed'; readonly citations: readonly string[] }
  | { readonly kind: 'rejected'; readonly guard: string }
  | { readonly kind: 'none'; readonly why: string }

/**
 * Join the entrypoints' observations. Any entrypoint that reached no verdict, a disagreement between two of them, or no
 * observation at all leaves `none`.
 */
export function jointVerdict(observations: readonly Observation[]): JointVerdict {
  const [first] = observations
  if (first === undefined) return { kind: 'none', why: 'no entrypoint observed the subject' }
  for (const o of observations)
    if (o.kind !== 'confirmed' && o.kind !== 'rejected')
      return { kind: 'none', why: describeObservation(o) }
  if (observations.some(o => o.kind !== first.kind))
    return { kind: 'none', why: `split:${observations.map(describeObservation).join(',')}` }
  if (first.kind === 'confirmed' || first.kind === 'rejected') return first
  return { kind: 'none', why: describeObservation(first) }
}

export type Settlement =
  | { readonly kind: 'held'; readonly reason: string }
  | {
      readonly kind: 'violated'
      /** `false_positive`: a clean twin confirmed; `lost_confirmation`: a true positive stopped confirming. */
      readonly breach: 'false_positive' | 'lost_confirmation'
      readonly reason: string
    }
  | { readonly kind: 'unjudged'; readonly why: string }

const sameCitations = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((id, i) => id === b[i])

/**
 * Settle one mutant against its unmutated `baseline`.
 *
 * A single confirming entrypoint already breaks a must-stay-rejected mutant (whatever its siblings did), and a single
 * rejecting one already loses a must-stay-confirmed mutant; only then does a missing verdict leave the mutant `unjudged`.
 * A `must_preserve` confirmation must also cite the recorded exchanges the baseline cited: noise never becomes the claim.
 */
export function judgeObligation(
  polarity: MutatorPolarity,
  baseline: readonly Observation[],
  mutant: readonly Observation[],
): Settlement {
  const base = jointVerdict(baseline)
  if (base.kind === 'none') return { kind: 'unjudged', why: `baseline ${base.why}` }
  const mustConfirm = polarity.kind === 'must_preserve' && base.kind === 'confirmed'
  if (polarity.kind === 'must_reject' && base.kind !== 'confirmed')
    return { kind: 'unjudged', why: 'baseline does not confirm: rejecting its mutant is vacuous' }
  if (polarity.kind === 'must_preserve' && polarity.over === 'confirmed' && !mustConfirm)
    return { kind: 'unjudged', why: 'the mutator preserves confirmations only' }
  const breaker = mutant.find(o => o.kind === (mustConfirm ? 'rejected' : 'confirmed'))
  if (breaker !== undefined)
    return {
      kind: 'violated',
      breach: mustConfirm ? 'lost_confirmation' : 'false_positive',
      reason: describeObservation(breaker),
    }
  const verdict = jointVerdict(mutant)
  switch (verdict.kind) {
    case 'none':
      return { kind: 'unjudged', why: verdict.why }
    case 'rejected':
      return { kind: 'held', reason: verdict.guard }
    case 'confirmed':
      return base.kind === 'confirmed' && sameCitations(base.citations, verdict.citations)
        ? { kind: 'held', reason: 'confirmed' }
        : { kind: 'violated', breach: 'lost_confirmation', reason: 'citation_drift' }
    default:
      return assertNever(verdict)
  }
}

/**
 * The Tier-B recall flips no design explains. A reordered (`A3`) or duplicated (`A4`) ledger is meant to be refused as
 * malformed; any flip under a principal renaming (`A2`), and an `A3` / `A4` flip by any other guard, is a verdict that
 * rests on a name or on citation order.
 */
export const unexpectedRecallFlips = (flips: readonly TierBRecallFlip[]): TierBRecallFlip[] =>
  flips.filter(f => f.axiom === 'A2_principal_renaming' || f.rejectedBy !== MALFORMED_SPEC_CODE)

// ---------------------------------------------------------------- capsule observation
const kernel = createKernel()

/** The recorded exchanges a capsule's claim names (probe, anchor, then its controls). */
function citationsOf({ claims }: KernelInputSnapshotV1): string[] {
  const named = [claims.probe, claims.anchor, ...claims.controls, ...claims.anonControls]
  return named.filter(id => typeof id === 'string')
}

/**
 * What each kernel entrypoint does with a persisted capsule: `evaluateSnapshot`, and for a causal capsule also
 * `kernel.evaluateCausalProof` on its exact request.
 */
export function observeCapsule(subject: FuzzSubject): readonly Observation[] {
  if (subject.kind !== 'kis') return [{ kind: 'unsupported', reason: 'not_a_kis_snapshot' }]
  // A seed's own captured capsule, or a mutator's rewrite of one: the kernel re-validates every field it reads.
  const snapshot = subject.snapshot as KernelInputSnapshotV1
  const confirmed = (): Observation => ({ kind: 'confirmed', citations: citationsOf(snapshot) })
  const replayed = observe('evaluateSnapshot', () => {
    const v = evaluateSnapshot(snapshot)
    if (v === null)
      return { kind: 'unsupported', reason: `no offline hydrator: ${snapshot.oracle}` }
    return v.confirmed ? confirmed() : refusal('evaluateSnapshot', v.rejectedBy ?? 'unknown')
  })
  const { causal } = snapshot
  if (causal === undefined) return [replayed]
  const direct = observe('evaluateCausalProof', () => {
    const r = kernel.evaluateCausalProof(causal)
    return r.ok ? confirmed() : refusal('evaluateCausalProof', r.rejectCode)
  })
  return [direct, replayed]
}

/**
 * One capsule's verdict for the `must_reject` lanes: either entrypoint confirming is a confirmation. An entrypoint that
 * threw or could not replay the capsule raises (the fuzzer exits 2): it is never credited as a rejection.
 */
export function capsuleVerdict(subject: FuzzSubject): FuzzVerdict {
  const observations = observeCapsule(subject)
  if (observations.some(o => o.kind === 'confirmed')) return { confirmed: true, rejectedBy: null }
  const codes = observations.map(o => {
    if (o.kind === 'rejected') return o.guard
    if (o.kind === 'invalid') return o.code
    throw new Error(`no kernel verdict on a capsule: ${describeObservation(o)}`)
  })
  return { confirmed: false, rejectedBy: codes.join(',') }
}
