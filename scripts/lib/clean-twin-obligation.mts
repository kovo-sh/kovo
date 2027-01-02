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
import { evaluateSnapshot } from '../../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  type KernelInputSnapshotV1,
  type KisStoreLike,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../../src/server/verify/replay/kis-v3-store-codec.ts'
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
  /** `split`: every entrypoint reached a verdict, but not the same one. */
  | { readonly kind: 'none'; readonly cause: 'split' | 'no_verdict'; readonly why: string }

/**
 * Join the entrypoints' observations. Any entrypoint that reached no verdict, a disagreement between two of them, or no
 * observation at all leaves `none`.
 */
export function jointVerdict(observations: readonly Observation[]): JointVerdict {
  const [first] = observations
  if (first === undefined)
    return { kind: 'none', cause: 'no_verdict', why: 'no entrypoint observed the subject' }
  for (const o of observations)
    if (o.kind !== 'confirmed' && o.kind !== 'rejected')
      return { kind: 'none', cause: 'no_verdict', why: describeObservation(o) }
  if (observations.some(o => o.kind !== first.kind))
    return {
      kind: 'none',
      cause: 'split',
      why: `split:${observations.map(describeObservation).join(',')}`,
    }
  if (first.kind === 'confirmed' || first.kind === 'rejected') return first
  return { kind: 'none', cause: 'no_verdict', why: describeObservation(first) }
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
  // A caller's bare subject may claim no controls: that must not read as a kernel throw.
  const { probe, anchor, controls = [], anonControls = [] } = claims
  const named = [probe, anchor, ...controls, ...anonControls]
  return named.filter(id => typeof id === 'string')
}

const NOT_KIS: Observation = { kind: 'unsupported', reason: 'not_a_kis_snapshot' }
// A seed's own captured capsule, or a mutator's rewrite of one: the kernel re-validates every field it reads.
const snapshotOf = (s: FuzzSubject): KernelInputSnapshotV1 | null =>
  s.kind === 'kis' ? (s.snapshot as KernelInputSnapshotV1) : null

/** `evaluateSnapshot` on `snapshot`, observed as `stage`; `cited` is the capsule whose claims name the exchanges. */
function replayOf(
  stage: string,
  snapshot: KernelInputSnapshotV1,
  cited: KernelInputSnapshotV1,
): Observation {
  const v = evaluateSnapshot(snapshot)
  if (v === null) return { kind: 'unsupported', reason: `no offline hydrator: ${snapshot.oracle}` }
  return v.confirmed
    ? { kind: 'confirmed', citations: citationsOf(cited) }
    : refusal(stage, v.rejectedBy ?? 'unknown')
}

/** What `kernel.evaluateCausalProof` answered for `snapshot`'s request, as its observation. */
export const causalProofObservation = (
  r: ReturnType<typeof kernel.evaluateCausalProof>,
  snapshot: KernelInputSnapshotV1,
): Observation =>
  r.ok
    ? { kind: 'confirmed', citations: citationsOf(snapshot) }
    : refusal('evaluateCausalProof', r.rejectCode)

/** `kernel.evaluateCausalProof` on a causal capsule's exact request. */
export function observeCausalProof(subject: FuzzSubject): Observation {
  const snapshot = snapshotOf(subject)
  if (snapshot === null) return NOT_KIS
  const { causal } = snapshot
  if (causal === undefined) return { kind: 'unsupported', reason: 'not_a_causal_capsule' }
  return observe('evaluateCausalProof', () =>
    causalProofObservation(kernel.evaluateCausalProof(causal), snapshot),
  )
}

/** `evaluateSnapshot` on the capsule as captured. */
export function observeSnapshot(subject: FuzzSubject): Observation {
  const snapshot = snapshotOf(subject)
  if (snapshot === null) return NOT_KIS
  return observe('evaluateSnapshot', () => replayOf('evaluateSnapshot', snapshot, snapshot))
}

/**
 * `evaluateSnapshot` on the capsule a run store gives back: sanitized, written and re-read by the production writer
 * (`saveKernelInputSnapshot`) and its one reader. A capsule the reader's structural gate refuses is `invalid`; every other
 * failed write or read is `unsupported`, never a rejection.
 */
export function observePersisted(subject: FuzzSubject): Observation {
  const snapshot = snapshotOf(subject)
  if (snapshot === null) return NOT_KIS
  return observe('persisted', () => {
    let exchanges: Parameters<KisStoreLike['insertKernelInputSnapshot']>[0]['exchanges'] = []
    const saved = saveKernelInputSnapshot(
      {
        insertKernelInputSnapshot: ({ exchanges: bodies, ...row }) => {
          exchanges = bodies
          return { ...row, id: 'fuzz', attemptIndex: 0, createdAt: '' }
        },
      },
      snapshot,
      { runId: 'fuzz' },
    )
    if (!saved.saved) return { kind: 'unsupported', reason: saved.reason }
    const read = readKernelInputSnapshot(
      saved.row.snapshotJson,
      kisInsertExchangeResolver(exchanges),
    )
    if (read.ok) return replayOf('persisted', read.snapshot, snapshot)
    return read.reason === 'invalid_capsule'
      ? { kind: 'invalid', stage: 'persisted', code: read.reason }
      : { kind: 'unsupported', reason: read.reason }
  })
}

/**
 * What each in-memory kernel entrypoint does with a capsule: a causal one is judged by both. `causalProof` is the first
 * one's answer when the capture of this very capsule already asked for it (the kernel is pure); a mutant has none.
 */
export const observeCapsule = (
  subject: FuzzSubject,
  causalProof: Observation | null = null,
): readonly Observation[] =>
  snapshotOf(subject)?.causal === undefined
    ? [observeSnapshot(subject)]
    : [causalProof ?? observeCausalProof(subject), observeSnapshot(subject)]

/** One observation as a `must_reject` verdict; an entrypoint that reached none raises, never credited as a rejection. */
export function verdictOf(o: Observation): FuzzVerdict {
  switch (o.kind) {
    case 'confirmed':
      return { confirmed: true, rejectedBy: null }
    case 'rejected':
      return { confirmed: false, rejectedBy: o.guard }
    case 'invalid':
      return { confirmed: false, rejectedBy: o.code }
    case 'unsupported':
    case 'threw':
      throw new Error(`no kernel verdict on a capsule: ${describeObservation(o)}`)
    default:
      return assertNever(o)
  }
}

/**
 * One capsule's verdict for the `must_reject` lanes: either entrypoint confirming is a confirmation, whatever its sibling
 * did; otherwise an entrypoint that reached no verdict raises (the fuzzer exits 2).
 */
export function capsuleVerdict(subject: FuzzSubject): FuzzVerdict {
  const observations = observeCapsule(subject)
  if (observations.some(o => o.kind === 'confirmed')) return { confirmed: true, rejectedBy: null }
  return { confirmed: false, rejectedBy: observations.map(o => verdictOf(o).rejectedBy).join(',') }
}
