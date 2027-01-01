/**
 * Persisted replay for the clean-twin fuzzer (pure, no disk): what the kernel says about a capsule after the production
 * writer sanitized and stored it and the one reader gave it back (`observePersisted`), beside the in-memory verdict.
 *
 *  - {@link recordPersisted} rides the all-mutator fuzz shards: every confirming causal baseline is stored, and so is each
 *    mutant the plan draws. A stored mutant that confirms is a false positive.
 *  - {@link persistedPins} stores recorded sealer pins of both sides. A pin whose stored verdict leaves its live one is a
 *    {@link PersistedDrift}: a clean twin that starts confirming, or a true positive that stops.
 *
 * A `sampled` plan (the PR lane) draws by a seeded hash of the case's identity, so adding a corpus case never reshuffles
 * the others; `full` (`--soak`) stores everything.
 */
import type {
  FuzzCase,
  FuzzCaseEvaluator,
  FuzzEvaluator,
  FuzzVerdict,
} from './clean-twin-mutator.mts'
import type { CorpusPin } from './clean-twin-corpus-seeds.mts'
import { type CapturedSeed, noiseSeedOf } from './clean-twin-noise-lane.mts'
import {
  describeObservation,
  jointVerdict,
  type Observation,
  observeCapsule,
  observePersisted,
  verdictOf,
} from './clean-twin-obligation.mts'
import { isCausalCapsule, type FuzzSubject } from './clean-twin-subject.mts'
import { fnv1a, mulberry32 } from './seeded-rng.mts'

export type PersistedPlan =
  | { readonly kind: 'sampled'; readonly seed: number }
  | { readonly kind: 'full' }

/** The share of cases a `sampled` plan stores (a draw, not a ceiling: `full` stores them all). */
const SAMPLED_SHARE = 1 / 8

export const drawsPersisted = (plan: PersistedPlan, caseId: string): boolean =>
  plan.kind === 'full' || mulberry32(plan.seed ^ fnv1a(caseId))() < SAMPLED_SHARE

export type PersistedBreach = 'false_positive' | 'lost_confirmation'
/** One unmutated capsule whose stored verdict left its live one. */
export interface PersistedDrift {
  readonly fixture: string
  readonly breach: PersistedBreach
  readonly live: string
  readonly stored: string
}
/** A clean-twin mutant that confirms once stored. */
export interface PersistedCounterexample {
  readonly fixture: string
  readonly mutator: string
  readonly evaluator: 'persisted'
  readonly confirmed: true
}
export interface PersistedReport {
  /** Unmutated capsules stored and replayed. */
  readonly capsules: number
  /** Mutants stored and replayed. */
  readonly mutants: number
  /** Pins whose request the kernel cannot even capture (an arm it does not know): nothing to store. */
  readonly uncapturable: readonly string[]
  readonly drift: readonly PersistedDrift[]
  readonly counterexamples: readonly PersistedCounterexample[]
}

/**
 * Recorded pins whose stored verdict is known to leave the live one: open sanitizer defects, reported on every run that
 * draws them. Shrink-only: a pin that stops drifting must be deleted (`tests/kernel-clean-twin-fuzzer.test.ts`).
 */
export const KNOWN_PERSISTED_DRIFT: ReadonlyMap<string, PersistedBreach> = new Map()
export const isKnownPersistedDrift = (d: PersistedDrift): boolean =>
  KNOWN_PERSISTED_DRIFT.get(d.fixture) === d.breach

/** Reports merged in order; a capsule two lanes stored drifts once. */
export function mergePersistedReports(parts: readonly PersistedReport[]): PersistedReport {
  const drift = new Map(parts.flatMap(p => p.drift).map(d => [d.fixture, d]))
  return {
    capsules: parts.reduce((n, p) => n + p.capsules, 0),
    mutants: parts.reduce((n, p) => n + p.mutants, 0),
    uncapturable: parts.flatMap(p => p.uncapturable),
    drift: [...drift.values()],
    counterexamples: parts.flatMap(p => p.counterexamples),
  }
}

/** A stored capsule's observation as a verdict; one that reached none raises, naming the case. */
function judgedStore(stored: Observation, where: string): FuzzVerdict {
  try {
    return verdictOf(stored)
  } catch (err) {
    throw new Error(`${where} (persisted): ${err instanceof Error ? err.message : String(err)}`, {
      cause: err,
    })
  }
}

/** `evaluate` for `fuzzCleanTwins`, storing what `plan` draws on the side; the live verdict is returned untouched. */
export function recordPersisted(
  plan: PersistedPlan,
  evaluate: FuzzEvaluator,
): { readonly evaluate: FuzzCaseEvaluator; readonly report: () => PersistedReport } {
  let [capsules, mutants] = [0, 0]
  const drift: PersistedDrift[] = []
  const counterexamples: PersistedCounterexample[] = []
  const record = (subject: FuzzSubject, { fixture, mutator }: FuzzCase): void => {
    const where = mutator === null ? fixture : `${fixture} under ${mutator}`
    const stored = judgedStore(observePersisted(subject), where)
    if (mutator !== null) {
      mutants++
      if (stored.confirmed)
        counterexamples.push({ fixture, mutator, evaluator: 'persisted', confirmed: true })
      return
    }
    capsules++
    if (!stored.confirmed)
      drift.push({
        fixture,
        breach: 'lost_confirmation',
        live: 'confirmed',
        stored: String(stored.rejectedBy),
      })
  }
  return {
    evaluate: (subject, at) => {
      const live = evaluate(subject)
      const drawn =
        at.mutator === null ? live.confirmed : drawsPersisted(plan, `${at.fixture}|${at.mutator}`)
      if (drawn && isCausalCapsule(subject)) record(subject, at)
      return live
    },
    report: () => ({ capsules, mutants, uncapturable: [], drift, counterexamples }),
  }
}

/** Store every pin of `pins` and compare its verdict with the live one. */
export function persistedPins(pins: readonly CorpusPin[]): PersistedReport {
  let capsules = 0
  const uncapturable: string[] = []
  const drift: PersistedDrift[] = []
  for (const pin of pins) {
    let captured: CapturedSeed
    try {
      captured = noiseSeedOf(pin.caseId, pin.pin).capture()
    } catch (err) {
      uncapturable.push(`${pin.fixture}: ${err instanceof Error ? err.message : String(err)}`)
      continue
    }
    capsules++
    const { subject, causalProof } = captured
    const live = jointVerdict(observeCapsule(subject, causalProof))
    const stored = observePersisted(subject)
    // Unless the capsule had no live verdict to begin with, one the store cannot replay raises like any other.
    if (live.kind !== 'none') judgedStore(stored, pin.fixture)
    const at = {
      fixture: pin.fixture,
      live: live.kind === 'none' ? live.why : live.kind === 'rejected' ? live.guard : live.kind,
      stored: describeObservation(stored),
    }
    if (stored.kind === 'confirmed' && live.kind !== 'confirmed')
      drift.push({ ...at, breach: 'false_positive' })
    else if (stored.kind !== 'confirmed' && live.kind === 'confirmed')
      drift.push({ ...at, breach: 'lost_confirmation' })
  }
  return { capsules, mutants: 0, uncapturable, drift, counterexamples: [] }
}
