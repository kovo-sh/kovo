/**
 * The benign-noise lane (pure over injected seeds and observer): every `must_preserve` mutator of the clean-twin registry
 * over recorded causal capsules, settled by `judgeObligation`. A true positive must keep confirming (else a false negative)
 * and a clean twin must keep rejecting (else a false positive).
 *
 * Two entries run it: the TP-invariance fuzzer (corpus pins or cassettes) and the clean-twin fuzzer under
 * `--polarity both`, one pool job per proof family merged by {@link mergeNoiseLanes}. Both key their cells into the same
 * shrink-only baseline (`tp-invariance-baseline.mts`), so both draw the same capsules at the same seed.
 */
import { createKernel, type CausalProofRequest } from '../../src/server/kernel/index.ts'
import { captureCausalProofSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { NoisePreserveMutator } from './clean-twin-mutator.mts'
import {
  causalProofObservation,
  judgeObligation,
  jointVerdict,
  type Observation,
} from './clean-twin-obligation.mts'
import type { FuzzSubject } from './clean-twin-subject.mts'
import {
  type CellResult,
  type FixtureSide,
  type IdentityMiss,
  rankBy,
  type UnreadableSeed,
} from './tp-invariance-baseline.mts'

const kernel = createKernel()

/** Capsules the gate draws per mutator, side and proof family (`exhaustive` runs them all). */
export const NOISE_PER_FAMILY = 1

/** A sealed capsule and what `kernel.evaluateCausalProof` answered while sealing it (`null`: the capture never asked). */
export interface CapturedSeed {
  readonly subject: FuzzSubject
  readonly causalProof: Observation | null
}

/** One recorded capsule, sealed on demand (a sampled run captures only the seeds it draws). */
export interface NoiseSeed {
  readonly id: string
  readonly side: FixtureSide
  readonly family: string
  readonly capture: () => CapturedSeed
}
export interface NoiseLane {
  readonly cells: readonly CellResult[]
  /** Seeds whose unmutated capsule the kernel judges against its label (an `fp` one is a false positive). */
  readonly identityMisses: readonly IdentityMiss[]
  /** Seeds with no joint verdict of their own: never fuzzed. */
  readonly unreadable: readonly UnreadableSeed[]
  /** Mutants the kernel reached no verdict on: the lane is incomplete. */
  readonly unjudged: readonly { readonly cell: string; readonly why: string }[]
  /** Mutators no seed realized: their silence proves nothing. */
  readonly idle: readonly string[]
}

interface ReadySeed {
  readonly subject: FuzzSubject
  readonly baseline: readonly Observation[]
}

/** Every noise mutator over the capsules it applies to, one draw per proof family and side unless `exhaustive`. */
export function runNoiseLane(
  seeds: readonly NoiseSeed[],
  mutators: readonly NoisePreserveMutator[],
  observeSubject: (s: FuzzSubject, causalProof: Observation | null) => readonly Observation[],
  opts: { readonly exhaustive: boolean; readonly seed: number },
): NoiseLane {
  const identityMisses: IdentityMiss[] = []
  const unreadable: UnreadableSeed[] = []
  const unjudged: { cell: string; why: string }[] = []
  const cells: CellResult[] = []
  const ready = new Map<string, ReadySeed | null>()
  /** The seed's capsule and unmutated verdict, observed once; `null` when it cannot anchor a mutant. */
  const prepare = (s: NoiseSeed): ReadySeed | null => {
    const known = ready.get(s.id)
    if (known !== undefined) return known
    let out: ReadySeed | null = null
    try {
      const { subject, causalProof } = s.capture()
      const baseline = observeSubject(subject, causalProof)
      const v = jointVerdict(baseline)
      const falsePositive = s.side === 'fp' && baseline.some(o => o.kind === 'confirmed')
      if (falsePositive) identityMisses.push(missOf(s, true, 'confirmed'))
      else if (v.kind === 'none')
        unreadable.push({ id: s.id, side: s.side, cause: v.cause, why: v.why })
      else if (v.kind === 'rejected' && s.side === 'tp')
        identityMisses.push(missOf(s, false, v.guard))
      else out = { subject, baseline }
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err)
      unreadable.push({ id: s.id, side: s.side, cause: 'no_verdict', why })
    }
    ready.set(s.id, out)
    return out
  }
  const pools = Map.groupBy(seeds, s => `${s.side}/${s.family}`)
  const idle: string[] = []
  for (const m of mutators) {
    const key = `noise.${m.name}`
    let realized = 0
    for (const pool of pools.values()) {
      if (pool[0]!.side === 'fp' && m.over === 'confirmed') continue
      let taken = 0
      for (const s of rankBy(key, pool, opts.seed)) {
        if (!opts.exhaustive && taken >= NOISE_PER_FAMILY) break
        const anchor = prepare(s)
        if (anchor === null) continue
        const mutant = m.mutate(anchor.subject)
        if (!mutant.applied) continue
        taken++
        realized++
        const cell = `${key}::${s.id}`
        const settled = judgeObligation(
          { kind: 'must_preserve', over: m.over },
          anchor.baseline,
          observeSubject(mutant.mutated, null),
        )
        if (settled.kind === 'unjudged') {
          unjudged.push({ cell, why: settled.why })
          continue
        }
        cells.push({
          cell,
          kind: 'noise',
          transformKey: key,
          fixtureId: s.id,
          side: s.side,
          family: s.family,
          confirmed: (settled.kind === 'held') === (s.side === 'tp'),
          reason: settled.reason,
        })
      }
    }
    if (realized === 0) idle.push(m.name)
  }
  return { cells, identityMisses, unreadable, unjudged, idle }
}

const missOf = (s: NoiseSeed, confirmed: boolean, reason: string): IdentityMiss => ({
  id: s.id,
  side: s.side,
  confirmed,
  reason,
})

/** One recorded `kernel.evaluateCausalProof` request with its pinned side (plain data: a pool job carries it). */
export interface CausalSealerPin {
  readonly id: string
  readonly side: FixtureSide
  readonly request: CausalProofRequest
}

/** A sealer pin's capsule seed, `<caseId>#<pinId>`. */
export const noiseSeedOf = (caseId: string, pin: CausalSealerPin): NoiseSeed => ({
  id: `${caseId}#${pin.id}`,
  side: pin.side,
  family: pin.request.family,
  capture: () => {
    const { request } = pin
    const answer = kernel.evaluateCausalProof(request)
    const snapshot = captureCausalProofSnapshot(request, answer)
    return {
      subject: { kind: 'kis', snapshot },
      causalProof: causalProofObservation(answer, snapshot),
    }
  },
})

/** Every causal sealer pin of `cases`, in corpus order. */
export const kisSeedsOf = (
  cases: readonly {
    readonly id: string
    readonly causalSealerPins?: readonly CausalSealerPin[]
  }[],
): NoiseSeed[] => cases.flatMap(c => (c.causalSealerPins ?? []).map(pin => noiseSeedOf(c.id, pin)))

/** The lane of one run split by proof family: a mutator is idle only when no family realized it. */
export function mergeNoiseLanes(shards: readonly NoiseLane[]): NoiseLane {
  const [first, ...rest] = shards
  return {
    cells: shards.flatMap(s => s.cells),
    identityMisses: shards.flatMap(s => s.identityMisses),
    unreadable: shards.flatMap(s => s.unreadable),
    unjudged: shards.flatMap(s => s.unjudged),
    idle: (first?.idle ?? []).filter(name => rest.every(s => s.idle.includes(name))),
  }
}
