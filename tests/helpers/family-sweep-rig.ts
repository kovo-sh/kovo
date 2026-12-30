/**
 * The kernel judge of the real-kernel clean-twin sweep (`clean-twin-family-shards.ts`). It gives every mutant the verdict
 * `evaluateEither(subject, IN_MEMORY_EVALUATORS)` gives it, without asking the pure kernel one question twice:
 *
 * - `evaluateSnapshot` replays a causal capsule by handing its request to `kernel.evaluateCausalProof`. When that is the
 *   very object the direct evaluator would judge, the replay alone decides. The first mutant of every mutator point and
 *   verdict still goes to both, and they must agree. Any other subject is always judged by both.
 * - The corpus records some requests more than once. A mutator is a pure function of its subject, so its mutants of two
 *   equal seeds are equal and share one verdict; the first repeat of every verdict is judged again and must agree.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { serialize } from 'node:v8'

import { evaluateEither, IN_MEMORY_EVALUATORS } from '../../scripts/lib/clean-twin-corpus-seeds.mts'
import type { MonotonicityPoint } from '../../scripts/lib/clean-twin-monotonicity.mts'
import { type FuzzVerdict, mutatorLabel } from '../../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../../scripts/lib/clean-twin-subject.mts'
import {
  hydrateCausalProofInput,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisPayloadOf } from '../../src/server/verify/replay/kis-capsule-arms.ts'

const DIRECT = IN_MEMORY_EVALUATORS.filter(e => e.name === 'evaluateCausalProof')
const REPLAY = IN_MEMORY_EVALUATORS.filter(e => e.name === 'evaluateSnapshot')
assert.deepEqual([...DIRECT, ...REPLAY], IN_MEMORY_EVALUATORS, 'an evaluator the sweep would skip')

/** Whether the snapshot replay of `subject` judges the exact request object the direct evaluator would. */
function replaysOwnRequest(subject: FuzzSubject): boolean {
  if (subject.kind !== 'kis') return false
  const snapshot = subject.snapshot as KernelInputSnapshotV1 // a seed's captured capsule or a rewrite of one
  const payload = kisPayloadOf(snapshot)
  return payload.kind === 'causal' && hydrateCausalProofInput(payload.capsule) === snapshot.causal
}

/** The verdict without the evaluator names `evaluateEither` puts before each reject code. */
const codeOf = (v: FuzzVerdict): string =>
  v.confirmed ? 'confirmed' : String(v.rejectedBy).replace(/^evaluate\w+:/, '')

export interface SweepJudge {
  /** `points`, each remembering which mutator made a mutant (equal mutants of two mutators never share a verdict). */
  readonly tagged: (points: readonly MonotonicityPoint[]) => MonotonicityPoint[]
  readonly evaluate: (subject: FuzzSubject) => FuzzVerdict
}

export function createSweepJudge(): SweepJudge {
  const madeBy = new WeakMap<FuzzSubject, string>()
  const verdicts = new Map<string, FuzzVerdict>()
  const crossChecked = new Set<string>()
  const repeatChecked = new Set<string>()

  const makerOf = (subject: FuzzSubject): string => madeBy.get(subject) ?? 'seed'

  const judge = (subject: FuzzSubject): FuzzVerdict => {
    if (!replaysOwnRequest(subject)) return evaluateEither(subject, IN_MEMORY_EVALUATORS)
    const replayed = evaluateEither(subject, REPLAY)
    const code = codeOf(replayed)
    const kind = `${makerOf(subject)} ${code}`
    if (!crossChecked.has(kind)) {
      crossChecked.add(kind)
      const direct = codeOf(evaluateEither(subject, DIRECT))
      assert.equal(direct, code, 'the two evaluators disagree on one request object')
    }
    return replayed
  }

  return {
    tagged: points =>
      points.map(p => ({
        ...p,
        mutate: subject => {
          const r = p.mutate(subject)
          if (r.applied)
            madeBy.set(r.mutated, mutatorLabel({ name: p.mutator, variant: p.variant }))
          return r
        },
      })),
    evaluate: subject => {
      const digest = createHash('sha256').update(serialize(subject)).digest('base64')
      const key = `${makerOf(subject)} ${digest}`
      const known = verdicts.get(key)
      if (known === undefined) {
        const verdict = judge(subject)
        verdicts.set(key, verdict)
        return verdict
      }
      const code = codeOf(known)
      if (!repeatChecked.has(code)) {
        repeatChecked.add(code)
        assert.deepEqual(judge(subject), known, 'equal subjects got two verdicts')
      }
      return known
    },
  }
}
