/**
 * Which stored snapshot holds which kernel evaluation (`layer: verify`). Each evaluation gets its own `EvaluationId` when
 * its judge accounts for it; the id rides the kernel-snapshot port to the run's store, and the ledger here binds it to the
 * one `SnapshotId` the store kept of it. Several evaluations of one probe (a re-settled pass, another candidate oracle)
 * each keep their own binding: a later save never replaces an earlier one.
 *
 * Fail closed: an evaluation bound twice, or a snapshot claimed by two evaluations, is a `soundness` breach; a confirmed
 * verdict no confirmed snapshot backs reads `verdict_mismatch`, never another evaluation's snapshot.
 */
import { randomUUID } from 'node:crypto'
import { defineContract, invariant } from '../../core/contracts/index.ts'
import type { EvaluationTaps, ProveKernelSnapshotPort } from './prove-host-port-seams.ts'

/** One kernel evaluation of the run, minted by its judge ({@link mintEvaluationId}). */
export type EvaluationId = string & { readonly __brand: 'EvaluationId' }
/** A `kernel_input_snapshots` row id minted by the run store's insert (never a caller- or model-supplied string). */
export type SnapshotId = string & { readonly __brand: 'SnapshotId' }

export const mintEvaluationId = (): EvaluationId => randomUUID() as EvaluationId

/** `port`'s codec taps for the one evaluation `id`: whatever its judge captures is filed under that id. */
export function tapsOfEvaluation(
  port: Extract<ProveKernelSnapshotPort, { readonly kind: 'bound' }>,
  id: EvaluationId,
): EvaluationTaps {
  return {
    onTenancyCanaryEvaluated: (input, verdict, runGrantCustody, personaIdentities) =>
      port.onTenancyCanaryEvaluated(input, verdict, runGrantCustody, personaIdentities, id),
    onProjectorSettled: snapshot => port.onProjectorSettled(snapshot, id),
    onCausalProofEvaluated: (request, result, nonceReflection) =>
      port.onCausalProofEvaluated(request, result, nonceReflection, id),
    onScenarioOracleEvaluated: evaluation => port.onScenarioOracleEvaluated(evaluation, id),
  }
}

/** What the run holds of one evaluation. */
export type EvaluationCustody =
  /** The store kept a capsule of it, with this outcome. */
  | { readonly kind: 'capsule'; readonly snapshotId: SnapshotId; readonly confirmed: boolean }
  /** A kernel oracle with no capsule codec judged it. */
  | { readonly kind: 'kernel_direct' }
  /** A kernel oracle judged it, and its capsule was not saved. */
  | { readonly kind: 'kernel_capsule_lost' }

/** The snapshot a verdict on one probe rests on, or why it names none. */
export type VerdictSnapshot =
  | { readonly kind: 'bound'; readonly snapshotId: SnapshotId }
  /** No snapshot of the probe was kept. */
  | { readonly kind: 'missing' }
  /** Snapshots of the probe were kept, and none holds the confirmation the verdict claims. */
  | { readonly kind: 'verdict_mismatch' }
  /** Every evaluation was by a kernel oracle with no capsule codec. */
  | { readonly kind: 'without_codec' }

export interface EvaluationLedger {
  /** File what the run holds of evaluation `id`, which judged `probes`; at most once per evaluation. */
  bindEvaluation(id: EvaluationId, probes: readonly string[], custody: EvaluationCustody): void
  /** Every evaluation of `probe`, in the order they were bound. */
  evaluationsOn(probe: string): readonly EvaluationCustody[]
  /**
   * The snapshot behind a verdict on `probe`: the last evaluation of the verdict's own outcome. A rejection may also
   * rest on a confirmed evaluation, which the host then refused; a confirmation rests on a confirmed one alone.
   * Some kernels file a round under another of its arms: where none judged `probe` itself, the evaluations on
   * `proofExchanges` (the exchanges of this proof alone, in host order) answer for it.
   */
  snapshotOf(probe: string, confirmed: boolean, proofExchanges: readonly string[]): VerdictSnapshot
}

const ONE_SNAPSHOT_PER_EVALUATION = defineContract(
  'verify.prove.one_snapshot_per_evaluation',
  'soundness',
)

/** One run's ledger: one entry per evaluation, owned by the run's kernel port and released with it. */
export function createEvaluationLedger(): EvaluationLedger {
  const bound = new Set<EvaluationId>()
  const claimed = new Set<SnapshotId>()
  const byProbe = new Map<string, EvaluationCustody[]>()
  const evaluationsOn = (probe: string): readonly EvaluationCustody[] => byProbe.get(probe) ?? []
  return {
    bindEvaluation: (id, probes, custody) => {
      const evaluationRebound = bound.has(id)
      const snapshotReclaimed = custody.kind === 'capsule' && claimed.has(custody.snapshotId)
      invariant(ONE_SNAPSHOT_PER_EVALUATION, !evaluationRebound && !snapshotReclaimed, {
        evaluationRebound,
        snapshotReclaimed,
      })
      bound.add(id)
      if (custody.kind === 'capsule') claimed.add(custody.snapshotId)
      for (const probe of new Set(probes)) byProbe.set(probe, [...evaluationsOn(probe), custody])
    },
    evaluationsOn,
    snapshotOf: (probe, confirmed, proofExchanges) => {
      const own = evaluationsOn(probe)
      const judged = own.length > 0 ? own : proofExchanges.flatMap(evaluationsOn)
      const kept = judged.filter(e => e.kind === 'capsule')
      const backing = kept.findLast(e => e.confirmed === confirmed)
      if (backing !== undefined) return { kind: 'bound', snapshotId: backing.snapshotId }
      const refused = kept.at(-1)
      if (refused === undefined) {
        const isCodecless = judged.length > 0 && judged.every(e => e.kind === 'kernel_direct')
        return { kind: isCodecless ? 'without_codec' : 'missing' }
      }
      return confirmed
        ? { kind: 'verdict_mismatch' }
        : { kind: 'bound', snapshotId: refused.snapshotId }
    },
  }
}
