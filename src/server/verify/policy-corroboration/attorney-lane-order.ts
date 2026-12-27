/**
 * The queue order of one review pass (`attorney-runner.ts`), which settles every sealed review before it opens a
 * source-only one. Among the source-only cases, the ones no sealed review may answer run before the ones it may: those
 * are argued only when the sealed review left their question open.
 */
import type { DeployedMount } from './deployed-mount.ts'
import { coversOperation, type ReviewedOperationRef } from './unified-intake.ts'
import { answersQuestion, settledQuestionOf, type ReviewQuestion } from './verdict-facts-shared.ts'

/** What the order reads of a sealed review. */
export interface SealedLane {
  readonly lead: ReviewedOperationRef
  readonly question: ReviewQuestion
}

/** What the order reads of a source-only review. */
export interface SourceLane {
  readonly case: { readonly subject: ReviewedOperationRef; readonly vulnClass: string }
}

/** Whether the source-only review waits for the sealed one: same operation, and the sealed review answers its question. */
export const waitsForSealed = (
  source: SourceLane,
  sealed: SealedLane,
  mounts: readonly DeployedMount[],
): boolean =>
  answersQuestion(sealed.question, settledQuestionOf(source.case.vulnClass)) &&
  coversOperation(sealed.lead, source.case.subject, mounts)

/**
 * `[...sealed, ...independentSources, ...dependentSources]`, each group in its given order. Two source-only cases of one
 * operation and question always land in the same group, so which of them is argued first never changes.
 */
export function attorneyLaneOrder<S extends SealedLane, C extends SourceLane>(
  sealed: readonly S[],
  sources: readonly C[],
  mounts: readonly DeployedMount[],
): readonly (S | C)[] {
  const waits = (c: C): boolean => sealed.some(s => waitsForSealed(c, s, mounts))
  return [...sealed, ...sources.filter(c => !waits(c)), ...sources.filter(waits)]
}
