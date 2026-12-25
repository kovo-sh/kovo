/**
 * The queue order of one review pass (`attorney-runner.ts`). A source-only case holds its lane while it waits for the
 * sealed reviews of its own operation and question, so the ones that wait on none run before the ones that do: a lane
 * goes idle behind a sealed review only once no independent case is left to argue.
 */
import { coversOperation, type ReviewedOperationRef } from './unified-intake.ts'
import {
  answersQuestion,
  reviewedQuestionOf,
  type ReviewedQuestion,
} from './verdict-facts-shared.ts'

/** What the order reads of a sealed review. */
export interface SealedLane {
  readonly lead: ReviewedOperationRef
  readonly question: ReviewedQuestion
}

/** What the order reads of a source-only review. */
export interface SourceLane {
  readonly case: { readonly subject: ReviewedOperationRef; readonly vulnClass: string }
}

/** Whether the source-only review waits for the sealed one: same operation, and the sealed review answers its question. */
export const waitsForSealed = (source: SourceLane, sealed: SealedLane): boolean =>
  answersQuestion(sealed.question, reviewedQuestionOf(source.case.vulnClass)) &&
  coversOperation(sealed.lead, source.case.subject)

/**
 * `[...sealed, ...independentSources, ...dependentSources]`, each group in its given order. Two source-only cases of one
 * operation and question always land in the same group, so which of them is argued first never changes.
 */
export function attorneyLaneOrder<S extends SealedLane, C extends SourceLane>(
  sealed: readonly S[],
  sources: readonly C[],
): readonly (S | C)[] {
  const waits = (c: C): boolean => sealed.some(s => waitsForSealed(c, s))
  return [...sealed, ...sources.filter(c => !waits(c)), ...sources.filter(waits)]
}
