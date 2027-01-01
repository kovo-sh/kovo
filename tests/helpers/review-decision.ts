/**
 * One reply to a review decision point (`scripts/lib/flash-decision-eval/review.mts`), graded as the live eval grades it.
 */
import type { DecisionPoint } from '../../scripts/lib/flash-dx-eval-discovery.mts'
import { customGraderFailures } from '../../scripts/lib/flash-dx-eval-graders.mts'

/** The failure classes the point's own grader names for a `submit_verdict` arguments object (`[]`: it passes). */
export async function verdictFailuresOf(point: DecisionPoint, args: object): Promise<string[]> {
  const code = JSON.stringify(args)
  const input = { armId: point.role, scenarioId: point.id, text: code, code, toolCalls: [] }
  return (await customGraderFailures(point.grade, input)).map(f => f.failureClass)
}
