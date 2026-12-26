/**
 * The ONE curated flash-dx-eval spec (~2 minutes on the locked production model): every decision point under
 * `scripts/lib/flash-decision-eval/scenarios/`, one file each, across the four model roles (Root, prover, Tier 2 Defense
 * Attorney, Tier 3 source review). To add a decision, add a file there; there is no list to edit.
 *
 *   node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/decision-points.mts \
 *     --trials 1 --concurrency 8 --timeout-ms 110000 --budget-usd 0.35 --min-pass-rate 0.85 --if-changed origin/main
 *
 * Every prompt is rendered from the current tree by the production renderers, over synthetic apps only. One convicted
 * clean twin exits 1 whatever the pass rate. A pre-pulse / DX eval with live model spend, never a merge gate.
 */
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PROVER_ARM } from '../lib/flash-decision-eval/prover.mts'
import { TIER2_ARM, TIER3_ARM } from '../lib/flash-decision-eval/review.mts'
import { ROOT_ARM } from '../lib/flash-decision-eval/root.mts'
import { discoverDecisionPoints } from '../lib/flash-dx-eval-discovery.mts'
import type { GraderInput } from '../lib/flash-dx-eval-spec.mts'

const HERE = dirname(fileURLToPath(import.meta.url))
const SCENARIOS = join(HERE, '../lib/flash-decision-eval/scenarios')

const { points, modules } = await discoverDecisionPoints(SCENARIOS)
const byId = new Map(points.map(p => [p.id, p]))

export default {
  arms: [ROOT_ARM, PROVER_ARM, TIER2_ARM, TIER3_ARM],
  scenarios: points.map(({ grade: _grade, ...scenario }) => scenario),
  grader: (input: GraderInput) => byId.get(input.scenarioId)!.grade(input),
  // Flash reasons for thousands of tokens over an inlined repo or `kovo.d.ts`: 4000 stay reserved for the answer.
  maxOutputTokens: 12_000,
  maxReasoningTokens: 8_000,
  // Read at run time, so no static import names them; the G4 apps and cases are what the review briefs inline.
  inputs: { modules, dirs: [SCENARIOS, join(HERE, '../../tests/fixtures/c111-open-by-design')] },
}
