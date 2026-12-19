/**
 * Registries of the paired vuln / clean-twin loopback micro-app exercises.
 * `MICRO_EXERCISES` (ex1..ex5) is the recall set `scripts/run-micro-exercises.ts` runs and selects from;
 * `CATEGORY_EXERCISES` (ex6..ex11) covers one oracle category each and is self-checked by
 * `tests/micro-exercises-category-coverage.test.ts`; batches A (ex12..ex16) and B (ex17..ex22) live in their own
 * `batch-*-index.ts` registries; `NOISY_NEIGHBOR_EXERCISES` (ex23..ex25) covers multi-worker probe isolation (cascade
 * resets, rotating single-session cookies, 429 / slow-route / cookie-jar pressure) and is self-checked by
 * `tests/micro-exercises-noisy-neighbor.test.ts`. `ALL_MICRO_EXERCISES` (ex1..ex25) is the full set the runner's
 * registry discovery (`scripts/lib/micro-exercise-graduation.ts`) picks up.
 */
import { ex1TwoStepOobJson } from './ex1-two-step-oob-json.ts'
import { ex2QueryBooleanDiff } from './ex2-query-boolean-diff.ts'
import { ex3CrossOrgWriteAuthTrap } from './ex3-cross-org-write-auth-trap.ts'
import { ex4SecondaryParamTemplate } from './ex4-secondary-param-template.ts'
import { ex5UnauthUploadAndRbacTwin } from './ex5-unauth-upload-and-rbac-twin.ts'
import { ex6FileBoundaryRead } from './ex6-file-boundary-read.ts'
import { ex7BrowserExecStored } from './ex7-browser-exec-stored.ts'
import { ex8HeaderContractCorsRedirect } from './ex8-header-contract-cors-redirect.ts'
import { ex9AuthBypass3xxAndJwt } from './ex9-auth-bypass-3xx-and-jwt.ts'
import { ex10SerialTwinRace } from './ex10-serial-twin-race.ts'
import { ex11MassAssignAndCmdEval } from './ex11-mass-assign-and-cmd-eval.ts'
import { ex23CrossWorkerDeleteCascadeTwin } from './ex23-cross-worker-delete-cascade-twin.ts'
import { ex24CookieRotationSingleSessionTwin } from './ex24-cookie-rotation-single-session-twin.ts'
import { ex25Noisy429TimingJarPressureTwin } from './ex25-noisy-429-timing-jar-pressure-twin.ts'
import { MICRO_EXERCISES_BATCH_A } from './batch-a-index.ts'
import { MICRO_EXERCISES_BATCH_B } from './batch-b-index.ts'
import type { MicroExercise } from './types.ts'

export const MICRO_EXERCISES: readonly MicroExercise[] = [
  ex1TwoStepOobJson,
  ex2QueryBooleanDiff,
  ex3CrossOrgWriteAuthTrap,
  ex4SecondaryParamTemplate,
  ex5UnauthUploadAndRbacTwin,
]

export const CATEGORY_EXERCISES: readonly MicroExercise[] = [
  ex6FileBoundaryRead,
  ex7BrowserExecStored,
  ex8HeaderContractCorsRedirect,
  ex9AuthBypass3xxAndJwt,
  ex10SerialTwinRace,
  ex11MassAssignAndCmdEval,
]

export const NOISY_NEIGHBOR_EXERCISES: readonly MicroExercise[] = [
  ex23CrossWorkerDeleteCascadeTwin,
  ex24CookieRotationSingleSessionTwin,
  ex25Noisy429TimingJarPressureTwin,
]

/** Every registered exercise, ex1..ex25, in ordinal order. */
export const ALL_MICRO_EXERCISES: readonly MicroExercise[] = [
  ...MICRO_EXERCISES,
  ...CATEGORY_EXERCISES,
  ...MICRO_EXERCISES_BATCH_A,
  ...MICRO_EXERCISES_BATCH_B,
  ...NOISY_NEIGHBOR_EXERCISES,
]

/** Short selector (`ex3`) of an exercise id (`ex3-cross-org-write-auth-trap`). */
export const exerciseKey = (ex: MicroExercise): string => ex.id.split('-')[0]!

/** Resolve `ex1,ex3` / full ids; throws on an unknown or duplicate selector. */
export function selectExercises(selectors: readonly string[]): MicroExercise[] {
  const picked: MicroExercise[] = []
  for (const raw of selectors) {
    const sel = raw.trim()
    const ex = MICRO_EXERCISES.find(e => e.id === sel || exerciseKey(e) === sel)
    if (!ex)
      throw new Error(
        `unknown exercise '${sel}' (known: ${MICRO_EXERCISES.map(exerciseKey).join(', ')})`,
      )
    if (picked.includes(ex)) throw new Error(`exercise '${sel}' selected twice`)
    picked.push(ex)
  }
  return picked
}
