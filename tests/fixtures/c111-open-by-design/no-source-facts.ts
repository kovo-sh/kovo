/** Lives with the corpus: a base-pinned grader materializes `scripts`, `src` and `tests/fixtures` only. */
import type { Tier2JudgedPass } from '../../../src/server/verify/policy-corroboration/attorney-runner.ts'

/** A run that left no board lead, knows no route and decided nothing in an earlier close. */
export const NO_SOURCE_FACTS: Tier2JudgedPass['source'] = {
  boardLeads: [],
  acquitted: new Set(),
  convicted: new Set(),
  rootCauses: [],
  routes: [],
}
