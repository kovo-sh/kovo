/** Lives with the corpus: a base-pinned grader materializes `scripts`, `src` and `tests/fixtures` only. */
import type { Tier2JudgedPass } from '../../../src/server/verify/policy-corroboration/attorney-runner.ts'

/** A run that left no board lead and settled no operation, and whose source reviews are not persisted. */
export const NO_SOURCE_FACTS: Tier2JudgedPass['source'] = {
  boardLeads: [],
  proved: [],
  corroborated: [],
  reviewed: [],
  wireVetoes: [],
  mounts: [],
  acquitted: new Set(),
  routes: [],
  approvedOrigins: [],
  record: () => undefined,
}
