/**
 * The `renderProveRun` request of a test verdict (`kovo-run-render.ts`): plain text unless `output: 'json'` (the
 * `--json` v2 document), staged as `p1`, with no script text unless one is given.
 */
import type { KovoRunProveRequest } from '../../src/server/engine/coding-swarm/kovo-run-render.ts'

export const proveReq = (
  oracle: string,
  extra: Partial<Omit<KovoRunProveRequest, 'oracle'>> = {},
): KovoRunProveRequest => ({
  oracle,
  dryRun: false,
  script: '',
  output: 'text',
  savedSeq: 1,
  ...extra,
})
