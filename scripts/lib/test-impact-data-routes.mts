/**
 * Path-derived routes of checked-in data files for the test picker (`test-impact.ts`). Pure: the
 * dispatcher's pin-only kernel check reads them without loading the import graph.
 */
import { PARITY_DATA_PATTERN_ROUTES } from './test-impact-parity-routes.ts'

export const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
type GuardSuites = readonly [string, ...string[]]
/**
 * Route of a checked-in DATA file. Derived from the path (no per-file table to register a new JSON in):
 *   - `kernel-metadata`: the kernel manifest and the parity corpus / pin signatures (kernel/parity suite + readers);
 *   - `scoped`: a flat TP scenario record (its scenario gate suites + readers);
 *   - `referrers`: every other `scripts/*.json` or `scripts/<name>.d/*.json` drop-in (generated baselines, pending
 *     ledgers, move ledgers): only its readers.
 */
export type ScriptsJsonRoute =
  | { readonly mode: 'kernel-metadata'; readonly tests: GuardSuites }
  | { readonly mode: 'scoped'; readonly tests: GuardSuites }
  | { readonly mode: 'referrers' }
/** The code roots of the import graph: an untracked file under one bypasses the graph cache. */
export const GRAPH_CODE_ROOTS = ['src', 'worker', 'tests', 'scripts', 'packages', 'tools'] as const
/** Build inputs that tools find by place, and dotfiles: no data. A `tsconfig.<name>.json` is found only by its name. */
export const NESTED_BUILD_INPUT_RE =
  /(?:^|\/)(?:package(?:-lock)?\.json|tsconfig\.json|Dockerfile[^/]*|\.[^/]+|[^/]+\.(?:sh|bash))$/
/** A flat `scripts/*.json` or a JSON drop-in of a `scripts/<name>.d/` directory. */
const SCRIPTS_DATA_JSON_RE = /^scripts\/(?:[^/]+\.d\/)?[^/]+\.json$/
const PARITY_PIN_DATA_RE = /^tests\/parity\/(?:corpus|pin-signatures)\/[^/]+\.json$/
const KERNEL_MANIFEST_ROUTE: ScriptsJsonRoute = {
  mode: 'kernel-metadata',
  tests: ['tests/kernel-parity-pin.test.ts'],
}
const PARITY_PIN_ROUTE: ScriptsJsonRoute = {
  mode: 'kernel-metadata',
  tests: [
    'tests/kernel-parity-pin.test.ts',
    'tests/kernel-parity-pin-per-file-directory.test.ts',
    'tests/check-contract-change-history.test.ts',
  ],
}
const REFERRERS: ScriptsJsonRoute = Object.freeze({ mode: 'referrers' })

/** The one data-file route lookup (see `ScriptsJsonRoute`); `undefined`: not routed data (graph-classified as is). */
export function dataFileRoute(file: string): ScriptsJsonRoute | undefined {
  if (file === KERNEL_MANIFEST) return KERNEL_MANIFEST_ROUTE
  if (PARITY_PIN_DATA_RE.test(file)) return PARITY_PIN_ROUTE
  for (const [re, route] of PARITY_DATA_PATTERN_ROUTES) if (re.test(file)) return route
  return SCRIPTS_DATA_JSON_RE.test(file) && !NESTED_BUILD_INPUT_RE.test(file)
    ? REFERRERS
    : undefined
}
