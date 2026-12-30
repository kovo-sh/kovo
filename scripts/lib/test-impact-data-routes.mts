/**
 * Path-derived routes of checked-in data files for the fail-closed test selector (`test-impact.ts`). Pure: the
 * dispatcher's pin-only kernel check reads them without loading the import graph.
 */
import { PARITY_DATA_PATTERN_ROUTES } from './test-impact-parity-routes.ts'

export const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
type GuardSuites = readonly [string, ...string[]]
/**
 * Route of a checked-in DATA file, shared by pre-enqueue, the worker preflight selector, the merge-gate graph lane,
 * and `worker-gate.sh`'s hard-protected set. Derived from the path (no per-file table to register a new JSON in):
 *   - `kernel-metadata`: the kernel manifest and the parity corpus / pin signatures (kernel/parity suite + readers);
 *   - `scoped`: a flat TP scenario record (its scenario gate suites only);
 *   - `full`: structural config every module's placement depends on (`STRUCTURAL_CONFIG_JSON`);
 *   - `referrers`: every other `scripts/*.json` or `scripts/<name>.d/*.json` drop-in (generated baselines, pending
 *     ledgers, move ledgers): its readers (files naming it by path; a drop-in's directory / sibling-ledger readers)
 *     and the suites one reverse edge from a reader run beside the always-on spine; the static checkers run
 *     unconditionally in every gate. A JSON with no reader outside `tests/` fails closed to FULL in the selector.
 */
export type ScriptsJsonRoute =
  | { readonly mode: 'kernel-metadata'; readonly tests: GuardSuites }
  | { readonly mode: 'scoped'; readonly tests: GuardSuites }
  | { readonly mode: 'referrers' }
  | { readonly mode: 'full'; readonly reason: string }
/** Structural config: a layer / brand-owner change re-places modules no import edge names, so it runs everything. */
const STRUCTURAL_CONFIG_JSON: ReadonlyMap<string, string> = new Map([
  ['scripts/brand-registry.json', 'brand owner registry: which file may mint each brand'],
  ['scripts/layer-map.json', 'architecture layer DAG assigning every module its layer'],
])
/**
 * The code roots a change is graph-traced under: a code file there reaches the suites that import, spawn, read or walk
 * it, a data file needs an observer (else FULL). An untracked file under one bypasses the graph cache.
 */
export const GRAPH_CODE_ROOTS = ['src', 'worker', 'tests', 'scripts', 'packages', 'tools'] as const
/**
 * Shipped trees (the CLI, the run viewer): their code is also copied, packed or served by directory at run time, so a
 * changed code file there is routed like a data file (runtime directory readers count; no observer at all is FULL).
 */
export const isShippedTreeFile = (f: string): boolean => /^(?:packages|tools)\//.test(f)
/** Nested build inputs and dotfiles: they configure whole trees, so no data route ever scopes one. */
export const NESTED_BUILD_INPUT_RE =
  /(?:^|\/)(?:package(?:-lock)?\.json|tsconfig[^/]*\.json|Dockerfile[^/]*|\.[^/]+|[^/]+\.(?:sh|bash))$/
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
  const structural = STRUCTURAL_CONFIG_JSON.get(file)
  if (structural !== undefined) return { mode: 'full', reason: structural }
  return SCRIPTS_DATA_JSON_RE.test(file) && !NESTED_BUILD_INPUT_RE.test(file)
    ? REFERRERS
    : undefined
}
