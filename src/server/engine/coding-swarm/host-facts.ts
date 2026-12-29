/**
 * The Root's `[host progress]` footer keys and their static prompt legend (Harness Design Law 3: raw host facts, never
 * a cage). The keys are a closed union and the legend a `Record` over it: adding a rendered key without its one-line
 * legend (or keeping a legend row for a deleted key) is a `tsc` error, so the legend stays 1:1.
 */

/** The Root's `[host progress]` footer segments (`root-finish-telemetry.ts`, `renderRootFooter`): a closed union. */
export type RootFooterKey =
  | 'left'
  | 'active_children'
  | 'open_leads'
  | 'unproved_source_routes'
  | 'unproved_cross_persona_2xx'
  | 'unproved_single_persona_2xx'
  | 'unproved_redirect_only'
  | 'unproved_delete_beside_collection_403'
  | 'unsent_mutating_ops'
  | 'get_only_paths'
  | 'unsent_allowed_methods'
  | 'idle_worker_slots'
  | 'max_children'
  | 'lab_copy'
  | 'uncollected_reports'
  | 'proves_run'
  | 'confirmed'
  | 'transport_error_unresolved'
  | 'reject_split'
  | 'status_403'
  | 'persona_exchanges'
  | 'persona_401'
  | 'persona_login_redirect'
  | 'target_surface_collapsed'
  | 'board_leads'
  | 'refused_writes'
  | 'anchored_dirs'
  | 'route_ledger'
  | 'unsent_operations'
  | 'live_routes'
  | 'verbs_sent'
  | 'declared_spec_ops'
  | 'unanchored_sibling_files'
  | 'unvisited_graph_dirs'
  | 'unvisited_graph_files'
  | 'open_work'
  | 'route_coverage'

/** One-line meaning of every Root footer segment (the static legend; 1:1 with {@link RootFooterKey}, render order). */
const ROOT_PROGRESS_LEGEND: Readonly<Record<RootFooterKey, string>> = {
  left: '$<usd> (<pct>%) / <sec>s budget and seconds left',
  active_children: 'running sub-workers',
  open_leads:
    'unclaimed, unsettled leads (untagged: names no oracle); served_2xx: the ones with a verified --at whose route ' +
    'answered 2xx',
  unproved_source_routes:
    'kovo-board route operations with no access prove yet, or none yet as some persona they answered 2xx',
  unproved_cross_persona_2xx:
    'the same operations, from any source, that answered two or more personas 2xx in one state',
  unproved_single_persona_2xx:
    "the same, to no two personas in one state (listed first: 2xx across forks, or beside another account's 403); " +
    'untried_by_others: no other persona was answered there',
  unproved_redirect_only: 'the same answered by a redirect and never 2xx',
  unproved_delete_beside_collection_403:
    'unproved item DELETEs whose collection answered some persona 403; kovo-board open shows which rows nobody holds',
  unsent_mutating_ops:
    'discovered state-changing operations no request has reached (source-spelled first, resource families in turns); ' +
    'sibling_2xx: the path answered a persona not declared admin 2xx',
  get_only_paths: 'paths GET was sent to and no state-changing method was',
  unsent_allowed_methods:
    'paths whose 405 / OPTIONS Allow header named methods no request used there',
  idle_worker_slots: 'area workers you can still spawn',
  max_children: 'live sub-worker ceiling',
  lab_copy: 'the first lab copy, until it is ready or given up (never reads none)',
  uncollected_reports: 'reports wait_for_workers has not delivered',
  proves_run: 'kernel proves as N (authz=A non_authz=B)',
  confirmed: 'kernel confirmations, same split',
  transport_error_unresolved: 'prove keys last settled by a transport failure',
  reject_split: 'all rejected proves by kind; only kernel_open gaps reached the kernel',
  status_403: 'sends answered 403 / all sends',
  persona_exchanges: 'sends per persona as <id>:<n>,...',
  persona_401: 'per authenticated persona <id>:<401 answers>/<sends>',
  persona_login_redirect: 'the same, by redirects to a sign-in page',
  target_surface_collapsed: 'paths silent after one mutation (its METHOD path, persona, board seq)',
  board_leads: 'kovo-board lead notes posted',
  refused_writes: 'refused shared-explore writes no isolated round has sent',
  anchored_dirs:
    'source directories a verified file:line names (kovo-board route, lead --at) / all checkout directories with ' +
    'live code',
  route_ledger: 'operations discovered / wire-sent (0d/0s: none known yet)',
  unsent_operations: 'discovered operations no request has reached',
  live_routes: 'distinct METHOD /template operations the wire answered 2xx or 3xx',
  verbs_sent: 'sends per HTTP method, all rounds',
  declared_spec_ops: 'operations a repo or served spec names (0: none seen)',
  unanchored_sibling_files:
    'files with no registered route beside a file that has one (kovo-board route)',
  unvisited_graph_dirs:
    'code-graph directories no verified file:line names a file of / all indexed (omitted: no graph)',
  unvisited_graph_files: 'the same, by file',
  open_work:
    'left to try (none: nothing): 2xx writes no prove was sent on; source files beside route handlers, and whole ' +
    'directories, no command or anchor named',
  route_coverage:
    'path of route-coverage.json: one operations[] row per operation ({op, origin, state: unsent|sent, sources, ' +
    'authEvidence (each answer by persona), proofs, liveExemplar}), mounts, anchoredDirs, each unproved_*, get_only_paths and ' +
    'unsent_allowed_methods row, each unanchored_sibling_files / unvisited_graph_* path (jq it)',
}

/** Every Root footer key in render order (the legend's own key order: exhaustive by the `Record` type). */
export const ROOT_FOOTER_KEYS: readonly RootFooterKey[] = Object.keys(
  ROOT_PROGRESS_LEGEND,
) as RootFooterKey[]

/** The static legend of the Root's `[host progress]` footer, one `key: meaning` row per {@link RootFooterKey}. */
export function renderRootProgressLegend(): string {
  const rows = ROOT_FOOTER_KEYS.map(key => `${key}: ${ROOT_PROGRESS_LEGEND[key]}`)
  return (
    'Each [host progress] line appends your footer: the first carries every fact, later ones only left, ' +
    'open_work, route_coverage and changed facts (one that drops out reads <key>=none: now zero / cleared); ' +
    'other zero or empty facts are omitted; host notices ' +
    `carry the full footer: ${rows.join('; ')}.`
  )
}
