/**
 * The Root's `[host progress]` footer keys and their static prompt legend (Harness Design Law 3: raw host facts, never
 * a cage). The keys are a closed union and the legend a `Record` over it: adding a rendered key without its one-line
 * legend (or keeping a legend row for a deleted key) is a `tsc` error, so the legend stays 1:1. The rows of a
 * `[worker events]` push, and how the Root waits for one, are documented the same way (`spawn_worker` carries them).
 */
import type { RootFrontier } from './root-surface-facts.ts'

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
  left: '$<usd> (<pct>%) / <sec>s you and your workers may still use (% of the whole budget)',
  active_children: 'running sub-workers',
  open_leads:
    'unclaimed, unsettled leads (untagged: names no oracle); served_2xx: those with a verified --at whose route ' +
    'answered 2xx',
  unproved_source_routes:
    'kovo-board route operations with no access prove yet, or none yet as some persona they answered 2xx',
  unproved_cross_persona_2xx:
    'the same operations, from any source, that answered 2+ personas 2xx in one state',
  unproved_single_persona_2xx:
    "the same, to no two personas in one state (listed first: 2xx across forks, or beside another account's 403); " +
    'untried_by_others: no other persona was answered there',
  unproved_redirect_only: 'the same answered by a redirect and never 2xx',
  unproved_delete_beside_collection_403:
    'unproved item DELETEs whose collection answered some persona 403; kovo-board open shows which rows nobody holds',
  unsent_mutating_ops:
    'discovered state-changing operations no request has reached ' +
    '(source-spelled and other ones take turns, as do resource families); ' +
    'sibling_2xx: the path answered some persona 2xx',
  get_only_paths: 'paths GET was sent to and no state-changing method was',
  unsent_allowed_methods:
    'paths whose 405 / OPTIONS Allow header named methods no request used there',
  idle_worker_slots: 'area workers you can still spawn',
  max_children: 'live sub-worker ceiling',
  lab_copy: 'first lab copy, while being prepared',
  uncollected_reports: 'settled reports not pushed to you yet',
  proves_run: 'kernel proves as N (authz=A non_authz=B)',
  confirmed: 'kernel confirmations, same split',
  transport_error_unresolved: 'prove keys last settled by a transport failure',
  reject_split: 'all rejected proves by kind; only kernel_open gaps reached the kernel',
  status_403: 'sends answered 403 / all sends',
  persona_exchanges: 'sends per persona as <id>:<n>,...',
  persona_401: 'per authenticated persona <id>:<401 answers>/<sends>',
  persona_login_redirect: 'the same, by redirects to a sign-in page',
  target_surface_collapsed: 'paths silent after one mutation (its METHOD path, persona, board seq)',
  board_leads: 'kovo-board lead notes',
  refused_writes: 'refused shared-explore writes no isolated round has sent',
  anchored_dirs:
    'source directories a verified file:line names (kovo-board route, lead --at) / all with live code',
  route_ledger: 'operations discovered / wire-sent (0d/0s: none known yet)',
  unsent_operations: 'discovered operations no request has reached',
  live_routes: 'distinct METHOD /template operations the wire answered 2xx / 3xx',
  verbs_sent: 'sends per HTTP method, all rounds',
  declared_spec_ops: 'operations a repo or served spec names (0: none seen)',
  unanchored_sibling_files: 'files with no registered route beside one that has (kovo-board route)',
  unvisited_graph_dirs:
    'code-graph directories no verified file:line names a file of / all indexed (omitted: no graph)',
  unvisited_graph_files: 'the same, by file',
  open_work:
    'left to try (none: nothing): 2xx writes no prove reached a verdict on (untried) or still open (unsettled), unsent ' +
    'writes, unproved reads and redirects, all by access control; 2xx operations whose input_execution or header_contract no ' +
    'prove settled; unplaced GraphQL fields, open leads; source files beside route handlers, and ' +
    'whole directories, no command or anchor named',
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
    'Each [host progress] line appends your footer: the first carries every fact, later ones only left, open_work, ' +
    'the unproved_* / unsent_mutating_ops counts, route_coverage and changed facts (one that drops out reads ' +
    '<key>=none: now zero / cleared); ' +
    'other zero or empty facts are omitted; host notices ' +
    `carry the full footer: ${rows.join('; ')}.`
  )
}

/** One-line meaning of every list on the `frontier` row of a `[worker events]` push. */
const ROOT_FRONTIER_LEGEND: Readonly<Record<keyof RootFrontier, string>> = {
  untriedServedWrites:
    'writes answered 2xx, or only by a 302 / 303, on which no access prove reached a verdict',
  untriedFamilyWrites: 'the other such writes, each with its proof families still untried',
  unreadSiblingDirs:
    'directories of registered route handlers with source files no command or anchor named: dir, unreadCount, sample, ' +
    'served2xxRoutes: distinct operations with a handler there that this run saw answered 2xx, as spelled or under a ' +
    'mount the app named; 0: no 2xx answer was joined to the directory, never proof that it is unserved',
  unprovedServedReads: 'reads answered 2xx to a persona with no settled access prove there yet',
  singlePersonaServedOps:
    'unproved operations never answered 2xx to two personas in the same state',
  unsentMutatingOps: 'discovered state-changing operations no request has reached',
  unprovedRedirectOps: 'unproved operations answered by a redirect and never 2xx',
  unplacedGraphqlOps: 'declared GraphQL root fields no answered request has shown a path for',
  unprovedNonAuthzOps:
    'operations whose input_execution or header_contract is still open (named per row), whatever their access claim: reads ' +
    'answered 2xx, and others where a prove round of any family already ran, a stored marker crossed personas, or a ' +
    'declared parameter is unsent',
}

/** The static legend of a `[worker events]` push (`renderWorkerEvents`), and how a Root waits for the next one. */
export function renderWorkerEventsLegend(): string {
  const lists = Object.entries(ROOT_FRONTIER_LEGEND).map(([key, meaning]) => `${key} (${meaning})`)
  return (
    'Sub-worker results come to you by themselves, as a [worker events] message before your next turn. Its rows: ' +
    'report (a settled worker, its slot free: workerId, area, status, turns, wireHops: host-recorded wire exchanges, ' +
    'proves: host-run prove rounds, confirmed: kernel confirmations, elapsedSec, summary), running (the same live ' +
    'counters of every running worker), quiet_worker (no turn, wire hop, prove or board post for silent_sec), open_lead ' +
    '(an open lead posted, or given back by a stopped worker, since you were last told) and frontier (what is left, by ' +
    `name: ${lists.join('; ')}). When the last running worker settles and something is still open, a ` +
    '[surface gap digest] row follows with the open_work counts: a fact, it holds nothing. ' +
    'Keep working while workers run. With nothing left to do but wait, reply with text only: while active_children > 0 ' +
    'you park at no cost; never run bash sleep to wait for workers: the host wakes you when a worker exits, confirms, ' +
    'posts a board note or goes quiet. A text-only reply runs nothing, so when you intend to call a tool, call it in ' +
    'that turn. With active_children=0 nothing will wake you: go on with the review, or finish the scan.'
  )
}
