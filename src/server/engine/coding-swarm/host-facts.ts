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
  | 'unsent_mutating_ops'
  | 'get_only_paths'
  | 'unsent_allowed_methods'
  | 'idle_worker_slots'
  | 'max_children'
  | 'active_auditors'
  | 'active_provers'
  | 'lab_copy'
  | 'uncollected_reports'
  | 'proves_run'
  | 'confirmed'
  | 'confirmed_footholds'
  | 'policy_sealed_footholds'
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
  | 'probed_unserved_ops'
  | 'live_routes'
  | 'verbs_sent'
  | 'declared_spec_ops'
  | 'unanchored_sibling_files'
  | 'open_work'
  | 'route_coverage'

/** One-line meaning of every Root footer segment (the static legend; 1:1 with {@link RootFooterKey}, render order). */
const ROOT_PROGRESS_LEGEND: Readonly<Record<RootFooterKey, string>> = {
  left: '$<usd> (<pct>%) / <sec>s you and your workers may still use (% of the whole budget)',
  active_children: 'running sub-workers',
  open_leads:
    'unclaimed, unsettled leads (untagged: no oracle); served_2xx: verified --at, and route ' +
    'answered 2xx or redirected a write',
  unsent_mutating_ops: 'state-changing operations no request reached',
  get_only_paths: 'paths GET was sent to and no state-changing method was',
  unsent_allowed_methods:
    'paths whose 405 / OPTIONS Allow header named methods no request used there',
  idle_worker_slots: 'provers you can still spawn (auditors share the pool)',
  max_children: 'live sub-worker ceiling',
  active_auditors: 'running auditors',
  active_provers: 'running provers',
  lab_copy: 'first lab copy, while being prepared',
  uncollected_reports: 'settled reports not pushed to you yet',
  proves_run: 'kernel proves as N (authz=A non_authz=B)',
  confirmed: 'kernel confirmations, same split',
  confirmed_footholds: '<receiptId> <worker> <operation> (oracle); a base for a next step',
  policy_sealed_footholds:
    'proofs whose effect is sealed for policy review, never in confirmed and no --parent-receipt: <worker>:p<N> ' +
    '<operation> (input tested, JSON paths of served ids and tokens); fork_from that worker for a next step',
  transport_error_unresolved: 'prove keys last settled by a transport failure',
  reject_split:
    'all unconfirmed proves by kind; policy_sealed: live effects sealed for policy review; ' +
    'only kernel_open gaps reached the kernel',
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
  probed_unserved_ops: 'open operations sent to that the app never acted on',
  live_routes: 'distinct METHOD /template operations the wire answered 2xx / 3xx',
  verbs_sent: 'sends per HTTP method, all rounds',
  declared_spec_ops: 'operations a repo or served spec names (0: none seen)',
  unanchored_sibling_files:
    'files with no registered route beside one that has (kovo-board route); route_files shows what was read of the rest',
  open_work:
    'left to try (none: nothing): untried or unsettled 2xx writes, unsent writes, unproved reads and redirects (access control); ' +
    'unsent_source_reads named in source; all open proofs beside access control; unplaced GraphQL fields and open leads',
  route_coverage:
    'path of route-coverage.json: one operations[] row per operation ({op, origin, state: unsent|probed_unserved|acted, sources, ' +
    'authEvidence (each answer by persona), proofs, liveExemplar}), mounts, anchoredDirs, each open_operations, get_only_paths ' +
    'and unsent_allowed_methods row, each unanchored_sibling_files path and route_files row (jq it)',
}

/** Every Root footer key in render order (the legend's own key order: exhaustive by the `Record` type). */
export const ROOT_FOOTER_KEYS: readonly RootFooterKey[] = Object.keys(
  ROOT_PROGRESS_LEGEND,
) as RootFooterKey[]

/** The lists named under a `[host progress]` line (`root-open-work-lines.ts`). */
export type RootOpenWorkKey =
  | 'unproved_served_claims'
  | 'active_claims'
  | 'traced_sinks'
  | 'route_files'
  | 'unsent_mutating_ops'
  | 'probed_unserved_ops'
  | 'unvisited_source_dirs'
  | 'unsent_source_reads'
  | 'unplaced_graphql_ops'

/** What each {@link RootOpenWorkKey} line says. */
const ROOT_OPEN_WORK_LEGEND: Readonly<Record<RootOpenWorkKey, string>> = {
  unproved_served_claims:
    'writes the app carried out, reads it served and redirects that set a cookie, one row per operation and ' +
    'served-id parameters sent (its open claim classes); coverage: 2xx reach; served: who drew 2xx; ' +
    'untested: who drew no answer (anonymous: no keyless request yet); proves: prove rounds run; ' +
    'servedOwners=(<served>,<owner>): whose canary the answer showed; siblingWrites: open writes there; ' +
    'at, guard: its handlers and their guard notes',
  active_claims: 'leads (#N) and operations held now',
  traced_sinks:
    '<write>(<persona>)-><read>(<persona>): a marker the write stored, shown by the read; raw, no verdict',
  route_files:
    'files with a registered route: ops=<operations registered there> read=<lines bash showed any session>/<all lines>',
  unsent_mutating_ops:
    'the footer count, named; sibling_acted: personas its path acted for; ' +
    'siblingReadOwners: servedOwners of its reads; handler_file_acted: acted ops of its file',
  probed_unserved_ops:
    'the footer count, named: answered=<persona>:<statuses>, untested as above; a verdict closes a row, a refusal does not',
  unvisited_source_dirs: 'topmost live-code directories with no anchor below them',
  unsent_source_reads: 'other unsent operations',
  unplaced_graphql_ops: 'schema fields with no known path, counted (+new -closed)',
}

/** The static legend of the Root's `[host progress]` footer, one `key: meaning` row per {@link RootFooterKey}. */
export function renderRootProgressLegend(): string {
  const rows = ROOT_FOOTER_KEYS.map(key => `${key}: ${ROOT_PROGRESS_LEGEND[key]}`)
  const openWork = Object.entries(ROOT_OPEN_WORK_LEGEND).map(([key, says]) => `${key}: ${says}`)
  return (
    'Each [host progress] line appends your footer: the first carries every fact, later ones only left, ' +
    'worker and open lead counts, open_work, unsent_mutating_ops, probed_unserved_ops, ' +
    'route_coverage and changed facts (one that drops out reads ' +
    '<key>=none: now zero / cleared); ' +
    'other zero or empty facts are omitted; host notices ' +
    `carry the full footer: ${rows.join('; ')}. ` +
    `[host facts] lines under it name rows, later only new or changed (+) and closed (-) ones: ${openWork.join('; ')}.`
  )
}

/** One-line meaning of every list in a `[worker events]` frontier delta. */
const ROOT_FRONTIER_LEGEND: Readonly<Record<keyof RootFrontier, string>> = {
  untriedServedWrites:
    'writes answered 2xx, or only by a 302 / 303, on which no access prove reached a verdict',
  untriedFamilyWrites: 'such writes with another proof family untried, and those families',
  unprovedServedReads: 'reads answered 2xx to a persona with no settled access prove there yet',
  unsentMutating: 'state-changing operations no request has reached',
  probedUnservedOps:
    'open operations the app acted on no request of, with the statuses each persona drew and who is untested',
  unsentForms: 'operations a served page submits a <form> to that no request has reached',
  unsentAllowed: 'methods a 405 / OPTIONS Allow header named that no request used on that path',
  unprovedRedirectOps: 'unproved operations answered by a redirect and never 2xx',
  unprovedNonAuthzOps:
    'operations with open input_execution, header_contract, cross_site, protocol_state or disclosure: 2xx responses, writes that acted ' +
    'and redirected, answers that issued a credential, ' +
    'and rows with a prove attempt, a marker crossing personas, or a sent request with an unsent declared parameter',
}

/** The static legend of a `[worker events]` push (`renderWorkerEvents`), and how a Root waits for the next one. */
export function renderWorkerEventsLegend(): string {
  const lists = Object.entries(ROOT_FRONTIER_LEGEND).map(([key, meaning]) => `${key} (${meaning})`)
  return (
    'Sub-worker results come to you by themselves, as a [worker events] message before your next turn. Its rows: ' +
    'report (a settled worker, its slot free: workerId, area, status, turns, wireHops: host-recorded wire exchanges, ' +
    "proves: host-run prove rounds, confirmed: kernel confirmations, elapsedSec, summary; an auditor's summary ends with one " +
    '[host facts] route_file=<path> unread=<lines bash showed no session>/<all lines> line per file it registered a ' +
    'route in), running (the same live ' +
    'counters of every running worker; activeForks on an auditor: the running provers forked from it), quiet_worker ' +
    '(no turn, wire hop, prove or board post for silent_sec), open_lead ' +
    '(an open lead posted, or given back by a stopped worker, since you were last told), held_lead (a lead a session is ' +
    'settling now; seq: its number, claimedBy: who holds it), priorAttempts on either (times a worker claimed it, a current ' +
    'claim included; left out at 0), frontier_added and ' +
    'frontier_removed (entries added to or removed from each list since the last push), and route_coverage (the full ' +
    `route-coverage.json). Frontier lists: ${lists.join('; ')}. ` +
    'While workers run, triage: fill idle slots, steer a warm worker with message_worker, preempt one with stop_worker. ' +
    'When all slots are occupied with high-impact work and nothing needs steering, reply with a brief text-only line ' +
    '(zero tool calls) to park at zero cost: while active_children > 0, ' +
    'never run bash sleep to wait for workers: the host wakes you when a worker exits, confirms, ' +
    'seals a proof, posts a lead or note or goes quiet. A text-only reply runs nothing, so when you intend to call a tool, call it in ' +
    'that turn. With active_children=0 nothing will wake you: go on with the review, or finish the scan.'
  )
}

/** What a tool-less Root reply is answered with when no worker runs and no report is unread: nothing would wake it. */
export const ROOT_IDLE_NOTICE =
  '[host notice] No tool called (narration only). No worker is running, so nothing will wake you: call a tool to go on. ' +
  'The scan stays open until finish_scan.'
