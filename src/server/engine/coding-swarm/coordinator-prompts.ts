/**
 * Universal Root Agent prompts (C47-MWPI W1-S4 cutover of the C43 Coordinator prompts): pure renders of raw host facts.
 *
 *   - `renderRootBrief()` — the Root's assignment, appended once after its opening facts: target mode (checkpoint
 *     resets re-deliver the brief verbatim), the resolved
 *     sub-worker topology (`max_children`, `spawn_worker` stays offered even at 0), the shared plane pointers and the
 *     run-shared wire index. The Root owns the full loop (read, explore, prove) and is
 *     told to fan out over disjoint unvisited areas before its own deep-dives; how many workers and which areas stay
 *     its judgment (no lens, lane, class cue or worker count), beside the timing fact that initial spawns made before
 *     the first `kovo-run` overlap the host's fork prewarm, and the unproved served routes idle slots can prove now.
 *     On a `--focus-report` run 2 factual lines name the staged report doc; on a dev-only `--focus-endpoint` run 1 line
 *     naming the operator endpoints to explore and verify first.
 *   - `renderRootWorkerBrief()` — the FULL, untruncated brief a Root-spawned sub-worker reads before its first turn
 *     (full Script API). Briefs carry only the assignment: the
 *     goal and workflow line already sit in the worker system prompt. A `spawn_worker` attempt / lead focus
 *     (`renderWorkerFocusLines`) opens that brief, never the system prompt: every child shares ONE byte-identical head
 *     (KV prefix).
 *   - `renderNarrationOnlyNotice()` — the ONE raw `[host notice]` fact line a tool-less Root turn appends (a narration
 *     turn is never a finish; only `finish_scan`, the turn gate, the deadline / abort or a provider failure end it).
 *
 * Zero framework hints, zero ranked probe-class checklists and no tenancy-only bias: the model decides from the facts.
 */
import { assertNever, type TargetMode } from './seam-contracts.ts'
import { OPENAPI_ROUTES_DOC } from './shared-plane-readme.ts'

function targetModeLine(mode: TargetMode): string {
  switch (mode.kind) {
    case 'whitebox':
    case 'hybrid':
      return (
        `Target mode: ${mode.kind} (read-only source mount under /repos beside the live target ` +
        `${mode.liveBaseUrl}).`
      )
    case 'blackbox':
      return (
        `Target mode: blackbox (no source; workers resolve the live surface of ${mode.liveBaseUrl} with ` +
        'user.fetch / kovo.fetchPageBundles / user.newPage(); browser frames land in /kovo-shared/wire-index.jsonl and ' +
        'fetched page bundles in /kovo-shared/bundles/).'
      )
    default:
      return assertNever(mode, 'TargetMode')
  }
}

/** Raw facts of the Root's brief (rendered once at boot; a checkpoint reset re-delivers it verbatim). */
export interface RootBriefFacts {
  readonly target: string
  readonly targetMode: TargetMode
  /** Resolved sub-worker ceiling (`0` = solo Root: `spawn_worker` stays offered and is refused). */
  readonly maxChildren: number
  /** Model-visible path of the run-shared wire index (its frame count is a settlement fact, never a Turn-0 one). */
  readonly wireIndex: { readonly path: string }
  /** `--focus-report` seeded-lead micro-run: the staged report's plane doc (absent on every other run). */
  readonly focusReport?: { readonly sharedDoc: string }
  /** Dev-only `--focus-endpoint` specs, verbatim operator text (absent on every unfocused run). */
  readonly focusEndpoints?: readonly string[]
}

/** The `--focus-endpoint` lines (none on an unfocused run, so its brief stays byte-identical). */
function focusEndpointLines(endpoints: RootBriefFacts['focusEndpoints']): string[] {
  if (endpoints === undefined || endpoints.length === 0) return []
  return [
    `Focus endpoints (operator --focus-endpoint): ${endpoints.map(e => JSON.stringify(e)).join(', ')}. Explore and ` +
      'verify these endpoints first: resolve each against the source and live surface, and trace its routing, ' +
      'authorization guards, controller, service and policy code paths before any unrelated route; a finding still ' +
      'counts only once the kernel confirms its kovo.probe script.',
  ]
}

/** The 2 factual `--focus-report` lines (none on any other run, so their briefs stay byte-identical). */
function focusReportLines(focus: RootBriefFacts['focusReport']): string[] {
  if (focus === undefined) return []
  return [
    `Focus report: /kovo-shared/${focus.sharedDoc} holds the operator's seeded leads (unverified hypotheses; ` +
      'rg / jq it; prove one yourself or post it with kovo-board lead).',
    'A lead counts only once the kernel confirms its kovo.probe script.',
  ]
}

/** The shared-plane pointers the Root reads (and slices into a brief when it spawns; white-box adds topology + graph). */
function planePointersLine(mode: TargetMode): string {
  const docs =
    mode.kind === 'blackbox'
      ? ''
      : '/kovo-shared/repo-tree.md, /kovo-shared/repo-files.txt, ' +
        '/kovo-shared/code-graph.md (kovo-graph overview|callers|decorated|subclasses), '
  return (
    `Shared plane pointers: ${docs}/kovo-shared/${OPENAPI_ROUTES_DOC} (declared-spec operations; empty or absent ` +
    'until a spec declares or serves one), /kovo-shared/observed-surface.jsonl — rg / jq them yourself; a spawned worker ' +
    'gets its slice (paths / route families) in its brief to read itself.'
  )
}

/** The Root's assignment: one reviewer of the whole target that may delegate areas to sub-workers. */
export function renderRootBrief(f: RootBriefFacts): string {
  return [
    `[root brief] You are the Root on ${f.target} and own the full loop: read source, explore the live ` +
      'target with kovo-run, and prove each differential with a kovo.probe script. Fan-out over disjoint ' +
      'unvisited areas comes before your own deep-dives: spawn_worker delegates an independent source area, route ' +
      'family or role to a parallel sub-worker while you investigate another, ' +
      'wait_for_workers joins its report, message_worker steers it, stop_worker cancels it.',
    targetModeLine(f.targetMode),
    `Sub-workers: max_children=${f.maxChildren} at boot (idle worker slots = max_children minus the ` +
      'running ones; the host facts of every turn carry the live max_children, re-sized from the realized $ per agent-second against ' +
      'the remaining budget and window; spawn_worker is refused with raw host facts when every slot is taken).',
    'Worker startup overlap: when you delegate, spawn your initial workers on Turn 0, ahead of or in the same turn ' +
      'as your first kovo-run. Workers then start while any kovo.fork() universe the host prewarms is still ' +
      'booting, instead of waiting behind your own probing.',
    planePointersLine(f.targetMode),
    `Run-shared wire index: ${f.wireIndex.path} (every worker's browser rounds append frames to it; jq / rg it ` +
      'any time).',
    'Split (same tools): each area worker reads one disjoint area, posts kovo-board leads and settles each one ' +
      'itself, in the same session, with a kovo.probe script run with `kovo-run`, ' +
      'or `kovo-run --oracle <id>` when the lead names an oracle (`kovo-run --oracle <id> --dry-run` prints its contract). ' +
      'The host starts no worker on a lead: prove a hypothesis of your own yourself, or pass its lead to spawn_worker; ' +
      'to add facts for a running worker, message_worker it.',
    'Unowned queue: every wait_for_workers result carries unownedOperations, all operations with an outstanding proof ' +
      'family that no worker claimed a lead on: answered 2xx or 3xx, or named by source or a spec, sent or not. Each row ' +
      'has method, pathTemplate, origin, answeringPersonas (statuses per persona; {}: never sent), personaCoverage ' +
      '(cross_persona_2xx, single_persona_2xx, redirect_only or unserved; a single_persona_2xx row only needs the same ' +
      'request replayed as another persona), proveAttempts and outstandingProofFamilies. Several ?query variants of one ' +
      'REST path are one row under the bare path. A later result lists only new or changed rows and the removed ones; every other earlier ' +
      'row still stands. With no worker running, wait_for_workers returns at once.',
    'Prove fan-out: while the queue has rows, idle_worker_slots > 0 and budget is left, keep spawning parallel prove ' +
      'workers on small named batches of related rows, beside the area workers still reading and ' +
      'without waiting for every directory to be explored. Put each exact operation, origin, answering personas and ' +
      'outstanding families in the brief. The host does not read briefs: a row you briefed stays listed until its worker ' +
      'claims a lead on it or the kernel judges it, so do not brief it twice.',
    'Unowned rows: no worker is assigned to an unproved_* row, unproved_delete_beside_collection_403 and the writes ' +
      'included, until you spawn one on it. The served_2xx leads beside open_leads are unclaimed too: each names a ' +
      'verified source line and a route the wire already answered 2xx.',
    'Negative notes: a "dead" or "skip" note counts only for the exact fixtures / object instances it lists. It never ' +
      'rules out an unsent_mutating_ops row while another fixture or instance is untested; ask for the list in each brief.',
    'Worker briefs: give each worker one cohesive module or directory (not a bundle of several) and concrete starting ' +
      'points, taken from the unvisited_graph_dirs and unsent operations of route-coverage.json. As workers exit, spawn ' +
      'replacements for the disjoint unvisited_graph_dirs left while idle_worker_slots > 0.',
    ...focusReportLines(f.focusReport),
    ...focusEndpointLines(f.focusEndpoints),
  ].join('\n')
}

/** The full brief a Root-spawned sub-worker reads before its first turn (never cut at the board entry ceiling). */
export function renderRootWorkerBrief(
  workerId: string,
  spec: { readonly area: string; readonly brief: string },
): string {
  return `[root brief for ${workerId} — area ${spec.area}]\n${spec.brief}`
}

/** A spawn's focus as raw host facts: its pass@k slot and followed board lead line. */
export interface WorkerFocusFacts {
  readonly attempt: { readonly group: string; readonly slot: number; readonly k: number } | null
  /** The followed lead's board line (`renderSwarmBoardEvent`), or `null`. */
  readonly leadLine: string | null
}

/** The focus lines that open a sub-worker brief (none for a plain spawn). */
export function renderWorkerFocusLines(f: WorkerFocusFacts): string[] {
  const { attempt, leadLine } = f
  return [
    attempt === null
      ? ''
      : `[attempt ${attempt.group} slot ${attempt.slot}/${attempt.k}] ${attempt.k} independent attempts share ` +
        "this area; a sibling's confirmation reaches you as an attempt_group board fact.",
    leadLine === null ? '' : `[lead] ${leadLine}`,
  ].filter(Boolean)
}

// ---- Narration-only Root turn ----

/** Live raw facts at a tool-less Root turn (the same values the `[host progress]` line reports). */
export interface NarrationOnlyFacts {
  /** Running sub-workers. */
  readonly activeWorkers: number
  readonly idleSlots: number
  readonly spendUsd: number
  readonly budgetUsd: number
  readonly elapsedSec: number
  /** Total run window in seconds (`null`: no deadline). */
  readonly windowSec: number | null
}

/** `elapsed + seconds to deadline` (`null` without a deadline): the run window the notice reports. */
export function coordinatorWindowSec(
  elapsedSec: number,
  deadlineMs: number | null,
  nowMs: number,
): number | null {
  if (deadlineMs === null) return null
  return Math.round(elapsedSec + Math.max(0, (deadlineMs - nowMs) / 1000))
}

/** The ONE `[host notice]` line appended as a new user message after a tool-less Root turn (KV prefix untouched). */
export function renderNarrationOnlyNotice(f: NarrationOnlyFacts): string {
  const window = f.windowSec === null ? 'none' : `${f.windowSec}s`
  return (
    `[host notice] No tool called (narration only). active_workers=${f.activeWorkers} ` +
    `idle_slots=${f.idleSlots} ` +
    `spend=$${f.spendUsd.toFixed(2)}/$${f.budgetUsd.toFixed(2)} elapsed=${Math.round(f.elapsedSec)}s/${window}.`
  )
}
