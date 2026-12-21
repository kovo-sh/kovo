/**
 * Universal Root Agent prompts (C47-MWPI W1-S4 cutover of the C43 Coordinator prompts): pure renders of raw host facts.
 *
 *   - `renderRootBrief()` — the Root's assignment, appended once after its opening facts: target mode, the Turn-0
 *     orientation card (`buildRootOrientationCard`: floor result, observed route prefixes and, white-box, structural
 *     counts + the `$0` repo topology head, inlined once so checkpoint resets re-deliver it verbatim), the resolved
 *     sub-worker topology (`max_children`, `spawn_worker` stays offered even at 0), the shared plane pointers the Root
 *     slices into parallel worker areas and the run-shared wire index, plus one non-mandatory class-balance cue
 *     (`classBalanceLine`), and on a `--focus-report` run 2 factual lines naming the staged report doc; on a dev-only
 *     `--focus-endpoint` run 1 line naming the operator endpoints to explore and verify first.
 *   - `renderRootWorkerBrief()` — the FULL, untruncated brief a Root-spawned sub-worker reads before its first turn
 *     (both modes run the full Script API: `audit` source-first, `verify` probe-first). Briefs carry only the assignment: the
 *     goal and workflow line already sit in the worker system prompt. A `spawn_worker` lens / attempt / lead focus
 *     (`renderWorkerFocusLines`) opens that brief, never the system prompt: every lens shares ONE byte-identical
 *     `child_verify` head (KV prefix).
 *   - `renderNarrationOnlyNotice()` — the ONE raw `[host notice]` fact line a tool-less Root turn appends (a narration
 *     turn is never a finish; only `finish_scan`, the turn gate, the deadline / abort or a provider failure end it).
 *
 * Zero framework hints, zero ranked probe-class checklists and no tenancy-only bias: the model decides from the facts.
 */
import { assertNever, type TargetMode } from './seam-contracts.ts'
import type { RootWorkerMode, SwarmLens } from './coordinator-tool-surface.ts'
import { STRUCTURAL_INDEX_DOC } from '../../discovery/stage1-structural-index.ts'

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
        'user.fetch / kovo.fetchPageBundles / kovo.browser; browser frames land in /kovo-shared/wire-index.jsonl and ' +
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
  /** The Turn-0 orientation card text (`buildRootOrientationCard`), floor result included. */
  readonly orientationCard: string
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
      'counts only once kovo-run --prove confirms it through the kernel.',
  ]
}

/** The 2 factual `--focus-report` lines (none on any other run, so their briefs stay byte-identical). */
function focusReportLines(focus: RootBriefFacts['focusReport']): string[] {
  if (focus === undefined) return []
  return [
    `Focus report: /kovo-shared/${focus.sharedDoc} holds the operator's seeded leads (unverified hypotheses; ` +
      'rg / jq it and hand each lead to a worker brief).',
    'This --focus-report run skipped the deterministic floor crawl and the depth-0 browser seed; a lead counts ' +
      'only once kovo-run --prove confirms it through the kernel.',
  ]
}

/** The shared-plane pointers the Root slices into disjoint worker areas (white-box adds repo topology + code graph). */
function planePointersLine(mode: TargetMode): string {
  const docs =
    mode.kind === 'blackbox'
      ? ''
      : '/kovo-shared/repo-tree.md, /kovo-shared/repo-files.txt, ' +
        `/kovo-shared/${STRUCTURAL_INDEX_DOC}, /kovo-shared/code-graph.md (kovo-graph ` +
        'overview|callers|decorated|subclasses), '
  return (
    `Shared plane pointers: ${docs}/kovo-shared/observed-surface.jsonl — hand each worker its slice ` +
    '(paths / route families) in its brief to read itself, not you turn by turn.'
  )
}

/**
 * The ONE non-mandatory class-balance cue (never a gate): the Root's first fan-out may cover distinct verification
 * classes instead of one. Audit-mode mechanics are stated once, on the `spawn_worker` schema.
 */
const CLASS_BALANCE_LINE =
  'Optional: balance the first spawn_worker lanes across distinct verification classes (access control, ' +
  'auth / session lifecycle, browser_exec / blind_exec / oob_custody / open_redirect, state / race) rather than ' +
  'one.'

/**
 * Lane-shape guidance (prose only, never a cap or gate): depth over fragmentation, and audit lanes beside verify
 * lanes when source is readable. Run-constant per target mode, so the Root prefix stays KV-stable.
 */
function laneShapeLine(mode: TargetMode): string {
  const depth =
    'Prefer fewer, deeper workers: give each worker a whole module or route family so it reuses its warm ' +
    'repository understanding and cache across related routes, rather than many short-lived single-route workers.'
  if (mode.kind === 'blackbox') return depth
  return (
    'Lane roles: audit workers systematically review source across modules for every Critical / High class — ' +
    'authorization and unauthenticated handlers (cross-tenant access, privilege escalation, missing guards), ' +
    'expression / command / query evaluation (compute_expr, query_differential), stored client-side script ' +
    '(browser_exec), unauthenticated file exposure and outbound fetch custody (oob_custody) — and post leads; ' +
    'verify workers prove or falsify concrete ' +
    'candidate endpoints. With source available, pair 1-2 deep audit lanes alongside the verify lanes instead of a ' +
    `verify-only fan-out. ${depth}`
  )
}

/** The Root's assignment: one reviewer of the whole target that may delegate leased areas to sub-workers. */
export function renderRootBrief(f: RootBriefFacts): string {
  return [
    `[root brief] You are the Root on ${f.target}: split the whole authorized target into disjoint leased areas ` +
      'and fan them out at once — several spawn_worker calls in ONE turn launch concurrently (verify, the default: ' +
      'probe-first source reading, live probes and kernel proofs; audit: lease-free and source-first with the same ' +
      'kovo-run Script API, posts leads for verify workers to prove); their ' +
      'reports arrive through wait_for_workers, message_worker steers a running worker, stop_worker cancels one.',
    targetModeLine(f.targetMode),
    CLASS_BALANCE_LINE,
    laneShapeLine(f.targetMode),
    f.orientationCard,
    `Sub-workers: max_children=${f.maxChildren} at boot (idle worker slots = max_children - active_children; ` +
      'the host facts of every turn carry the live max_children, re-sized from the realized $ per agent-second against ' +
      'the remaining budget and window; spawn_worker is refused with raw host facts when no slot is free).',
    planePointersLine(f.targetMode),
    `Run-shared wire index: ${f.wireIndex.path} (every worker's browser rounds append frames to it; jq / rg it ` +
      'any time).',
    ...focusReportLines(f.focusReport),
    ...focusEndpointLines(f.focusEndpoints),
  ].join('\n')
}

/** The full brief a Root-spawned sub-worker reads before its first turn (never cut at the board entry ceiling). */
export function renderRootWorkerBrief(
  workerId: string,
  spec: { readonly mode: RootWorkerMode; readonly area: string; readonly brief: string },
): string {
  return `[root brief for ${workerId} — mode ${spec.mode}, area ${spec.area}]\n${spec.brief}`
}

/** The fixed paragraph of each lens (run-constant text; it opens the worker brief, never the system prompt). */
const LENS_PARAGRAPH: Readonly<Record<SwarmLens, string>> = {
  cross_tenant:
    'Lens cross_tenant: test whether a principal of one tenant can read, change or enumerate records another ' +
    'tenant owns in your area (control: the owning persona; variant: a persona of another tenant).',
  vertical_role:
    'Lens vertical_role: test whether a lower-privilege persona can invoke an operation the target reserves for a ' +
    'higher role in your area (control: the entitled persona; variant: the lower-ranked one).',
  state_mutation:
    'Lens state_mutation: test the writes and state transitions in your area: changes to records the persona does ' +
    'not own, steps a workflow should forbid, fields a client should not set, and concurrent writes that should ' +
    'have one winner.',
  browser_client:
    'Lens browser_client: test what the browser executes or follows in your area: script execution from ' +
    'attacker-controlled input, redirects to off-origin targets, and client-side session or token handling ' +
    '(kovo.browser records the frames).',
}

/** A spawn's focus as raw host facts: its lens (`null`: general), pass@k slot and followed board lead line. */
export interface WorkerFocusFacts {
  readonly lens: SwarmLens | null
  readonly attempt: { readonly group: string; readonly slot: number; readonly k: number } | null
  /** The followed lead's board line (`renderSwarmBoardEvent`), or `null`. */
  readonly leadLine: string | null
}

/**
 * W5-5: a lens-scoped worker's out-of-lens hand-off (brief only, never the KV-cached system prompt): a concrete defect
 * outside its lens becomes a board lead another lane verifies instead of being dropped.
 */
const OUT_OF_LENS_HANDOFF =
  'If you spot a concrete defect outside your lens, post it with ' +
  "`kovo-board lead <area> --route 'METHOD /path' <text>` so another lane verifies it."

/** The focus lines that open a sub-worker brief (none for a general, primary, lead-less spawn). */
export function renderWorkerFocusLines(f: WorkerFocusFacts): string[] {
  const { lens, attempt, leadLine } = f
  return [
    lens === null ? '' : LENS_PARAGRAPH[lens],
    attempt === null
      ? ''
      : `[attempt ${attempt.group} slot ${attempt.slot}/${attempt.k}] ${attempt.k} independent attempts share ` +
        "this area and lens; a sibling's confirmation reaches you as an attempt_group board fact.",
    leadLine === null ? '' : `[lead] ${leadLine}`,
    lens === null ? '' : OUT_OF_LENS_HANDOFF,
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
    `[host notice] No tool called (narration only). active_workers=${f.activeWorkers} idle_slots=${f.idleSlots} ` +
    `spend=$${f.spendUsd.toFixed(2)}/$${f.budgetUsd.toFixed(2)} elapsed=${Math.round(f.elapsedSec)}s/${window}.`
  )
}
