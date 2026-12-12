/**
 * Universal Root Agent prompts (C47-MWPI W1-S4 cutover of the C43 Coordinator prompts): pure renders of raw host facts.
 *
 *   - `renderRootBrief()` — the Root's assignment, appended once after its opening facts: target mode, the host floor
 *     result, the resolved sub-worker topology (`max_children`, `spawn_worker` stays offered even at 0), the shared
 *     plane pointers the Root slices into parallel worker areas, the run-shared wire index, the compact `$0` repo
 *     topology digest (white-box), the stage-1 white-box audit lane (`stage1-audit-brief.ts`: audit workers spawned
 *     beside verify workers whenever source is mounted — brief prose only, never a host-forced spawn) and the
 *     live-wire-scout pass its first fan-out carries.
 *   - `renderRootWorkerBrief()` — the FULL, untruncated brief a Root-spawned sub-worker reads before its first turn
 *     (`audit`: zero target egress; `verify`: live proof through the broker). Briefs carry only the assignment: the
 *     goal and workflow line already sit in the worker system prompt.
 *   - `renderNarrationOnlyNotice()` — the ONE raw `[host notice]` fact line a tool-less Root turn appends (a narration
 *     turn is never a finish; only `finish_scan`, the turn gate, the deadline / abort or a provider failure end it).
 *
 * Zero framework hints, zero ranked probe-class checklists and no tenancy-only bias: the model decides from the facts.
 */
import { assertNever, type TargetMode } from './seam-contracts.ts'
import type { RootWorkerMode } from './coordinator-tool-surface.ts'
import { STRUCTURAL_INDEX_DOC } from '../../discovery/stage1-structural-index.ts'
import { ENTRYPOINT_SINK_INDEX_DOC } from '../../discovery/surface-entrypoint-sink-index.ts'
import { STAGE1_AUDIT_LANE_LINE } from './stage1-audit-brief.ts'

/** One raw observed-surface line (`/kovo-shared/observed-surface.jsonl`, published by `shared-plane-surface.ts`). */
export interface ObservedSurfaceLine {
  readonly protocol: string
  readonly record: Readonly<Record<string, unknown>>
}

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
        'kovo.get / kovo.fetchPageBundles / kovo.browser; browser frames land in /kovo-shared/wire-index.jsonl and ' +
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
  readonly floorSummary: string
  /** Resolved sub-worker ceiling (`0` = solo Root: `spawn_worker` stays offered and is refused). */
  readonly maxChildren: number
  /** Model-visible path of the run-shared wire index (its frame count is a settlement fact, never a Turn-0 one). */
  readonly wireIndex: { readonly path: string }
  /** White-box `$0` repo topology digest as a disk pointer only, 0 bytes inline (`null` = black-box: no repository). */
  readonly repoTopology: { readonly path: string } | null
}

/**
 * The live-wire-scout pass the Root's first fan-out carries: one universal browser + bundle round over the live target
 * (run by a verify sub-worker; by the Root itself only at `max_children=0`) so the run-shared wire index and
 * page-bundle archive are populated for every worker (no framework knowledge: the model chooses the pages; the host
 * only records what the browser and fetches saw).
 */
export const LIVE_WIRE_SCOUT_LINE =
  'Live wire scout in your first fan-out: one verify worker (or you, only when max_children=0) runs a kovo-run ' +
  'round that loads the target in kovo.browser (as each configured persona needed) and kovo.fetchPageBundles on the ' +
  'pages it reaches, so every browser frame lands in /kovo-shared/wire-index.jsonl and every fetched bundle in ' +
  '/kovo-shared/bundles/ for all workers; then rg / jq those files instead of re-fetching them.'

/** The shared-plane pointers the Root slices into disjoint worker areas (white-box adds the repo topology docs). */
function planePointersLine(whitebox: boolean): string {
  const docs = whitebox
    ? '/kovo-shared/repo-tree.md, /kovo-shared/repo-files.txt, ' +
      `/kovo-shared/${STRUCTURAL_INDEX_DOC}, /kovo-shared/${ENTRYPOINT_SINK_INDEX_DOC}, /kovo-shared/surface/`
    : '/kovo-shared/surface/'
  return (
    `Shared plane pointers: ${docs}, /kovo-shared/observed-surface.jsonl — hand each worker its slice ` +
    '(paths / route families) in its brief so it reads them itself instead of you reading them turn by turn.'
  )
}

/** The Root's assignment: one reviewer of the whole target that may delegate leased areas to sub-workers. */
export function renderRootBrief(f: RootBriefFacts): string {
  return [
    `[root brief] You are the Root on ${f.target}: split the whole authorized target into disjoint leased areas ` +
      'and fan them out at once — several spawn_worker calls in ONE turn launch concurrently (verify, the default: ' +
      'source reading plus live probes and kernel proofs; audit: source only, no target egress, no proofs, run ' +
      'beside verify workers whenever source is mounted); their reports arrive through wait_for_workers, ' +
      'message_worker steers a running worker.',
    targetModeLine(f.targetMode),
    `Host deterministic floor (already ran): ${f.floorSummary}`,
    `Sub-workers: max_children=${f.maxChildren} at boot (idle worker slots = max_children - active_children; ` +
      'the host facts of every turn carry the live max_children, re-sized from the realized $ per agent-second against ' +
      'the remaining budget and window; spawn_worker is refused with raw host facts when no slot is free).',
    planePointersLine(f.repoTopology !== null),
    `Run-shared wire index: ${f.wireIndex.path} (every worker's browser rounds append frames to it; jq / rg it ` +
      'any time).',
    f.repoTopology
      ? `Repository topology ($0 digest, on disk, not inlined): ${f.repoTopology.path} — rg / sed -n it to slice areas.`
      : '',
    f.repoTopology ? STAGE1_AUDIT_LANE_LINE : '',
    LIVE_WIRE_SCOUT_LINE,
  ]
    .filter(Boolean)
    .join('\n')
}

/** The full brief a Root-spawned sub-worker reads before its first turn (never cut at the board entry ceiling). */
export function renderRootWorkerBrief(
  workerId: string,
  spec: { readonly mode: RootWorkerMode; readonly area: string; readonly brief: string },
): string {
  return `[root brief for ${workerId} — mode ${spec.mode}, area ${spec.area}]\n${spec.brief}`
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

/** The Root's control-tool names, cited verbatim in the notice. */
export interface RootControlToolNames {
  readonly spawn: string
  readonly wait: string
  readonly message: string
  readonly finish: string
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
export function renderNarrationOnlyNotice(
  f: NarrationOnlyFacts,
  tools: RootControlToolNames,
): string {
  const window = f.windowSec === null ? 'none' : `${f.windowSec}s`
  return (
    `[host notice] No tool called (narration only). active_workers=${f.activeWorkers} idle_slots=${f.idleSlots} ` +
    `spend=$${f.spendUsd.toFixed(2)}/$${f.budgetUsd.toFixed(2)} elapsed=${Math.round(f.elapsedSec)}s/${window}. ` +
    `Call a tool (${tools.spawn} / ${tools.wait} / ${tools.message} / bash) or call ${tools.finish} when done.`
  )
}
