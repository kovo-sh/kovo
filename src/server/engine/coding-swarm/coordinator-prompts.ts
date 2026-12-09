/**
 * Bitter-Lesson Coordinator prompts (C43 W1, `coding-swarm-coordinator`): pure renders of raw host facts, nothing else.
 *
 *   - `buildCoordinatorSystemPrompt()` — run-constant (byte-identical across runs and handoff sessions: one KV-cache
 *     head) in the operator-approved 4-part structure (`BITTER-LESSON-PROMPTS: a`, `swarm-prompt-doctrine.ts`): goal,
 *     scope pointer, non-destructive safety rules, then the universal tool docs, raw host telemetry, the canonical
 *     kernel oracle catalog straight from `describeOracles()` and the shared engine-neutral Script API
 *     (`codingSwarmProofApiPreamble('brief')`, whose oracle lines are the SAME `swarm-floor.ts` catalog every worker
 *     prompt embeds).
 *   - `renderCoordinatorOpening()` — target / scope / personas, white-box `/repos` vs black-box live-only facts, slots,
 *     the host floor result, the run-shared `/kovo-shared` plane (its entries and the live wire-index frame count,
 *     black-box and white-box alike), the compact `$0` repo topology digest (`repo-tree.md`, white-box) and a compact
 *     multi-protocol summary of the raw observed surface (protocol counts, field keys, sample lines per protocol; the
 *     full JSONL is `/kovo-shared/observed-surface.jsonl`).
 *   - `parseWorkerBrief()` / `renderWorkerBrief()` — the FULL, untruncated brief handed straight to a worker session;
 *     `renderSoloLeadBrief()` — the slot-1 warm lead's brief, opening with the live-wire-scout pass.
 *   - handoff texts (H3): the proactive >= 85% instruction and the fresh-session seed.
 *
 * Zero framework hints, zero ranked probe-class checklists and no tenancy-only bias: the model decides from the facts.
 */
import { describeOracles } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { assertNever, type TargetMode } from './seam-contracts.ts'
import { codingSwarmProofApiPreamble, renderNewestWithinBytes } from './swarm-floor.ts'
import type { SwarmFloorPersona } from './swarm-floor.ts'
import {
  COORDINATOR_TELEMETRY_DOCS,
  COORDINATOR_WORKFLOW_LINE,
  NON_DESTRUCTIVE_SAFETY_RULES,
  OBSERVED_SURFACE_SEED_NOTE,
  personaPromptLabel,
  SWARM_IMPACT_GOAL,
  WORKER_TOOL_DOCS,
  WORKER_WORKFLOW_LINE,
} from './swarm-prompt-doctrine.ts'

/** One line per canonical kernel oracle: settlement, aliases, default mode and the catalog dialect modes. */
export function renderOracleCatalog(): string {
  return describeOracles()
    .map(o => {
      const modes = [...new Set(o.dialects.map(d => d.mode))].join('|')
      return [
        `- ${o.canonical}: settlement=${o.settlement}`,
        o.aliases.length > 0 ? `aliases=${o.aliases.join(',')}` : '',
        o.defaultMode !== undefined ? `defaultMode=${o.defaultMode}` : '',
        modes ? `modes=${modes}` : '',
        o.readOnly ? 'read-only' : 'state-changing',
        o.note ?? '',
      ]
        .filter(Boolean)
        .join(' ')
    })
    .join('\n')
}

const SYSTEM_HEAD = `\
You are the Coordinator of a defensive QA swarm on an authorized target.
${SWARM_IMPACT_GOAL}
Scope & personas: the target, in-scope origins, white-box /repos or black-box mode, configured personas and the raw
observed-surface digest are in your opening facts.
${NON_DESTRUCTIVE_SAFETY_RULES}
Your tools:
- bash: read-only discovery in your own workspace (rg, jq, sed -n, ls, find over /repos and /kovo-scratch).
  kovo-board fact <text> posts a note on the shared board. You never send target traffic yourself: workers do.
- spawn_worker({ area, goal, startingHints?, personaHint? }): one autonomous worker on an area you chose. It receives
  your full brief verbatim, explores with kovo-run scripts and proves with kovo-run --prove. When every slot is busy
  the spawn is queued (first in, first out) and starts as soon as a slot frees or unlocks.
- wait_for_workers(): wakes on the next swarm event (a worker exits, a slot unlocks, a board post, a confirmed
  finding or the physical host heartbeat) and returns wokeOn, the raw facts of every active worker (readsSinceLiveProbe
  included) plus reports of exited ones.
- message_worker({ workerId, message }): appended to that worker's warm session before its next turn (no restart).
- finish_scan({ summary }): ends the scan; in-flight workers are awaited, never cut off.
${WORKER_TOOL_DOCS}
${COORDINATOR_TELEMETRY_DOCS}
Every tool result also carries a reads_since_live_probe line (one raw count per active worker). The [host progress]
line also reports idle_slot_seconds (idle slots integrated over time) and ramp=<fact> from the adaptive slot controller:
need_full_slots (a lane is added only once every slot is busy), ready, declined (the last burn-rate / runway check
refused a lane) or at_max. A turn without a tool call never ends the scan: only finish_scan.
${COORDINATOR_WORKFLOW_LINE}
Canonical confirmation-kernel oracles (the same catalog every worker proves against):`

/** Run-constant Coordinator system prompt (the frozen KV head of every Coordinator session). */
export function buildCoordinatorSystemPrompt(): string {
  return [SYSTEM_HEAD, renderOracleCatalog(), codingSwarmProofApiPreamble('brief')].join('\n')
}

/** Raw facts of the Coordinator's opening turn. */
export interface CoordinatorOpeningFacts {
  readonly target: string
  readonly origins: readonly string[]
  readonly personas: readonly SwarmFloorPersona[]
  readonly targetMode: TargetMode
  /** Model-visible scratch root of the Coordinator (`/kovo-scratch` inside a workspace). */
  readonly scratchRoot: string
  readonly observedSurface: ObservedSurfaceSummary | null
  readonly floorSummary: string
  readonly initialSlots: number
  readonly maxSlots: number
  /** Workers already running when this session opens (the Solo-Lead after a ramp, or survivors of a handoff). */
  readonly activeWorkers: readonly string[]
  /** The run-shared plane fact line (`renderSharedPlaneFacts`: `/kovo-shared` and its entries right now). */
  readonly sharedPlane: string
  /** Model-visible path of the run-shared wire index and the frames every worker appended to it so far. */
  readonly wireIndex: { readonly path: string; readonly frames: number }
  /** White-box `$0` repo topology digest, bounded inline (`null` = black-box: no repository). */
  readonly repoTopology: { readonly text: string; readonly path: string } | null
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

export function renderCoordinatorOpening(f: CoordinatorOpeningFacts): string {
  const personas =
    f.personas.length > 0 ? f.personas.map(personaPromptLabel).join(', ') : 'anonymous'
  return [
    `Target: ${f.target}`,
    `In-scope origins: ${f.origins.join(', ')}`,
    `Configured personas (workers use only these): ${personas}`,
    targetModeLine(f.targetMode),
    `Your scratch: ${f.scratchRoot}`,
    `Host deterministic floor (already ran): ${f.floorSummary}`,
    `Worker slots: ${f.initialSlots} now, up to ${f.maxSlots} as budget, deadline and live burn rate allow.`,
    f.activeWorkers.length > 0
      ? `Active workers (already running): ${f.activeWorkers.join(', ')}`
      : '',
    f.sharedPlane,
    `Run-shared wire index: ${f.wireIndex.path} — ${f.wireIndex.frames} browser frame(s) so far (every worker's ` +
      'rounds append to it; jq / rg it any time).',
    f.repoTopology
      ? `Repository topology ($0 digest; full doc ${f.repoTopology.path}):\n${f.repoTopology.text}`
      : '',
    f.observedSurface ? f.observedSurface.text : 'Observed runtime surface: none recorded yet.',
    OBSERVED_SURFACE_SEED_NOTE,
  ]
    .filter(Boolean)
    .join('\n')
}

// ---- Turn-1 multi-protocol raw surface summary ----

/** One raw observed-surface line (`/kovo-shared/observed-surface.jsonl`). */
export interface ObservedSurfaceLine {
  readonly protocol: string
  readonly record: Readonly<Record<string, unknown>>
}

export interface ObservedSurfaceSummary {
  readonly text: string
  /** Sample lines left out of the inline summary to stay inside its byte share (the full file holds them). */
  readonly omittedSamples: number
}

/**
 * Per distinct protocol: line count, the union of field keys, and the sample lines that fit the protocol's equal share
 * of `maxBytes` (oldest dropped first, counted in `omittedSamples`; the full JSONL path is always cited).
 */
export function summarizeObservedSurface(
  lines: readonly ObservedSurfaceLine[],
  path: string,
  maxBytes: number,
): ObservedSurfaceSummary {
  const byProtocol = new Map<string, ObservedSurfaceLine[]>()
  for (const l of lines) byProtocol.set(l.protocol, [...(byProtocol.get(l.protocol) ?? []), l])
  const protocols = [...byProtocol.keys()].sort()
  const counts = protocols.map(p => `${p}=${byProtocol.get(p)!.length}`).join(' ')
  const share = protocols.length > 0 ? Math.floor(maxBytes / protocols.length) : 0
  let omittedSamples = 0
  const sections = protocols.map(p => {
    const group = byProtocol.get(p)!
    const keys = [...new Set(group.flatMap(l => Object.keys(l.record)))].sort().join(',')
    const samples = renderNewestWithinBytes(
      group.map(l => JSON.stringify(l.record)),
      share,
      `rg '"protocol":"${p}"' ${path}`,
    )
    omittedSamples += samples.omitted
    return `[${p}] ${group.length} line(s); fields: ${keys}\n${samples.text}`
  })
  const head = `Observed runtime surface: ${lines.length} raw JSON line(s) at ${path} (${counts}).`
  return { text: [head, ...sections].join('\n'), omittedSamples }
}

// ---- Worker briefs ----

/** One Coordinator-chosen worker assignment (validated `spawn_worker` arguments). */
export interface WorkerBrief {
  readonly area: string
  readonly goal: string
  readonly startingHints: readonly string[]
  readonly personaHint: string | null
}

const nonEmpty = (v: unknown): string | null =>
  typeof v === 'string' && v.trim() ? v.trim() : null

/** Validate `spawn_worker` arguments; a string is the factual usage error returned to the Coordinator. */
export function parseWorkerBrief(args: Readonly<Record<string, unknown>>): WorkerBrief | string {
  const area = nonEmpty(args.area)
  const goal = nonEmpty(args.goal)
  if (area === null || goal === null) return 'spawn_worker: area and goal must be non-empty strings'
  const hints = args.startingHints ?? []
  if (!Array.isArray(hints) || hints.some(h => typeof h !== 'string'))
    return 'spawn_worker: startingHints must be an array of strings'
  if (args.personaHint !== undefined && nonEmpty(args.personaHint) === null)
    return 'spawn_worker: personaHint must be a non-empty string when given'
  const startingHints = hints.map((h: string) => h.trim()).filter(Boolean)
  return { area, goal, startingHints, personaHint: nonEmpty(args.personaHint) }
}

/** The full brief a worker reads before its first turn (never cut at the board entry ceiling). */
export function renderWorkerBrief(workerId: string, b: WorkerBrief): string {
  return [
    `[coordinator brief for ${workerId} — area ${b.area}]`,
    `Goal: ${b.goal}`,
    b.startingHints.length > 0
      ? `Starting hints:\n${b.startingHints.map(h => `- ${h}`).join('\n')}`
      : '',
    b.personaHint !== null ? `Persona hint: ${b.personaHint}` : '',
    SWARM_IMPACT_GOAL,
    WORKER_WORKFLOW_LINE,
    'Prove every real defect with kovo-run --prove; reply without a tool call with a concise summary (covered, ' +
      'confirmed, ruled out, open leads) once this area is confirmed or verified secure.',
  ]
    .filter(Boolean)
    .join('\n')
}

/**
 * The live-wire-scout pass the slot-1 warm lead opens with: one universal browser + bundle round over the live target
 * so the run-shared wire index and page-bundle archive are populated for every sibling (no framework knowledge: the
 * model chooses the pages; the host only records what the browser and fetches saw).
 */
export const LIVE_WIRE_SCOUT_LINE =
  'Live wire scout first: one kovo-run round that loads the target in kovo.browser (as each configured persona you ' +
  'need) and kovo.fetchPageBundles on the pages it reaches, so every browser frame lands in ' +
  '/kovo-shared/wire-index.jsonl and every fetched bundle in /kovo-shared/bundles/ for all siblings; then rg / jq ' +
  'those files instead of re-fetching them.'

/** The warm lead's brief: one reviewer that scouts the live wire, then inspects, probes and proves the whole target. */
export function renderSoloLeadBrief(target: string): string {
  return [
    `[solo-lead brief] You are the warm lead on ${target}: inspect, probe and prove directly across the whole`,
    'authorized target. A Coordinator may run beside you (or join once more worker slots unlock) and message you;',
    'keep going in this same session. Reply without a tool call only when high-value leads are exhausted.',
    LIVE_WIRE_SCOUT_LINE,
    SWARM_IMPACT_GOAL,
    WORKER_WORKFLOW_LINE,
  ].join(' ')
}

// ---- H3: physical context-window handoff ----

/** Appended (never a rewrite) once the Coordinator's reported prompt tokens reach the handoff share of its window. */
export function renderHandoffRequest(
  promptTokens: number,
  contextWindow: number,
  path: string,
): string {
  const pct = ((promptTokens / contextWindow) * 100).toFixed(1)
  return [
    `[host] Your session reached ${promptTokens}/${contextWindow} prompt tokens (${pct}% of the model's physical`,
    `context window). Write your open leads and plan now: reply WITHOUT a tool call with the handoff note (or write`,
    `it to ${path} with bash). The host saves it to ${path} and boots a fresh Coordinator session seeded with it, the`,
    'board summary and every active worker handle. Active workers keep running uninterrupted.',
  ].join(' ')
}

/** Why a fresh Coordinator session was booted. */
export type CoordinatorHandoffCause = 'proactive_context_share' | 'reactive_context_length_400'

export interface CoordinatorHandoffSeed {
  readonly generation: number
  readonly cause: CoordinatorHandoffCause
  /** The previous session's handoff note (`null`: none written, e.g. a reactive 400 boot). */
  readonly note: string | null
  readonly notePath: string
  /** Rendered SwarmBoard summary (bounded, omissions marked). */
  readonly board: string
  readonly activeWorkers: readonly string[]
}

export function renderHandoffSeed(s: CoordinatorHandoffSeed): string {
  return [
    `[handoff ${s.generation}: fresh Coordinator session (${s.cause}); the earlier session's history is not replayed]`,
    s.note !== null
      ? `Handoff note (${s.notePath}):\n${s.note}`
      : `No handoff note was written; read ${s.notePath} if it exists, and rebuild your plan from the board.`,
    `Active workers (still running; message_worker / wait_for_workers apply): ${s.activeWorkers.join(', ') || 'none'}`,
    s.board,
  ].join('\n\n')
}
