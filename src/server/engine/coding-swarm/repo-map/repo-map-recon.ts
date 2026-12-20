/**
 * The Turn-0 repo-map recon (universal, language-agnostic): ONE bash tool conversation (`runToolConversation`, the
 * run's `SwarmLlmPort`, `modelRole: 'default'`, `CODING_SWARM_TOOLS`) in its own workspace, launched beside the `$0`
 * floor and settled before the Root's workspace opens (+0 sandbox concurrency: its workspace is released first).
 *
 *   - Skips (no LLM call, no workspace): `--no-llm` (`no_llm`, uncounted so the floor-only run stays identical),
 *     `--focus-report`, black-box (no repo), a runtime without workspaces, or a run already stopped.
 *   - Wall: `resolveRepoMapWallMs` (a registered proportional share of the run's remaining wall) is the only bound: no
 *     turn limit, one soft `[host notice]` by 55% elapsed recon wall (`repoMapWrapUpNotice`: write a valid partial map
 *     now, refine it if time remains). The run's stop signal aborts it too.
 *   - A sandbox fault (the workspace shell itself is unavailable) ends the recon at once: `failed: workspace_error`.
 *   - Settlement: on every reply without a tool call the host reads `/kovo-scratch/repo-map.json` and validates it
 *     (`validateRepoMapArtifact` against `/kovo-shared/repo-files.txt` + host line counts); a missing / malformed file
 *     or one with zero valid routes (`empty_routes`: a `routes: []` skeleton never publishes) is answered with the raw
 *     reason. After the wrap-up notice, or when the model answered the previous notice
 *     without running a tool, the host grants ONE final write turn (`repo_map.final_write_retry.<kind>`) so the
 *     discovered map is never silently discarded; a reply after it without a valid file ends the recon (fail
 *     closed, no loop). A valid file with dropped refs (`droppedRefs`) settled before the wrap-up notice is answered
 *     ONCE with the dropped `file:line (reason)` list (`repo_map.ref_repair_retry`, non-terminal: the next reply
 *     publishes the file as it is then; past the wrap-up notice or at the wall it publishes as is). A valid file written before the wall still publishes. A reply whose whole text is a valid map
 *     with zero dropped refs is persisted to the scratch file and publishes; a tool-less reply cut at the output-token
 *     limit never reaches `settle` (`runToolConversation` continues it), so it never burns the final write turn.
 *   - Publication: the jailed artifact (redacted) is written atomically to `/kovo-shared/repo-map.json` (read-only in
 *     every workspace); route gaps are computed on the host once the floor settled (`computeRepoMapCoverageGaps` over
 *     `openapi-routes.jsonl` and the observed surface). The promise never rejects: every fault is a `failed` outcome.
 *   - Telemetry: every launched recon appends ONE structured run event (`REPO_MAP_OUTCOME_EVENT`: outcome, reason,
 *     routes, distinct admitted repo files its shell read, turns, wall ms, last finish reason) beside the `repo_map.outcome.*` counters.
 */
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { join, sep } from 'node:path'
import type { KovoEngineConfig, KovoScanRuntime } from '../../../core/ports/kovo-scan-runtime.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../../core/scratch/shared-plane-files.ts'
import { REPO_FILES_DOC } from '../../../discovery/repo-topology.ts'
import { resolveToolOutputMaxBytes } from '../../../core/budgets/run-safety-budgets-llm.ts'
import { resolveProfileContextWindow } from '../../../provider-runtime-policy.ts'
import { redactJsonValue } from '../../../redact.ts'
import { resolveRepoMapWallMs } from '../../../run-safety-budgets.ts'
import { type RunSharedPlane, type SwarmWorkspace, WorkerScratch } from '../run-artifacts.ts'
import { SessionShell } from '../session-shell.ts'
import { OPENAPI_ROUTES_DOC } from '../seam-surface.ts'
import { observedSurfaceLines } from '../shared-plane-surface.ts'
import { createSourceModulesTelemetry } from '../coordinator-coverage-facts.ts'
import { assertNever } from '../seam-contracts.ts'
import { emptyShellHealthTally, WorkerShellHealth } from '../shell-health.ts'
import { runToolConversation } from '../tool-conversation.ts'
import { CODING_SWARM_TOOLS } from '../tool-surface.ts'
import type { MinimalSwarmRuntime, SwarmLlmPort } from '../worker-loop.ts'
import {
  renderRepoMapOpening,
  renderRepoMapSystemPrompt,
  repoMapWrapUpNotice,
} from './repo-map-prompt.ts'
import {
  REPO_MAP_DOC,
  REPO_MAP_SCHEMA,
  type RepoMapArtifact,
  type RepoMapFailReason,
  type RepoMapOutcome,
  type RepoMapSkipReason,
} from './repo-map-types.ts'
import {
  computeRepoMapCoverageGaps,
  type RepoMapDroppedRef,
  validateRepoMapArtifact,
} from './repo-map-validator.ts'

/** The recon's workspace / conversation id suffix (`<runId>:repo-map`). */
const REPO_MAP_WORKER_ID = 'repo-map'

/** The run event kind of a launched recon's settled outcome (one `events` row per launched recon). */
export const REPO_MAP_OUTCOME_EVENT = 'coding_swarm.repo_map.outcome'

export interface RepoMapReconInput {
  readonly srt: MinimalSwarmRuntime
  readonly cfg: Pick<KovoEngineConfig, 'target' | 'deadlineMs' | 'focusReport'>
  /** The run's metered LLM port (`null` = `--no-llm`). */
  readonly llm: SwarmLlmPort | null
  /** The run stop gate's signal (budget, deadline, upstream abort, failure). */
  readonly signal: AbortSignal
  /** Settles once the `$0` floor finished (route gaps read the observed surface after it). */
  readonly floorSettled: Promise<void>
  readonly counter: (name: string, delta?: number) => void
  /** The run's durable event sink (`KovoScanRuntime.telemetry.recordEvent`). */
  readonly event: KovoScanRuntime['telemetry']['recordEvent']
  readonly now: () => number
}

/** The admitted repo file list (`repo-files.txt`) and host line counts of the files in it. */
interface RepoIndex {
  readonly files: ReadonlySet<string>
  lineCount(rel: string): number | null
}

function repoIndexOf(plane: RunSharedPlane, repoRoot: string): RepoIndex | null {
  const listHost = join(plane.hostDir, REPO_FILES_DOC)
  if (!existsSync(listHost)) return null
  const files = new Set(
    readFileSync(listHost, 'utf8')
      .split('\n')
      .filter(f => f !== ''),
  )
  const root = realpathSync(repoRoot)
  const counts = new Map<string, number | null>()
  const count = (rel: string): number | null => {
    let real: string
    try {
      real = realpathSync(join(root, rel))
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null // listed at the walk, gone since
      throw err
    }
    if (!real.startsWith(`${root}${sep}`)) return null // a symlink out of the repo never anchors a ref
    const text = readFileSync(real, 'utf8')
    if (text === '') return 0
    return text.split('\n').length - (text.endsWith('\n') ? 1 : 0)
  }
  return {
    files,
    lineCount(rel) {
      if (!counts.has(rel)) counts.set(rel, files.has(rel) ? count(rel) : null)
      return counts.get(rel) ?? null
    },
  }
}

type FileCheck =
  | {
      readonly kind: 'valid'
      readonly artifact: RepoMapArtifact
      readonly refsDropped: number
      readonly droppedRefs: readonly RepoMapDroppedRef[]
    }
  | { readonly kind: 'no_file' | 'malformed' | 'empty_routes'; readonly detail: string }

const SCRATCH_DOC = `/kovo-scratch/${REPO_MAP_DOC}`

/** Validate one repo-map JSON text (`where` names its source in the raw reason). */
function checkRepoMapText(text: string, repo: RepoIndex, where: string): FileCheck {
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (err) {
    return { kind: 'malformed', detail: `${where} is not JSON (${(err as Error).message})` }
  }
  const valid = validateRepoMapArtifact(raw, repo.files, rel => repo.lineCount(rel))
  if (valid === null)
    return {
      kind: 'malformed',
      detail: `${where} is not a ${REPO_MAP_SCHEMA} object with routes / authFiles / highValue arrays`,
    }
  if (valid.kind === 'empty_routes')
    return {
      kind: 'empty_routes',
      detail:
        `${where} has 0 valid routes (refs_dropped=${valid.refsDropped}); a map publishes only with >= 1 ` +
        'METHOD /path route whose handler {file, line} is in repo-files.txt',
    }
  return {
    kind: 'valid',
    artifact: valid.artifact,
    refsDropped: valid.refsDropped,
    droppedRefs: valid.droppedRefs,
  }
}

async function checkRepoMapFile(hostFile: string, repo: RepoIndex): Promise<FileCheck> {
  let text: string
  try {
    text = await readFile(hostFile, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT')
      return { kind: 'no_file', detail: `${SCRATCH_DOC} does not exist` }
    throw err
  }
  return checkRepoMapText(text, repo, SCRATCH_DOC)
}

/**
 * A reply whose whole text is the repo-map document (no file written): validated by the same checker and accepted
 * only when every ref resolves (`refsDropped === 0`: one path outside repo-files.txt or past its file's end rejects
 * the whole reply), then persisted atomically to the scratch file so the file stays the one source of truth.
 */
function adoptInlineMap(
  text: string,
  hostFile: string,
  repo: RepoIndex,
): Extract<FileCheck, { kind: 'valid' }> | null {
  const inline = checkRepoMapText(text, repo, 'the reply')
  if (inline.kind !== 'valid' || inline.refsDropped > 0) return null
  writeFileAtomic(hostFile, text.endsWith('\n') ? text : `${text}\n`, SHARED_FILE_MODE)
  return inline
}

const retryNotice = (c: Exclude<FileCheck, { kind: 'valid' }>): string =>
  `[host notice] ${c.detail}: write the ${REPO_MAP_SCHEMA} document there, then reply without a tool call.`

/** The ONE final write turn's notice (raw reason + the fact that the next reply without a valid file ends it). */
const finalWriteNotice = (c: Exclude<FileCheck, { kind: 'valid' }>): string =>
  `[host notice] ${c.detail}. Final write turn: write a compact ${REPO_MAP_SCHEMA} document there now with what ` +
  'you already found (auth files and state-changing routes first; a short python3 command, or several small ' +
  'appends, never one huge heredoc), then reply without a tool call. The recon ends at your next reply without a ' +
  'valid file, discarding the map.'

const renderDroppedRef = (d: RepoMapDroppedRef): string => {
  switch (d.reason) {
    case 'malformed':
      return 'a row without string file / integer line (or a route without method / path / stateChanging)'
    case 'not_in_repo_files':
      return `${d.file}:${d.line} (not_in_repo_files)`
    case 'line_out_of_range':
      return `${d.file}:${d.line} (line_out_of_range, the file has ${d.lineCount ?? 0} lines)`
    default:
      return assertNever(d, 'RepoMapDroppedRef')
  }
}

/**
 * The ONE non-terminal ref-repair notice (before the wrap-up notice only): the scratch map is valid but the host
 * dropped refs, listed verbatim so the model fixes the paths / lines instead of a truncated map publishing silently.
 * The file stays valid, so the next reply publishes it either way.
 */
const refRepairNotice = (c: Extract<FileCheck, { kind: 'valid' }>): string =>
  `[host notice] ${SCRATCH_DOC} is valid, but ${c.refsDropped} ref(s) were dropped (each file must be a ` +
  `repo-relative path listed in /kovo-shared/${REPO_FILES_DOC}, each line within that file): ` +
  `${c.droppedRefs.map(renderDroppedRef).join('; ')}. Fix those paths / lines in ${SCRATCH_DOC} (rows whose ` +
  'own handler / at ref is dropped are dropped whole), then reply without a tool call; that reply publishes the map ' +
  'as it is then.'

/** What a launched recon runs on (every member narrowed: the skip arms never reach it). */
interface ReconBinding {
  readonly llm: SwarmLlmPort
  readonly repoRoot: string
  readonly openWorkspace: NonNullable<MinimalSwarmRuntime['openWorkspace']>
}

function bindingOf(
  i: RepoMapReconInput,
):
  | { readonly kind: 'skip'; readonly reason: RepoMapSkipReason }
  | { readonly kind: 'run'; readonly b: ReconBinding } {
  const skip = (reason: RepoMapSkipReason) => ({ kind: 'skip', reason }) as const
  if (i.llm === null) return skip('no_llm')
  if (i.cfg.focusReport !== undefined) return skip('focus_report')
  if (i.srt.repo === null) return skip('blackbox')
  if (i.srt.openWorkspace === undefined) return skip('no_workspace')
  if (i.signal.aborted) return skip('stopped')
  const openWorkspace = i.srt.openWorkspace.bind(i.srt)
  return { kind: 'run', b: { llm: i.llm, repoRoot: i.srt.repo.rootDir, openWorkspace } }
}

/** `METHOD /path` strings of the plane's declared OpenAPI rows (absent doc = none). */
function openapiRoutesOf(plane: RunSharedPlane): string[] {
  const host = join(plane.hostDir, OPENAPI_ROUTES_DOC)
  if (!existsSync(host)) return []
  return readFileSync(host, 'utf8')
    .split('\n')
    .filter(l => l.trim() !== '')
    .map(l => {
      const row = JSON.parse(l) as { method: string; pathTemplate: string }
      return `${row.method} ${row.pathTemplate}`
    })
}

function observedTemplatesOf(srt: MinimalSwarmRuntime): string[] {
  return observedSurfaceLines(srt).map(l =>
    l.record.source === 'role_denial'
      ? `${l.record.method} ${l.record.path}`
      : `${l.record.method} ${l.record.pathTemplate}`,
  )
}

/** A settled recon before its route gaps (computed once the floor settled). */
type Settled =
  | {
      readonly kind: 'valid'
      readonly artifact: RepoMapArtifact
      readonly refsDropped: number
      readonly turns: number
    }
  | Exclude<RepoMapOutcome, { kind: 'published' }>

const failed = (reason: RepoMapFailReason, detail: string): Settled => ({
  kind: 'failed',
  reason,
  detail,
})

/** The conversation inside the recon's open workspace (the caller releases it). */
async function converse(
  i: RepoMapReconInput,
  b: ReconBinding,
  ws: SwarmWorkspace,
  wall: { readonly startedMs: number; readonly wallMs: number; readonly wrapUpWindowMs: number },
  signal: AbortSignal,
  tally: ReconTally,
): Promise<Settled> {
  const repo = repoIndexOf(ws.shared, b.repoRoot)
  if (repo === null)
    return failed('workspace_error', `${REPO_FILES_DOC} is absent on the run-shared plane`)
  // The recon's own distinct admitted-file reads (the shared shell read-path observer). Its bump is a no-op: the run's
  // `source_modules.*` counters already observe this workspace's reads through the seam's sandbox wrapper.
  const reads = createSourceModulesTelemetry([...repo.files], () => undefined)
  // Defined: the observer passes the given port through (wrapped whenever the admitted file list is non-empty).
  const sandbox = reads.observeSandbox({ sandbox: ws.sandbox }).sandbox!
  try {
    return await converseObserved(i, b, ws, wall, signal, tally, repo, sandbox)
  } finally {
    tally.filesRead = reads.progress().inspected
    reads.dispose()
  }
}

async function converseObserved(
  i: RepoMapReconInput,
  b: ReconBinding,
  ws: SwarmWorkspace,
  wall: { readonly startedMs: number; readonly wallMs: number; readonly wrapUpWindowMs: number },
  signal: AbortSignal,
  tally: ReconTally,
  repo: RepoIndex,
  sandbox: SwarmWorkspace['sandbox'],
): Promise<Settled> {
  const hostFile = join(ws.scratchDir, REPO_MAP_DOC)
  let noticed = false
  let finalWriteGranted = false
  let refRepairSent = false
  // The turn the last settle notice went out on: a text-only reply on the very next turn ran no tool, so the scratch
  // file cannot have changed and the same notice would only repeat (a model that declines it hot-loops otherwise).
  let retriedAtTurn: number | null = null
  const counter = (name: string) => i.counter(`repo_map.${name}`)
  const scratch = new WorkerScratch(ws.scratchDir, ws)
  const contextWindow = resolveProfileContextWindow({
    model: b.llm.model,
    ...(b.llm.contextWindow !== undefined ? { contextWindow: b.llm.contextWindow } : {}),
  })
  const shell = new SessionShell({
    scratch,
    outputsDir: join(ws.scratchDir, 'outputs'),
    toolOutputMaxBytes: resolveToolOutputMaxBytes(contextWindow),
    // A recon-private tally: a sandbox fault already ends the recon (`workspace_error`), never the run's shell gate.
    health: new WorkerShellHealth(emptyShellHealthTally(), REPO_MAP_WORKER_ID),
    signal,
    deadlineMs: i.cfg.deadlineMs,
    now: i.now,
    counter,
  })
  const conv = await runToolConversation<Extract<FileCheck, { kind: 'valid' }>>({
    llm: {
      complete: async req => {
        const res = await b.llm.complete(req)
        tally.usd += res.usage.costUsd
        tally.lastFinishReason = res.finishReason
        return res
      },
    },
    conversationId: `${i.srt.runId ?? 'coding-swarm'}:${REPO_MAP_WORKER_ID}`,
    modelRole: 'default',
    system: renderRepoMapSystemPrompt(),
    opening: renderRepoMapOpening(i.cfg.target, wall.wallMs),
    tools: CODING_SWARM_TOOLS,
    sandbox,
    shell,
    counter,
    settle: async t => {
      const check = await checkRepoMapFile(hostFile, repo)
      if (check.kind === 'valid' && check.refsDropped > 0 && !noticed && !refRepairSent) {
        refRepairSent = true
        i.counter('repo_map.ref_repair_retry')
        retriedAtTurn = t.turn
        return { kind: 'retry', toolResult: refRepairNotice(check) }
      }
      if (check.kind === 'valid') return { kind: 'done', value: check }
      const inline = adoptInlineMap(t.text.trim(), hostFile, repo)
      if (inline !== null) {
        i.counter('repo_map.inline_adopted')
        return { kind: 'done', value: inline }
      }
      if (!noticed && retriedAtTurn !== t.turn - 1) {
        i.counter(`repo_map.settle_retry.${check.kind}`)
        retriedAtTurn = t.turn
        return { kind: 'retry', toolResult: retryNotice(check) }
      }
      // Past the wrap-up notice (or a notice answered without a tool): ONE final write turn, then fail closed.
      if (finalWriteGranted) return null
      finalWriteGranted = true
      i.counter(`repo_map.final_write_retry.${check.kind}`)
      retriedAtTurn = t.turn
      return { kind: 'retry', toolResult: finalWriteNotice(check) }
    },
    wrapUpNotice: nowMs => {
      const notice = repoMapWrapUpNotice({
        remainingMs: wall.startedMs + wall.wallMs - nowMs,
        wrapUpWindowMs: wall.wrapUpWindowMs,
        wallMs: wall.wallMs,
      })
      if (notice !== null) noticed = true
      return notice
    },
    signal,
  })
  i.counter('repo_map.turns', conv.turns)
  tally.turns = conv.turns
  if (conv.kind === 'settled') return { ...conv.value, turns: conv.turns }
  if (conv.reason === 'provider_error') return failed('provider_error', conv.detail)
  if (conv.reason === 'sandbox_error') return failed('workspace_error', conv.detail)
  // Aborted at the wall / run stop, or ended without a valid file: a valid file already on disk still publishes.
  const last = await checkRepoMapFile(hostFile, repo)
  if (last.kind === 'valid') {
    i.counter('repo_map.published_unsettled')
    return { ...last, turns: conv.turns }
  }
  if (conv.reason === 'aborted')
    return i.signal.aborted
      ? { kind: 'skipped', reason: 'stopped' }
      : failed('wall_exhausted', last.detail)
  return failed(last.kind, last.detail)
}

/** What a launched recon measured, outcome aside (written by `converse`, read once it settled). */
interface ReconTally {
  usd: number
  filesRead: number
  turns: number
  wallMs: number
  /** The provider's finish reason of the recon's last LLM turn (`null` = none ran or none reported). */
  lastFinishReason: string | null
}

async function recon(
  i: RepoMapReconInput,
  b: ReconBinding,
  tally: ReconTally,
): Promise<RepoMapOutcome> {
  const startedMs = i.now()
  const remaining =
    i.cfg.deadlineMs === undefined ? Number.POSITIVE_INFINITY : i.cfg.deadlineMs - startedMs
  const { wallMs, wrapUpWindowMs } = resolveRepoMapWallMs(remaining)
  const signal = AbortSignal.any([i.signal, AbortSignal.timeout(wallMs)])
  let ws: SwarmWorkspace
  try {
    ws = await b.openWorkspace(REPO_MAP_WORKER_ID, signal)
  } catch (err) {
    tally.wallMs = i.now() - startedMs
    if (i.signal.aborted) return { kind: 'skipped', reason: 'stopped' }
    return { kind: 'failed', reason: 'workspace_error', detail: (err as Error).message }
  }
  let settled: Settled
  try {
    settled = await converse(i, b, ws, { startedMs, wallMs, wrapUpWindowMs }, signal, tally)
    if (settled.kind === 'valid') {
      mkdirShared(ws.shared.hostDir)
      const body = `${JSON.stringify(redactJsonValue(settled.artifact), null, 2)}\n`
      writeFileAtomic(join(ws.shared.hostDir, REPO_MAP_DOC), body, SHARED_FILE_MODE)
    }
  } finally {
    await ws.release()
    tally.wallMs = i.now() - startedMs // a thrown recon still reports its wall on the outcome event
  }
  i.counter('repo_map.spend_micro_usd', Math.round(tally.usd * 1e6))
  i.counter('repo_map.wall_ms', tally.wallMs)
  if (settled.kind !== 'valid') return settled
  await i.floorSettled
  const gaps = computeRepoMapCoverageGaps(
    settled.artifact,
    openapiRoutesOf(ws.shared),
    observedTemplatesOf(i.srt),
  )
  return {
    kind: 'published',
    artifact: settled.artifact,
    gaps,
    turns: settled.turns,
    refsDropped: settled.refsDropped,
  }
}

/** The ONE structured run event of a launched recon (raw facts; `reason` / `detail` only on a non-published outcome). */
function recordOutcomeEvent(
  o: RepoMapOutcome,
  tally: ReconTally,
  event: RepoMapReconInput['event'],
): void {
  const facts = {
    filesRead: tally.filesRead,
    turns: tally.turns,
    wallMs: tally.wallMs,
    lastFinishReason: tally.lastFinishReason,
  }
  switch (o.kind) {
    case 'published':
      return event(
        REPO_MAP_OUTCOME_EVENT,
        `Turn-0 repo map published (${o.artifact.routes.length} routes).`,
        {
          outcome: o.kind,
          routes: o.artifact.routes.length,
          highValue: o.artifact.highValue.length,
          refsDropped: o.refsDropped,
          ...facts,
        },
      )
    case 'failed':
    case 'skipped':
      return event(REPO_MAP_OUTCOME_EVENT, `Turn-0 repo map ${o.kind} (${o.reason}).`, {
        outcome: o.kind,
        reason: o.reason,
        detail: o.kind === 'failed' ? o.detail : null,
        routes: 0,
        ...facts,
      })
    default:
      return assertNever(o, 'RepoMapOutcome')
  }
}

/** Count one settled outcome (`repo_map.outcome.<kind>[.<reason>]`, `repo_map.ref_dropped`, `repo_map.routes`). */
function countOutcome(o: RepoMapOutcome, counter: RepoMapReconInput['counter']): void {
  if (o.kind !== 'published') return counter(`repo_map.outcome.${o.kind}.${o.reason}`)
  counter('repo_map.outcome.published')
  counter('repo_map.routes', o.artifact.routes.length)
  if (o.refsDropped > 0) counter('repo_map.ref_dropped', o.refsDropped)
}

/** Launch the Turn-0 recon; the promise never rejects (a host fault is a `failed: workspace_error` outcome). */
export async function launchRepoMapRecon(i: RepoMapReconInput): Promise<RepoMapOutcome> {
  const binding = bindingOf(i)
  // `--no-llm` records nothing: the floor-only run stays identical with or without this stage.
  if (binding.kind === 'skip' && binding.reason === 'no_llm')
    return { kind: 'skipped', reason: 'no_llm' }
  if (binding.kind === 'skip') {
    const skipped: RepoMapOutcome = { kind: 'skipped', reason: binding.reason }
    countOutcome(skipped, i.counter)
    return skipped
  }
  const tally: ReconTally = { usd: 0, filesRead: 0, turns: 0, wallMs: 0, lastFinishReason: null }
  const outcome = await recon(i, binding.b, tally).catch((err: unknown): RepoMapOutcome => ({
    kind: 'failed',
    reason: 'workspace_error',
    detail: err instanceof Error ? err.message : String(err),
  }))
  countOutcome(outcome, i.counter)
  recordOutcomeEvent(outcome, tally, i.event)
  return outcome
}
