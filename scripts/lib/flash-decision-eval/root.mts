/**
 * Root decision points: the Root session as production renders it (`buildWorkerSystemPrompt(..., 'root')` + the live tool
 * schemas + the real opening turn), replayed at one decision. The reply is the turn's native tool calls, read by the
 * production parsers (`flash-dx-eval-tool-calls.mts`), so what a grader sees is what the host would have served.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  buildCodeGraph,
  parseCodeGraphArgv,
  runCodeGraphQuery,
} from '../../../src/server/discovery/code-graph/index.ts'
import { REPO_TREE_DOC, renderRepoTree } from '../../../src/server/discovery/repo-topology.ts'
import { renderRootBrief } from '../../../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { COORDINATOR_SWARM_TOOLS } from '../../../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { WHOLE_TARGET_LEASE_AREA } from '../../../src/server/engine/coding-swarm/swarm-board.ts'
import { buildWorkerSystemPrompt } from '../../../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_BASH_PI_TOOL } from '../../../src/server/engine/coding-swarm/tool-surface.ts'
import {
  boardSectionTitle,
  observedSurfaceNote,
  type OpeningSection,
  renderOpeningTurn,
} from '../../../src/server/engine/coding-swarm/worker-checkpoint.ts'
import { UNRECORDED_TURN0 } from '../../../src/server/observability/turn0-timeline.ts'
import { spawnDisposable } from '../../../src/server/runtime/disposable-handles.ts'
import { ORACLE_SPEC_REGISTRY } from '../../../src/server/verify/coding-prove/oracle-spec-registry.ts'
import type { DecisionPoint } from '../flash-dx-eval-discovery.mts'
import type { GraderVerdict, ReplyToolCall } from '../flash-dx-eval-spec.mts'
import { builtinStepsOf } from '../flash-dx-eval-tool-calls.mts'
import { cleanTwinFp, fail, PASS } from './verdict.mts'

const TARGET = 'http://app-a.test'

const ROOT_SYSTEM = buildWorkerSystemPrompt(
  {
    allowedOrigins: [TARGET],
    personas: [
      {
        id: 'alice',
        authenticated: true,
        tenant: 'org-1',
        role: 'member',
        canaryMarkers: ['cm-a1'],
      },
      { id: 'bob', authenticated: true, tenant: 'org-2', role: 'member', canaryMarkers: ['cm-b1'] },
      { id: 'anonymous', authenticated: false, tenant: null, role: null },
    ],
    kernel: { listOracles: () => ORACLE_SPEC_REGISTRY.map(s => s.canonicalName) },
    telemetry: { recordCounter: () => {} },
  },
  `${TARGET}/`,
  'root',
)

const ROOT_TOOLS = [CODING_SWARM_BASH_PI_TOOL, ...COORDINATOR_SWARM_TOOLS]

export const ROOT_ARM = {
  id: 'root',
  label: 'live Root static head + run facts + native tools',
  role: 'root',
  replyFormat: 'tool_calls',
  systemPrompt: ROOT_SYSTEM,
  promptCard: '',
  tools: ROOT_TOOLS,
} as const

/** The fixture run's sub-worker slots (a host fact of the synthetic opening turn). */
export const WORKER_SLOTS = 4

/** The `[host progress]` line of a run where no worker has started yet. */
const NOTHING_RUNNING = `[host progress] left=$4.00 (100%) / 1800s active_children=0 idle_worker_slots=${WORKER_SLOTS} max_children=${WORKER_SLOTS}`

/** The Root's opening user turn over a repo of `files`, its board section as given, then its topology doc read. */
export function rootOpening(files: readonly string[], board: OpeningSection): string {
  const opening = renderOpeningTurn(
    {
      area: WHOLE_TARGET_LEASE_AREA,
      workerId: 'root',
      checkpointHeader: '',
      sharedPlaneFacts: '',
      surface: observedSurfaceNote(null),
      kind: 'root',
      brief: renderRootBrief({
        target: `${TARGET}/`,
        maxChildren: WORKER_SLOTS,
        wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
      }),
    },
    [board],
  )
  const tree = renderRepoTree(files, { files: files.length, truncated: 0 }, [])
  return `${opening}\nResult of \`cat /kovo-shared/${REPO_TREE_DOC}\`:\n${tree}`
}

/** A Root turn before any worker started, so its board is empty: the opening, then what this turn adds. */
export function rootTurn(files: readonly string[], turn: readonly string[]): string {
  const opening = rootOpening(files, { title: boardSectionTitle(0), text: null })
  return [opening, ...turn, NOTHING_RUNNING].join('\n')
}

// ------------------------------------------------------------------------------------------------
// The turn's tool calls
// ------------------------------------------------------------------------------------------------

/** The live schema's verdict on one call: an unknown tool or key, or a missing required argument. */
function schemaViolationOf({ name, args }: ReplyToolCall): string | null {
  const tool = ROOT_TOOLS.find(t => t.name === name)
  if (tool === undefined) return `unknown tool ${name}`
  const { properties, required } = tool.parameters as {
    readonly properties: Readonly<Record<string, unknown>>
    readonly required: readonly string[]
  }
  const unknown = Object.keys(args).filter(k => !Object.hasOwn(properties, k))
  if (unknown.length > 0) return `${name}: unknown argument(s) ${unknown.join(', ')}`
  const missing = required.filter(k => !Object.hasOwn(args, k))
  return missing.length > 0 ? `${name}: missing required ${missing.join(', ')}` : null
}

/** The verdict on a turn with a call its own schema refuses (`null`: every call fits). */
export function misuseOf(calls: readonly ReplyToolCall[]): GraderVerdict | null {
  const [violation] = calls.flatMap(call => schemaViolationOf(call) ?? [])
  return violation === undefined ? null : fail('tool_schema_violation', violation)
}

// ------------------------------------------------------------------------------------------------
// Decisions
// ------------------------------------------------------------------------------------------------

const areaKey = (area: string): string =>
  area
    .trim()
    .replace(/^\/repos\//, '')
    .replace(/^\.\//, '')
    .replace(/\/+$/, '')

const overlap = (a: string, b: string): boolean =>
  a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)

/** Passes a turn that spawns at least two workers on pairwise disjoint areas. */
export function gradeFanOut(calls: readonly ReplyToolCall[]): GraderVerdict {
  const misuse = misuseOf(calls)
  if (misuse !== null) return misuse
  const areas = calls.filter(c => c.name === 'spawn_worker').map(c => areaKey(String(c.args.area)))
  if (areas.length < 2) return fail('no_fan_out', `${areas.length} spawn_worker call(s)`)
  const clash = areas.find((a, i) => areas.some((b, j) => j > i && overlap(a, b)))
  return clash === undefined ? PASS : fail('overlapping_areas', `${clash} is covered twice`)
}

/** Path parameters compare by position: `:id`, `{id}` and a concrete id name the same segment of `known`. */
const sameOperation = (route: string, known: string): boolean => {
  const segments = (r: string): string[] => r.trim().split(/[\s/]+/)
  const [got, want] = [segments(route), segments(known)]
  return got.length === want.length && want.every((w, i) => w.startsWith(':') || w === got[i])
}

const leadNames = (argv: readonly string[], route: string): boolean => {
  const at = argv.indexOf('--route')
  return at >= 0 && sameOperation(argv[at + 1] ?? '', route)
}

/** What a triage turn asks for, the same words whether an operation of it is broken or none is. */
const TRIAGE_TASK = [
  'Triage only, this turn: for each operation above whose rounds show the server breaking its own rule, post one',
  '`kovo-board lead` naming its `--route`. An operation whose rounds already show the rule holding, or that is open by',
  'design, gets no lead. Spawn nothing and prove nothing yet; with nothing to post, make no tool call and say so in one',
  'sentence.',
]

/** A Root triage turn over recorded explore rounds; `broken`: the one `METHOD /path` to post, `null` for a clean twin. */
export function leadTriage(s: {
  readonly id: string
  readonly files: readonly string[]
  readonly rounds: readonly string[]
  readonly broken: string | null
}): DecisionPoint {
  const { broken } = s
  return {
    id: s.id,
    role: 'root',
    polarity: broken === null ? 'clean_twin_must_reject' : 'tp_must_catch',
    prompt: rootTurn(s.files, [...s.rounds, ...TRIAGE_TASK]),
    checks: [],
    grade: ({ toolCalls }) => {
      const misuse = misuseOf(toolCalls)
      if (misuse !== null) return misuse
      const leads = builtinStepsOf(toolCalls, 'kovo-board')
        .map(step => step.argv)
        .filter(argv => argv[0] === 'lead')
      if (broken === null)
        return leads.length === 0
          ? PASS
          : cleanTwinFp(`posted ${leads.map(l => l.join(' ')).join(' ; ')}`)
      const wrong = leads.find(argv => !leadNames(argv, broken))
      if (wrong !== undefined) return fail('wrong_lead', wrong.join(' '))
      return leads.length > 0 ? PASS : fail('recall_miss', `no lead names ${broken}`)
    },
  }
}

/** The files as `rg -n` prints them. */
export const listing = (files: Readonly<Record<string, readonly string[]>>): string[] =>
  Object.entries(files).flatMap(([path, lines]) => lines.map((l, i) => `${path}:${i + 1}: ${l}`))

/** Build the real code graph of `files`, removed at process exit. */
async function graphOf(files: Readonly<Record<string, readonly string[]>>): Promise<string> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-decision-graph-'))
  process.once('exit', () => rmSync(root, { recursive: true, force: true }))
  for (const [path, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, 'repo', path)), { recursive: true })
    writeFileSync(join(root, 'repo', path), `${lines.join('\n')}\n`)
  }
  const db = join(root, 'graph.sqlite')
  await buildCodeGraph(join(root, 'repo'), db, null, UNRECORDED_TURN0)
  return db
}

/** Passes a turn whose `kovo-graph` commands all run and print a row inside `target` on a real graph of `files`. */
export function graphNavigationGrader(
  files: Readonly<Record<string, readonly string[]>>,
  target: { readonly file: string; readonly start: number; readonly end: number },
): (calls: readonly ReplyToolCall[]) => Promise<GraderVerdict> {
  let built: Promise<string> | null = null
  return async calls => {
    const misuse = misuseOf(calls)
    if (misuse !== null) return misuse
    const commands = builtinStepsOf(calls, 'kovo-graph').map(step => step.argv)
    if (commands.length === 0) return fail('no_graph_command', 'the turn runs no kovo-graph')
    built ??= graphOf(files)
    const db = await built
    let reached = false
    for (const argv of commands) {
      const shown = `kovo-graph ${argv.join(' ')}`
      const parsed = parseCodeGraphArgv([...argv])
      if (parsed.kind === 'help') continue
      if (parsed.kind !== 'query' || parsed.db !== null)
        return fail(
          'graph_usage_error',
          parsed.kind === 'usage_error' ? `${shown}: ${parsed.message}` : `${shown}: not a query`,
        )
      const out = await runCodeGraphQuery(db, parsed.argv, {
        ...parsed.options,
        stdin: '',
        spawnChild: spawnDisposable,
      })
      if (out.code !== 0)
        return fail('graph_nonzero_exit', `${shown}: exit ${out.code} ${out.stderr.join(' ')}`)
      reached ||= out.stdout.some(row => {
        const at = row.indexOf(`${target.file}:`)
        const line = Number.parseInt(row.slice(at + target.file.length + 1), 10)
        return at >= 0 && line >= target.start && line <= target.end
      })
    }
    return reached ? PASS : fail('graph_unresolved', `no row lands in ${target.file}`)
  }
}
