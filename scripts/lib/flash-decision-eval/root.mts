/**
 * Root decision points: the Root session as production renders it (`buildWorkerSystemPrompt(..., 'root')` + the live tool
 * schemas + the real opening turn), replayed at one decision. The transport has no native tool calling, so the reply is
 * the turn's tool calls as one JSON array of `{name, arguments}`; a flat `{name, ...arguments}` slip reads the same.
 *
 * Every bash command is read by the production parser (`parseCodingSwarmCommand`), so what a grader sees is what the
 * host would have served.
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
import { parseCodingSwarmCommand } from '../../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { renderRootBrief } from '../../../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { COORDINATOR_SWARM_TOOLS } from '../../../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { WHOLE_TARGET_LEASE_AREA } from '../../../src/server/engine/coding-swarm/swarm-board.ts'
import { buildWorkerSystemPrompt } from '../../../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_BASH_PI_TOOL } from '../../../src/server/engine/coding-swarm/tool-surface.ts'
import {
  boardSectionTitle,
  observedSurfaceNote,
  renderOpeningTurn,
} from '../../../src/server/engine/coding-swarm/worker-checkpoint.ts'
import { UNRECORDED_TURN0 } from '../../../src/server/observability/turn0-timeline.ts'
import { spawnDisposable } from '../../../src/server/runtime/disposable-handles.ts'
import { ORACLE_SPEC_REGISTRY } from '../../../src/server/verify/coding-prove/oracle-spec-registry.ts'
import type { DecisionPoint } from '../flash-dx-eval-discovery.mts'
import { fencedBlocks } from '../flash-dx-eval-graders.mts'
import { type GraderVerdict, isRecord } from '../flash-dx-eval-spec.mts'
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
    repo: { rootDir: '/repos', readSlice: async () => '' },
    kernel: { listOracles: () => ORACLE_SPEC_REGISTRY.map(s => s.canonicalName) },
    telemetry: { recordCounter: () => {} },
  },
  `${TARGET}/`,
  'root',
)

const ROOT_TOOLS = [CODING_SWARM_BASH_PI_TOOL, ...COORDINATOR_SWARM_TOOLS]

export const ROOT_ARM = {
  id: 'root',
  label: 'live Root static head + run facts + tool schemas',
  role: 'root',
  replyFormat: 'proof_script',
  systemPrompt: ROOT_SYSTEM,
  promptCard: [
    'Tools offered this session (provider tool schemas, verbatim):',
    '```json',
    JSON.stringify(
      ROOT_TOOLS.map(t => ({ name: t.name, description: t.description, parameters: t.parameters })),
      null,
      1,
    ),
    '```',
  ].join('\n'),
} as const

/** The fixture run's sub-worker slots (a host fact of the synthetic opening turn). */
const WORKER_SLOTS = 4

const TOOL_CALL_PROTOCOL =
  'Replay note: this turn is replayed without native tool calling. Reply with exactly ONE ```json block holding ' +
  'the array of tool calls you make THIS turn, in order, each {"name": "<tool>", "arguments": {...}} ([] = no tool ' +
  'call), then at most two sentences.'

/** The Root's opening user turn over a repo of `files`, its topology doc read, then what this turn adds. */
export function rootTurn(files: readonly string[], turn: readonly string[]): string {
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
        targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: TARGET },
        maxChildren: WORKER_SLOTS,
        wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
      }),
    },
    [{ title: boardSectionTitle(0), text: null }],
  )
  const tree = renderRepoTree(files, { files: files.length, truncated: 0 }, [])
  return [
    opening,
    `Result of \`cat /kovo-shared/${REPO_TREE_DOC}\`:\n${tree}`,
    ...turn,
    `[host progress] left=$4.00 (100%) / 1800s active_children=0 idle_worker_slots=${WORKER_SLOTS} max_children=${WORKER_SLOTS}`,
    '',
    TOOL_CALL_PROTOCOL,
  ].join('\n')
}

// ------------------------------------------------------------------------------------------------
// The turn's tool calls
// ------------------------------------------------------------------------------------------------

interface ToolCall {
  readonly name: string
  readonly args: Readonly<Record<string, unknown>>
}

type TurnParse =
  | { readonly kind: 'ok'; readonly calls: readonly ToolCall[] }
  | { readonly kind: 'invalid'; readonly verdict: GraderVerdict }

/** The live schema's verdict on one call: an unknown tool or key, or a missing required argument. */
function schemaViolationOf({ name, args }: ToolCall): string | null {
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

function turnOf(text: string): TurnParse {
  const invalid = (failureClass: string, detail: string): TurnParse => ({
    kind: 'invalid',
    verdict: fail(failureClass, detail),
  })
  const body = fencedBlocks(text).blocks.findLast(b => b.lang === 'json')?.body
  if (body === undefined) return invalid('tool_calls_unparseable', 'no ```json tool-call array')
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch (err) {
    return invalid('tool_calls_unparseable', String(err))
  }
  if (!Array.isArray(parsed)) return invalid('tool_calls_unparseable', 'not a JSON array')
  const calls: ToolCall[] = []
  for (const raw of parsed) {
    if (!isRecord(raw) || typeof raw.name !== 'string')
      return invalid('tool_calls_unparseable', `not a tool call: ${JSON.stringify(raw)}`)
    const { name, ...flat } = raw
    const args = Object.hasOwn(flat, 'arguments') ? flat.arguments : flat
    if (!isRecord(args))
      return invalid('tool_calls_unparseable', `${String(name)}: arguments is not an object`)
    const call = { name: raw.name, args }
    const violation = schemaViolationOf(call)
    if (violation !== null) return invalid('tool_schema_violation', violation)
    calls.push(call)
  }
  return { kind: 'ok', calls }
}

/** The argv of every `builtin` invocation in the turn's bash calls. */
function builtinCallsOf(
  calls: readonly ToolCall[],
  builtin: 'kovo-board' | 'kovo-graph',
): readonly (readonly string[])[] {
  return calls.flatMap(({ name, args }) => {
    if (name !== CODING_SWARM_BASH_PI_TOOL.name || typeof args.command !== 'string') return []
    const parsed = parseCodingSwarmCommand(args.command, undefined, 'execute')
    const steps = parsed.kind === 'relay' ? parsed.steps : parsed.kind === 'builtin' ? [parsed] : []
    return steps.filter(s => s.builtin === builtin).map(s => s.argv)
  })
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
export function gradeFanOut(text: string): GraderVerdict {
  const turn = turnOf(text)
  if (turn.kind === 'invalid') return turn.verdict
  const areas = turn.calls
    .filter(c => c.name === 'spawn_worker')
    .map(c => areaKey(String(c.args.area)))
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
  'design, gets no lead. Spawn nothing and prove nothing yet; with nothing to post, make no tool call.',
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
    grade: ({ text }) => {
      const turn = turnOf(text)
      if (turn.kind === 'invalid') return turn.verdict
      const leads = builtinCallsOf(turn.calls, 'kovo-board').filter(argv => argv[0] === 'lead')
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
): (text: string) => Promise<GraderVerdict> {
  let built: Promise<string> | null = null
  return async text => {
    const turn = turnOf(text)
    if (turn.kind === 'invalid') return turn.verdict
    const commands = builtinCallsOf(turn.calls, 'kovo-graph')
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
