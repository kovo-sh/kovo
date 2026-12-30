/**
 * The run-shared plane's zero-LLM code graph (white-box runs): staging and the `kovo-graph` host builtin.
 *
 *   - stage: `seedSharedPlane` (`seam-surface.ts`) starts ONE Tree-sitter build (`discovery/code-graph/`) over the
 *     staged repository into `<plane>/code-graph.sqlite` (atomic temp + rename, rollback journal, then mode `0444`),
 *     and only then writes `code-graph-heads.tsv` (every decorator / base-type head) and `code-graph.md` (the `kovo-graph overview` text), so the summary's presence means the graph
 *     is ready. Plane preparation awaits it (bounded by the run signal and the registered stage-wait ceiling), so the
 *     Root's turn 1 sees the graph; it is fail-open: a failure is counted
 *     (`surface.code_graph.build_failed`) and leaves no graph on the plane; it never fails plane preparation;
 *   - status: until the summary exists, `code-graph.status.json` says whether the build is pending or failed (and why),
 *     so a worker is told to retry later or to stop asking, never a bare "not yet";
 *   - builtin: `kovo-graph <cmd> ...` is served host-side, in process, against the plane's graph opened
 *     `{ readOnly: true }` + `PRAGMA query_only` (ATTACH denied by the query engine's authorizer). The graph path is
 *     fixed: `--db` and `build` are refused, so a worker can never point the host at another file.
 */
import { chmodSync, existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { bumpWithheld } from '../../core/fs/secret-workspace-path.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import {
  buildCodeGraph,
  CODE_GRAPH_SANDBOX_USAGE,
  codeGraphFailureReason,
  codeGraphReadsStdin,
  parseCodeGraphArgv,
  readGraphHandlers,
  readGraphSourceFiles,
  renderHeaderHeads,
  runCodeGraphQuery,
} from '../../discovery/code-graph/index.ts'
import { spawnDisposable } from '../../runtime/disposable-handles.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { PLAIN_STEP, type Turn0Timeline } from '../../observability/turn0-timeline.ts'
import type { GraphAvailability } from './code-graph-frontier.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import {
  CODE_GRAPH_DB_FILE,
  CODE_GRAPH_HEADS_FILE,
  CODE_GRAPH_SUMMARY_FILE,
} from './shared-plane-readme.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'

/** The published graph is immutable for the run: read-only for every reader, the host included. */
const CODE_GRAPH_DB_MODE = 0o444

/** Host-written build mark, present only while the plane holds no ready graph. */
const CODE_GRAPH_STATUS_FILE = 'code-graph.status.json'
type CodeGraphBuildMark =
  | { readonly kind: 'pending' }
  | { readonly kind: 'failed'; readonly reason: string }

/** The plane's code graph as a worker can use it; `absent` = this run never builds one (no repository). */
type CodeGraphStatus =
  | { readonly kind: 'ready'; readonly summary: string }
  | CodeGraphBuildMark
  | { readonly kind: 'absent' }

const writeBuildMark = (sharedDir: string, mark: CodeGraphBuildMark): void =>
  writeFileAtomic(
    join(sharedDir, CODE_GRAPH_STATUS_FILE),
    `${JSON.stringify(mark)}\n`,
    SHARED_FILE_MODE,
  )

const OVERVIEW_OPTIONS = {
  json: false,
  tier: 'name-unique',
  depth: { kind: 'command_default' },
  up: false,
  without: null,
  stdin: '',
  spawnChild: spawnDisposable,
} as const

/** Seal the built graph read-only and render its overview text. */
async function renderOverview(dbPath: string): Promise<string> {
  chmodSync(dbPath, CODE_GRAPH_DB_MODE)
  const overview = await runCodeGraphQuery(dbPath, ['overview'], OVERVIEW_OPTIONS)
  if (overview.code !== 0)
    throw new Error(`code-graph overview exit ${overview.code}: ${overview.stderr.join(' ')}`)
  return `${overview.stdout.join('\n')}\n`
}

/**
 * Build the graph of `repoRoot` into `sharedDir`, then its summary. Never rejects: a failed build is counted, leaves no
 * summary and records its cause for the workers. What a published graph is missing is counted per reason. An aborted
 * `signal` (the run is closing) ends the build promptly, counted `build_aborted`. The failure swallowed here is on
 * `timeline`, at the stage it happened in.
 */
export async function stageCodeGraph(
  repoRoot: string,
  sharedDir: string,
  bump: (name: string, delta?: number) => void,
  signal: AbortSignal,
  timeline: Pick<Turn0Timeline, 'codeGraph' | 'files'>,
): Promise<void> {
  const dbPath = join(sharedDir, CODE_GRAPH_DB_FILE)
  try {
    writeBuildMark(sharedDir, { kind: 'pending' })
    const stats = await buildCodeGraph(repoRoot, dbPath, signal, timeline)
    const overview = await timeline.codeGraph.trace({
      ...PLAIN_STEP,
      atom: { kind: 'graph_overview_rendered' },
      run: () => renderOverview(dbPath),
      succeeded: () => ({ kind: 'graph_overview_rendered' }),
    })
    timeline.codeGraph.trace({
      ...PLAIN_STEP,
      atom: { kind: 'graph_summary_published' },
      run: () => {
        const heads = renderHeaderHeads(dbPath)
        writeFileAtomic(join(sharedDir, CODE_GRAPH_HEADS_FILE), heads, SHARED_FILE_MODE)
        writeFileAtomic(join(sharedDir, CODE_GRAPH_SUMMARY_FILE), overview, SHARED_FILE_MODE)
        rmSync(join(sharedDir, CODE_GRAPH_STATUS_FILE), { force: true })
      },
      succeeded: () => ({
        kind: 'graph_summary_published',
        files: timeline.files(sharedDir, [CODE_GRAPH_HEADS_FILE, CODE_GRAPH_SUMMARY_FILE]),
      }),
    })
    bump('surface.code_graph.built')
    bump('surface.code_graph.files', stats.files)
    bump('surface.code_graph.worker_shards_conserved', stats.workerShards)
    if (stats.walkTruncated) bump('surface.code_graph.walk_truncated')
    if (stats.oversizeSkipped > 0)
      bump('surface.code_graph.oversize_skipped', stats.oversizeSkipped)
    for (const [reason, n] of Object.entries(stats.skipped))
      bump(`surface.code_graph.skipped.${reason}`, n)
    bumpWithheld(bump, 'surface.code_graph.withheld', stats.withheld)
    if (stats.parseErrorFiles > 0)
      bump('surface.code_graph.parse_error_files', stats.parseErrorFiles)
  } catch (err) {
    if (signal.aborted) bump('surface.code_graph.build_aborted')
    else {
      const code = (err as NodeJS.ErrnoException | null)?.code
      bump('surface.code_graph.build_failed')
      if (typeof code === 'string') bump(`surface.code_graph.build_failed.${code}`)
    }
    try {
      writeBuildMark(sharedDir, { kind: 'failed', reason: codeGraphFailureReason(err) })
    } catch {
      bump('surface.code_graph.status_write_failed')
    }
  }
}

/** The plane's published graph summary text, or `null` while no graph is ready (black-box run, build pending / failed). */
function readCodeGraphSummary(planeHostDir: string): string | null {
  const path = join(planeHostDir, CODE_GRAPH_SUMMARY_FILE)
  return existsSync(path) ? readFileSync(path, 'utf8') : null
}

export function codeGraphStatus(planeHostDir: string): CodeGraphStatus {
  const summary = readCodeGraphSummary(planeHostDir)
  if (summary !== null) return { kind: 'ready', summary }
  const path = join(planeHostDir, CODE_GRAPH_STATUS_FILE)
  if (!existsSync(path)) return { kind: 'absent' }
  return JSON.parse(readFileSync(path, 'utf8')) as CodeGraphBuildMark
}

/**
 * The opening turn's `kovo-graph` facts (`''` on a run without a repository; one status line while the build is pending
 * or after it failed, because the static `bash` schema advertises `kovo-graph` either way): the one-line pointer with
 * the compact summary inlined verbatim below it, the same for the Root and every sub-worker. The published summary never
 * changes, so neither do these bytes.
 */
export function codeGraphOpeningLine(plane: RunSharedPlane): string {
  const status = codeGraphStatus(plane.hostDir)
  switch (status.kind) {
    case 'absent':
      return ''
    case 'pending':
      return 'Code graph: still building; use rg until kovo-graph answers (retry on a later turn)'
    case 'failed':
      return `Code graph: unavailable for this whole run (build failed: ${status.reason}); use rg, not kovo-graph`
    case 'ready':
      return readyOpeningLine(plane, status.summary)
    default:
      return assertNever(status, 'code graph status')
  }
}

function readyOpeningLine(plane: RunSharedPlane, summary: string): string {
  const pointer =
    'Code graph: kovo-graph overview | symbols <name|path:line|-> | callers <def> [--depth N|all] | ' +
    `decorated <Name> | sql "<SELECT>" (host builtin, read-only; --help); summary: ` +
    `${plane.mountedAt}/${CODE_GRAPH_SUMMARY_FILE}`
  return `${pointer}\n${summary.trimEnd()}`
}

/**
 * The plane's graph as `CodeGraphFrontier` reads it. An unreadable build mark or graph is counted and typed
 * `unreadable`, never taken for a run without a graph.
 */
export function readCodeGraphIndex(
  planeHostDir: string,
  bump: (name: string) => void,
): GraphAvailability {
  let reason: Extract<GraphAvailability, { kind: 'unreadable' }>['reason'] = 'status_unreadable'
  try {
    const status = codeGraphStatus(planeHostDir)
    switch (status.kind) {
      case 'pending':
        return { kind: 'pending' }
      case 'absent':
        return { kind: 'unavailable', reason: 'no_repository' }
      case 'failed':
        return { kind: 'unavailable', reason: 'build_failed' }
      case 'ready': {
        reason = 'index_unreadable'
        const dbPath = join(planeHostDir, CODE_GRAPH_DB_FILE)
        const index = {
          sources: readGraphSourceFiles(dbPath),
          handlers: readGraphHandlers(dbPath),
        }
        return { kind: 'ready', index }
      }
      default:
        return assertNever(status, 'code graph status')
    }
  } catch {
    bump('surface.code_graph.index_unreadable')
    return { kind: 'unreadable', reason }
  }
}

/** Render one query result like a shell call: stdout, then the frontier / diagnostics under `[stderr]`. */
const render = (code: number, stdout: readonly string[], stderr: readonly string[]) => ({
  exitCode: code,
  text: [stdout.join('\n'), stderr.length > 0 ? `[stderr]\n${stderr.join('\n')}` : '']
    .filter(Boolean)
    .join('\n'),
})

/** Why this plane cannot answer a query: whether to retry later or to stop asking. */
function unavailableLine(
  plane: RunSharedPlane,
  status: Exclude<CodeGraphStatus, { kind: 'ready' }>,
): string {
  switch (status.kind) {
    case 'pending':
      return 'kovo-graph: the code graph is still building; use rg now and retry on a later turn'
    case 'failed':
      return `kovo-graph: no code graph for this whole run (build failed: ${status.reason}); do not retry, use rg`
    case 'absent':
      return `kovo-graph: this run has no code graph (${plane.mountedAt}/${CODE_GRAPH_DB_FILE}); do not retry`
    default:
      return assertNever(status, 'code graph status')
  }
}

/**
 * Serve one `kovo-graph` invocation against the plane's graph (read-only, on the host). Only `sql` leaves the process:
 * its child is awaited, so a slow query never stalls the run's other workers (`code_graph.sql_async`).
 */
export async function runKovoGraphBuiltin(
  plane: RunSharedPlane,
  argv: readonly string[],
  stdin: string | undefined,
  bump: (name: string) => void,
): Promise<CodingSwarmToolOutput> {
  const parsed = parseCodeGraphArgv(argv)
  switch (parsed.kind) {
    case 'help':
      return { exitCode: 0, text: CODE_GRAPH_SANDBOX_USAGE.trimEnd() }
    case 'usage_error':
      return render(2, [], [`kovo-graph: ${parsed.message}`])
    case 'build':
      return render(2, [], ['kovo-graph: build is host-run; the graph is already on the plane'])
    case 'query': {
      if (parsed.db !== null)
        return render(2, [], ['kovo-graph: --db is not served; the plane graph is the only graph'])
      const dbPath = join(plane.hostDir, CODE_GRAPH_DB_FILE)
      const status = codeGraphStatus(plane.hostDir)
      if (status.kind !== 'ready') return render(1, [], [unavailableLine(plane, status)])
      const input = codeGraphReadsStdin(parsed.argv) ? (stdin ?? '') : ''
      const r = await runCodeGraphQuery(dbPath, parsed.argv, {
        ...parsed.options,
        stdin: input,
        spawnChild: spawnDisposable,
      })
      if (parsed.argv[0] === 'sql') bump('code_graph.sql_async')
      return render(r.code, r.stdout, r.stderr)
    }
    default:
      return assertNever(parsed, 'kovo-graph argv')
  }
}
