/**
 * The run-shared plane's zero-LLM code graph (white-box runs): staging and the `kovo-graph` host builtin.
 *
 *   - stage: `seedSharedPlane` (`seam-surface.ts`) starts ONE Tree-sitter build (`discovery/code-graph/`) over the
 *     staged repository into `<plane>/code-graph.sqlite` (atomic temp + rename, rollback journal, then mode `0444`),
 *     and only then writes `code-graph.md` (the `kovo-graph overview` text), so the summary's presence means the graph
 *     is ready. Plane preparation awaits it (bounded by the run signal and the registered stage-wait ceiling), so the
 *     Root's turn 1 sees the graph; it is fail-open: a failure is counted
 *     (`surface.code_graph.build_failed`) and leaves no graph on the plane; it never fails plane preparation;
 *   - builtin: `kovo-graph <cmd> ...` is served host-side, in process, against the plane's graph opened
 *     `{ readOnly: true }` + `PRAGMA query_only` (ATTACH denied by the query engine's authorizer). The graph path is
 *     fixed: `--db` and `build` are refused, so a worker can never point the host at another file.
 */
import { chmodSync, existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import {
  buildCodeGraph,
  CODE_GRAPH_SANDBOX_USAGE,
  codeGraphReadsStdin,
  parseCodeGraphArgv,
  runCodeGraphQuery,
} from '../../discovery/code-graph/index.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { CODE_GRAPH_DB_FILE, CODE_GRAPH_SUMMARY_FILE } from './shared-plane-readme.ts'
import type { SwarmSessionKind } from './swarm-prompt-doctrine.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'

/** The published graph is immutable for the run: read-only for every reader, the host included. */
const CODE_GRAPH_DB_MODE = 0o444

const OVERVIEW_OPTIONS = {
  json: false,
  tier: 'name-unique',
  depth: { kind: 'command_default' },
  up: false,
  without: null,
  stdin: '',
} as const

/**
 * Build the graph of `repoRoot` into `sharedDir`, then its summary. Never rejects: a failed build is counted and
 * leaves neither file (the builder publishes the database only by its final rename).
 */
export async function stageCodeGraph(
  repoRoot: string,
  sharedDir: string,
  bump: (name: string, delta?: number) => void,
): Promise<void> {
  const dbPath = join(sharedDir, CODE_GRAPH_DB_FILE)
  try {
    const stats = await buildCodeGraph(repoRoot, dbPath)
    chmodSync(dbPath, CODE_GRAPH_DB_MODE)
    const overview = runCodeGraphQuery(dbPath, ['overview'], OVERVIEW_OPTIONS)
    if (overview.code !== 0)
      throw new Error(`code-graph overview exit ${overview.code}: ${overview.stderr.join(' ')}`)
    writeFileAtomic(
      join(sharedDir, CODE_GRAPH_SUMMARY_FILE),
      `${overview.stdout.join('\n')}\n`,
      SHARED_FILE_MODE,
    )
    bump('surface.code_graph.built')
    bump('surface.code_graph.files', stats.files)
    bump('surface.code_graph.build_ms', stats.totalMs)
    if (stats.walkTruncated) bump('surface.code_graph.walk_truncated')
    if (stats.oversizeSkipped > 0)
      bump('surface.code_graph.oversize_skipped', stats.oversizeSkipped)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code
    bump('surface.code_graph.build_failed')
    if (typeof code === 'string') bump(`surface.code_graph.build_failed.${code}`)
  }
}

/** The plane's published graph summary text, or `null` while no graph is ready (black-box run, build pending / failed). */
export function readCodeGraphSummary(planeHostDir: string): string | null {
  const path = join(planeHostDir, CODE_GRAPH_SUMMARY_FILE)
  return existsSync(path) ? readFileSync(path, 'utf8') : null
}

/** Child turn-1 header above the inlined summary (live Flash ablation: 0/4 -> 8/8 turn-1 `kovo-graph` activation). */
const CHILD_TURN1_HEADER =
  'Code graph READY (inline below — do NOT cat code-graph.md). Start THIS turn by running 1-2 `kovo-graph` queries ' +
  'in bash (e.g. `kovo-graph subclasses <Base>`, `kovo-graph symbols <fn>`, ' +
  '`kovo-graph decorated <Dec> --without <Guard>`, `kovo-graph callers <sym> --depth 3`) to map your area before ' +
  '`ls`/`rg`:'

/**
 * The opening turn's `kovo-graph` facts (`''` while the plane holds no ready graph): the one-line pointer for the
 * Root, or — for child workers — a turn-1 imperative header plus the compact summary inlined verbatim, so a child
 * sees concrete repo symbols and ready-to-run `kovo-graph` commands on turn 1. The Root keeps the pointer alone (its
 * orientation card already carries the summary).
 */
export function codeGraphOpeningLine(plane: RunSharedPlane, kind: SwarmSessionKind): string {
  const summary = readCodeGraphSummary(plane.hostDir)
  if (summary === null) return ''
  const pointer =
    'Code graph: kovo-graph overview | symbols <name|path:line|-> | callers <def> [--depth N|all] | ' +
    `decorated <Name> | sql "<SELECT>" (host builtin, read-only; --help); summary: ` +
    `${plane.mountedAt}/${CODE_GRAPH_SUMMARY_FILE}`
  switch (kind) {
    case 'root':
      return pointer
    case 'child_audit':
    case 'child_verify':
      return `${CHILD_TURN1_HEADER}\n${summary.trimEnd()}`
    default:
      return assertNever(kind, 'SwarmSessionKind')
  }
}

/** Render one query result like a shell call: stdout, then the frontier / diagnostics under `[stderr]`. */
const render = (code: number, stdout: readonly string[], stderr: readonly string[]) => ({
  exitCode: code,
  text: [stdout.join('\n'), stderr.length > 0 ? `[stderr]\n${stderr.join('\n')}` : '']
    .filter(Boolean)
    .join('\n'),
})

/** Serve one `kovo-graph` invocation against the plane's graph (read-only, in process on the host). */
export function runKovoGraphBuiltin(
  plane: RunSharedPlane,
  argv: readonly string[],
  stdin: string | undefined,
): CodingSwarmToolOutput {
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
      if (!existsSync(join(plane.hostDir, CODE_GRAPH_SUMMARY_FILE))) {
        const shown = `${plane.mountedAt}/${CODE_GRAPH_DB_FILE}`
        return render(1, [], [`kovo-graph: no code graph on this run's plane yet (${shown})`])
      }
      const input = codeGraphReadsStdin(parsed.argv) ? (stdin ?? '') : ''
      const r = runCodeGraphQuery(dbPath, parsed.argv, { ...parsed.options, stdin: input })
      return render(r.code, r.stdout, r.stderr)
    }
    default:
      return assertNever(parsed, 'kovo-graph argv')
  }
}
