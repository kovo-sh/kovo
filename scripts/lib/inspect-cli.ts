/**
 * `kovo inspect <runs|summary|timeline|turn|tool-call|why|exchange|diff|serve>`: read-only views of one data dir.
 *
 * Every query subcommand maps to its canonical `/api/inspect/...` path and resolves through the same route table as
 * `kovo inspect serve` (`answerInspectPath`), so CLI and server never diverge. Nothing here opens SQLite writable:
 * queries go through the read-only `SessionQuery` core, `serve` through a `readOnly` Store. Every answer is
 * `{ result, overlay }`: `--overlay <path>` (a validated `AnnotationOverlayV1`) rides beside the untouched result.
 * Scratch sidecars join from every scratch root under `--scratch <dir>`, else under `<data-dir>/scratch`
 * (`resolveInspectScratch`). `summary` / `timeline` / `why` default `<runId>` to the data dir's only run (or the newest
 * with `--latest`); filter flags travel as the canonical path's query parameters, validated once by the route table.
 * There is deliberately no `export` subcommand.
 */
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import {
  createSessionQuery,
  type ScratchScope,
  type SessionQuery,
} from '../../src/server/session-query/index.ts'
import { dataDirectory } from '../../src/server/storage/store-session-rows.ts'
import { AGENT_EXIT_CODES, type AgentExitCode } from '../../src/shared/agent-contract/index.ts'
import { InspectUsageError, loadInspectOverlay, type InspectOverlay } from './inspect-overlay.ts'
import {
  answerInspectPath,
  INSPECT_LOOPBACK_HOST,
  inspectPath,
  resolveInspectScratch,
  startInspectServer,
} from './inspect-serve.ts'
import { DEFAULT_INSPECT_UI_BUILD_DIR } from './inspect-ui-host.ts'

/**
 * Query subcommands: positional argument names, the canonical inspect path they address, whether `<runId>` (the first
 * positional) may be omitted, and the filter flags forwarded as that path's query parameters.
 */
const QUERIES = {
  runs: { args: [], defaultRun: false, filters: [], path: () => inspectPath('runs') },
  summary: {
    args: ['runId'],
    defaultRun: true,
    filters: [],
    path: ([run]: readonly string[]) => inspectPath('runs', run!, 'summary'),
  },
  timeline: {
    args: ['runId'],
    defaultRun: true,
    filters: ['kind', 'after', 'limit'],
    path: ([run]: readonly string[]) => inspectPath('runs', run!, 'timeline'),
  },
  turn: {
    args: ['sessionId', 'turn'],
    defaultRun: false,
    filters: [],
    path: ([s, n]: readonly string[]) => inspectPath('sessions', s!, 'turns', n!),
  },
  'tool-call': {
    args: ['sessionId', 'toolCallId'],
    defaultRun: false,
    filters: [],
    path: ([s, c]: readonly string[]) => inspectPath('sessions', s!, 'tool-calls', c!),
  },
  why: {
    args: ['runId'],
    defaultRun: true,
    filters: ['oracle', 'op', 'limit'],
    path: ([run]: readonly string[]) => inspectPath('runs', run!, 'why'),
  },
  exchange: {
    args: ['runId', 'exchangeId'],
    defaultRun: false,
    filters: [],
    path: ([run, ex]: readonly string[]) => inspectPath('runs', run!, 'exchanges', ex!),
  },
  diff: {
    args: ['runId', 'a', 'b'],
    defaultRun: false,
    filters: [],
    path: ([run, a, b]: readonly string[]) => inspectPath('runs', run!, 'diff', a!, b!),
  },
} as const satisfies Record<
  string,
  {
    args: readonly string[]
    defaultRun: boolean
    filters: readonly FilterFlag[]
    path: (positionals: readonly string[]) => string
  }
>
type QueryName = keyof typeof QUERIES

/** Every registered subcommand (`export` is intentionally absent). */
const INSPECT_SUBCOMMANDS = [...(Object.keys(QUERIES) as QueryName[]), 'serve'] as const

function formatInspectHelp(): string {
  const usage = (Object.entries(QUERIES) as [QueryName, (typeof QUERIES)[QueryName]][]).map(
    ([name, q]) =>
      [
        `  kovo inspect ${name}`,
        ...q.args.map((a, i) => (i === 0 && q.defaultRun ? `[<${a}> | --latest]` : `<${a}>`)),
        ...q.filters.map((f: FilterFlag) => `[--${f} <${FILTER_FLAG_ARG[f]}>]`),
      ].join(' '),
  )
  return [
    'Usage (read-only; never writes SQLite or artifacts):',
    ...usage,
    `  kovo inspect serve [--host ${INSPECT_LOOPBACK_HOST}] [--port <n, default 0 = ephemeral>] [--ui-build <dir>]`,
    '      read-only React web UI at / (built by `npm run build`) and JSON API at /api/inspect/*, one origin',
    '',
    'Options:',
    '  --data-dir <dir>   data dir to read (default: the configured Kovo data dir)',
    '  --json             print { result, overlay } as JSON',
    '  --overlay <path>   AnnotationOverlayV1 JSON { schemaVersion: 1, label?, expectedTargets?: [{ method, pathAndQuery,',
    '                     origin?, note? }], expectedVulnerabilities?: [{ id, title, severity?, category?, routes: [target],',
    '                     sourceAnchors?: [file], matchedFindingIds?: [id], note? }] (one of the two is required),',
    '                     findingLabels?: { <findingId>: { verdict, note? } }, compareBundlePath? }',
    '                     returned under `overlay` beside every result (never merged into it)',
    '  --scratch <dir>    scratch base whose exchanges/ + browser/ sidecar roots join: the dir itself, <run>,',
    '                     <run>/scratch, <run>/<ws>/scratch (default: every root under <data-dir>/scratch)',
    '  --ui-build <dir>   serve: `vite build` output with client/ + server/server.js (default: the checkout build/)',
    '  --latest           summary|timeline|why: use the newest run (omitting <runId> otherwise needs exactly one run)',
    '  timeline filters   --kind <event kind>  --after <event id, exclusive>  --limit <n, first n>',
    '  why filters        --oracle <name>  --op <op id substring>  --limit <n, first n snapshots>; applied before any',
    '                     counterfactual evaluation (`matchedRows` counts matches before --limit)',
  ].join('\n')
}

function isQueryName(name: string): name is QueryName {
  return Object.hasOwn(QUERIES, name)
}

/** YAML-like human rendering of a JSON value (strings are printed whole, never clipped). */
function renderInspectText(value: unknown, indent = ''): string {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'string' && value.includes('\n')) {
      return `|\n${value
        .split('\n')
        .map(line => `${indent}${line}`)
        .join('\n')}`
    }
    return typeof value === 'string' ? value : JSON.stringify(value)
  }
  const entries: [string, unknown][] = Array.isArray(value)
    ? value.map(v => ['-', v])
    : Object.entries(value as Record<string, unknown>).map(([k, v]) => [`${k}:`, v])
  if (entries.length === 0) return Array.isArray(value) ? '[]' : '{}'
  return entries
    .map(([label, v]) => {
      const nested = v !== null && typeof v === 'object' && Object.keys(v).length > 0
      return `\n${indent}${label}${nested ? '' : ' '}${renderInspectText(v, `${indent}  `)}`
    })
    .join('')
}

/** Filter flags (forwarded verbatim as query parameters of the same name) and their help-text argument names. */
const FILTER_FLAG_ARG = {
  kind: 'name',
  after: 'id',
  limit: 'n',
  oracle: 'name',
  op: 'substr',
} as const
type FilterFlag = keyof typeof FILTER_FLAG_ARG
const FILTER_FLAGS = Object.keys(FILTER_FLAG_ARG) as FilterFlag[]

interface ParsedInspect {
  readonly command: string
  readonly positionals: readonly string[]
  /** Filter flags given on the command line, in `FILTER_FLAGS` order. */
  readonly filters: ReadonlyArray<readonly [FilterFlag, string]>
  readonly latest: boolean
  readonly json: boolean
  readonly dataDir: string
  readonly overlay: InspectOverlay
  readonly scratch: ScratchScope
  readonly host: string
  readonly port: number
  readonly uiBuildDir: string
  readonly help: boolean
}

function parseInspectArgs(argv: readonly string[]): ParsedInspect {
  let parsed
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      options: {
        json: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        'data-dir': { type: 'string' },
        overlay: { type: 'string' },
        scratch: { type: 'string' },
        host: { type: 'string' },
        port: { type: 'string' },
        'ui-build': { type: 'string' },
        latest: { type: 'boolean' },
        kind: { type: 'string' },
        after: { type: 'string' },
        limit: { type: 'string' },
        oracle: { type: 'string' },
        op: { type: 'string' },
      },
    })
  } catch (error) {
    throw new InspectUsageError(error instanceof Error ? error.message : String(error))
  }
  const { values, positionals } = parsed
  const dataDir = resolve(values['data-dir'] ?? dataDirectory())
  const port = values.port === undefined ? 0 : Number(values.port)
  if (!Number.isSafeInteger(port) || port < 0 || port > 65_535) {
    throw new InspectUsageError(
      `--port must be an integer in 0..65535, got ${JSON.stringify(values.port)}`,
    )
  }
  return {
    command: positionals[0] ?? '',
    positionals: positionals.slice(1),
    filters: FILTER_FLAGS.flatMap(f => {
      const v = values[f]
      return v === undefined ? [] : [[f, v] as const]
    }),
    latest: values.latest === true,
    json: values.json === true,
    dataDir,
    overlay: values.overlay === undefined ? { kind: 'none' } : loadInspectOverlay(values.overlay),
    scratch: resolveInspectScratch(dataDir, values.scratch),
    host: values.host ?? INSPECT_LOOPBACK_HOST,
    port,
    uiBuildDir: resolve(values['ui-build'] ?? DEFAULT_INSPECT_UI_BUILD_DIR),
    help: values.help === true,
  }
}

/** Serve until SIGINT / SIGTERM, then close the socket and the read-only runtime. */
async function runServe(opts: ParsedInspect): Promise<AgentExitCode> {
  const server = await startInspectServer({
    dataDir: opts.dataDir,
    host: opts.host,
    port: opts.port,
    overlay: opts.overlay,
    scratch: opts.scratch,
    uiBuildDir: opts.uiBuildDir,
  })
  const ui =
    server.ui.kind === 'react'
      ? `React UI from ${server.ui.buildDir}`
      : `React UI unavailable: ${server.ui.detail}; run \`npm run build\` or pass --ui-build <dir>`
  const scratch =
    opts.scratch.kind === 'scratch'
      ? `scratch roots ${opts.scratch.roots.join(', ')}`
      : 'no scratch'
  console.log(
    `kovo inspect serve: listening on ${server.url} (read-only, data dir ${opts.dataDir}, ${scratch})`,
  )
  console.log(`kovo inspect serve: ${ui}`)
  const signal = await new Promise<NodeJS.Signals>(resolveSignal => {
    process.once('SIGINT', () => resolveSignal('SIGINT'))
    process.once('SIGTERM', () => resolveSignal('SIGTERM'))
  })
  await server.close()
  console.log(`kovo inspect serve: stopped (${signal})`)
  return AGENT_EXIT_CODES.ok
}

/** `<runId>` when omitted: the newest run with `--latest`, else the data dir's only run; ambiguity fails listing ids. */
function defaultRunId(name: QueryName, sq: SessionQuery, opts: ParsedInspect): string {
  const runs = sq.runs()
  const [newest] = runs
  if (newest === undefined)
    throw new InspectUsageError(`kovo inspect ${name}: ${opts.dataDir} has no runs`)
  if (opts.latest || runs.length === 1) return newest.runId
  throw new InspectUsageError(
    `kovo inspect ${name}: <runId> omitted but ${opts.dataDir} has ${runs.length} runs; pass one or --latest. ` +
      `Available run ids (newest first): ${runs.map(r => r.runId).join(', ')}`,
  )
}

function runQuery(name: QueryName, opts: ParsedInspect): AgentExitCode {
  const query = QUERIES[name]
  const sq = createSessionQuery(opts.dataDir)
  const omitsRun = query.defaultRun && opts.positionals.length === query.args.length - 1
  if (opts.latest && !(query.defaultRun && omitsRun)) {
    throw new InspectUsageError(
      `kovo inspect ${name}: --latest applies only to summary|timeline|why without <runId>`,
    )
  }
  const accepted: readonly FilterFlag[] = query.filters
  const refused = opts.filters.find(([f]) => !accepted.includes(f))
  if (refused !== undefined) {
    const takes = accepted.length === 0 ? 'no filter flags' : accepted.map(f => `--${f}`).join(' ')
    throw new InspectUsageError(
      `kovo inspect ${name} does not take --${refused[0]} (takes ${takes})`,
    )
  }
  if (!omitsRun && opts.positionals.length !== query.args.length) {
    throw new InspectUsageError(
      `kovo inspect ${name} takes ${query.args.map(a => `<${a}>`).join(' ')}`,
    )
  }
  const positionals = omitsRun
    ? [defaultRunId(name, sq, opts), ...opts.positionals]
    : opts.positionals
  const search = new URLSearchParams(opts.filters.map(([f, v]) => [f, v])).toString()
  const path = query.path(positionals) + (search === '' ? '' : `?${search}`)
  const result = answerInspectPath(sq, path, opts.scratch, opts.overlay)
  switch (result.kind) {
    case 'no_route':
      throw new Error(`kovo inspect ${name}: no route for ${path}`)
    case 'bad_request':
      throw new InspectUsageError(`kovo inspect ${name}: ${result.reason}`)
    case 'answer':
      console.log(
        opts.json
          ? JSON.stringify(result.body, null, 2)
          : renderInspectText(result.body).trimStart(),
      )
      return result.missing ? AGENT_EXIT_CODES.error : AGENT_EXIT_CODES.ok
  }
}

/** Entry point of `kovo inspect ...` (wired from `scripts/cli.ts`). */
export async function runInspectCli(argv: readonly string[]): Promise<AgentExitCode> {
  try {
    const opts = parseInspectArgs(argv)
    if (opts.help || opts.command === '' || opts.command === 'help') {
      console.log(formatInspectHelp())
      return opts.command === '' && !opts.help ? AGENT_EXIT_CODES.usage : AGENT_EXIT_CODES.ok
    }
    if (opts.command === 'serve') return await runServe(opts)
    if (isQueryName(opts.command)) return runQuery(opts.command, opts)
    throw new InspectUsageError(
      `unknown subcommand ${JSON.stringify(opts.command)} (expected ${INSPECT_SUBCOMMANDS.join('|')})`,
    )
  } catch (error) {
    console.error(`[kovo inspect] ${error instanceof Error ? error.message : String(error)}`)
    return error instanceof InspectUsageError ? AGENT_EXIT_CODES.usage : AGENT_EXIT_CODES.error
  }
}
