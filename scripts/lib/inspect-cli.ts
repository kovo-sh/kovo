/**
 * `kovo inspect <summary|timeline|turn|tool-call|why|exchange|diff|serve>`: read-only views of one data dir.
 *
 * Every query subcommand maps to its canonical `/api/inspect/...` path and resolves through the same route table as
 * `kovo inspect serve` (`answerInspectPath`), so CLI and server never diverge. Nothing here opens SQLite writable:
 * queries go through the read-only `SessionQuery` core, `serve` through a `readOnly` Store. Every answer is
 * `{ result, overlay }`: `--overlay <path>` (a validated `AnnotationOverlayV1`) rides beside the untouched result.
 * Scratch sidecars join from `--scratch <dir>`, else `<data-dir>/scratch` when present. There is deliberately no
 * `export` subcommand.
 */
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { createSessionQuery, type ScratchScope } from '../../src/server/session-query/index.ts'
import { dataDirectory } from '../../src/server/store.ts'
import { AGENT_EXIT_CODES, type AgentExitCode } from '../../src/shared/agent-contract/index.ts'
import { InspectUsageError, loadInspectOverlay, type InspectOverlay } from './inspect-overlay.ts'
import {
  answerInspectPath,
  INSPECT_LOOPBACK_HOST,
  inspectPath,
  resolveInspectScratch,
  startInspectServer,
} from './inspect-serve.ts'

/** Query subcommands: positional argument names and the canonical inspect path they address. */
const QUERIES = {
  summary: {
    args: ['runId'],
    path: ([run]: readonly string[]) => inspectPath('runs', run!, 'summary'),
  },
  timeline: {
    args: ['runId'],
    path: ([run]: readonly string[]) => inspectPath('runs', run!, 'timeline'),
  },
  turn: {
    args: ['sessionId', 'turn'],
    path: ([s, n]: readonly string[]) => inspectPath('sessions', s!, 'turns', n!),
  },
  'tool-call': {
    args: ['sessionId', 'toolCallId'],
    path: ([s, c]: readonly string[]) => inspectPath('sessions', s!, 'tool-calls', c!),
  },
  why: { args: ['runId'], path: ([run]: readonly string[]) => inspectPath('runs', run!, 'why') },
  exchange: {
    args: ['runId', 'exchangeId'],
    path: ([run, ex]: readonly string[]) => inspectPath('runs', run!, 'exchanges', ex!),
  },
  diff: {
    args: ['runId', 'a', 'b'],
    path: ([run, a, b]: readonly string[]) => inspectPath('runs', run!, 'diff', a!, b!),
  },
} as const satisfies Record<
  string,
  { args: readonly string[]; path: (positionals: readonly string[]) => string }
>
type QueryName = keyof typeof QUERIES

/** Every registered subcommand (`export` is intentionally absent). */
const INSPECT_SUBCOMMANDS = [...(Object.keys(QUERIES) as QueryName[]), 'serve'] as const

function formatInspectHelp(): string {
  const usage = (Object.entries(QUERIES) as [QueryName, (typeof QUERIES)[QueryName]][]).map(
    ([name, q]) => `  kovo inspect ${name} ${q.args.map(a => `<${a}>`).join(' ')}`,
  )
  return [
    'Usage (read-only; never writes SQLite or artifacts):',
    ...usage,
    `  kovo inspect serve [--host ${INSPECT_LOOPBACK_HOST}] [--port <n, default 0 = ephemeral>]`,
    '      read-only web UI at / and JSON API at /api/inspect/*',
    '',
    'Options:',
    '  --data-dir <dir>   data dir to read (default: the configured Kovo data dir)',
    '  --json             print { result, overlay } as JSON',
    '  --overlay <path>   AnnotationOverlayV1 JSON { schemaVersion: 1, label?, expectedTargets: [{ method, pathAndQuery,',
    '                     origin?, note? }], findingLabels?: { <findingId>: { verdict, note? } }, compareBundlePath? }',
    '                     returned under `overlay` beside every result (never merged into it)',
    '  --scratch <dir>    worker scratch dir whose exchanges/ + browser/ sidecars join (default: <data-dir>/scratch',
    '                     when present)',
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

interface ParsedInspect {
  readonly command: string
  readonly positionals: readonly string[]
  readonly json: boolean
  readonly dataDir: string
  readonly overlay: InspectOverlay
  readonly scratch: ScratchScope
  readonly host: string
  readonly port: number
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
    json: values.json === true,
    dataDir,
    overlay: values.overlay === undefined ? { kind: 'none' } : loadInspectOverlay(values.overlay),
    scratch: resolveInspectScratch(dataDir, values.scratch),
    host: values.host ?? INSPECT_LOOPBACK_HOST,
    port,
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
  })
  const scratch = opts.scratch.kind === 'scratch' ? `scratch ${opts.scratch.dir}` : 'no scratch'
  console.log(
    `kovo inspect serve: listening on ${server.url} (read-only, data dir ${opts.dataDir}, ${scratch})`,
  )
  const signal = await new Promise<NodeJS.Signals>(resolveSignal => {
    process.once('SIGINT', () => resolveSignal('SIGINT'))
    process.once('SIGTERM', () => resolveSignal('SIGTERM'))
  })
  await server.close()
  console.log(`kovo inspect serve: stopped (${signal})`)
  return AGENT_EXIT_CODES.ok
}

function runQuery(name: QueryName, opts: ParsedInspect): AgentExitCode {
  const query = QUERIES[name]
  if (opts.positionals.length !== query.args.length) {
    throw new InspectUsageError(
      `kovo inspect ${name} takes ${query.args.map(a => `<${a}>`).join(' ')}`,
    )
  }
  const path = query.path(opts.positionals)
  const result = answerInspectPath(
    createSessionQuery(opts.dataDir),
    path,
    opts.scratch,
    opts.overlay,
  )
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
