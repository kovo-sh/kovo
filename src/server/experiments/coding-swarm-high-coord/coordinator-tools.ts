/**
 * Experiment `coding-swarm-high-coord` — shared tool primitives: strict argument reader, byte-bounded rendering,
 * the structured `tool_error` result, the LeadCoordinator tool tables, and its jailed repository tools.
 *
 * Every tool failure (a guessed missing repo path, a transient broker / kernel / sandbox error) becomes a counted,
 * structured `{ ok: false, error: 'tool_error', tool, code, message }` result returned to the model; it never
 * escapes as an uncaught error that kills the run.
 */
import type { RuntimeLlmToolDef } from '../../app/kovo-scan-runtime-adapter.ts'
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { renderNewestWithinBytes } from '../swarm-shared.ts'

/** Repo port with the hosted runtime's optional file listing (structural; `app/` is never imported). */
export type HighCoordRepoPort = NonNullable<KovoScanRuntime['repo']> & {
  listFiles?(prefix?: string): Promise<readonly string[]>
}

/** Telemetry counter namespace shared by the coordinator and the workers. */
export const HIGH_COORD_COUNTER = 'coding_swarm_high_coord'
/** Headroom for the omission marker `renderNewestWithinBytes` prefixes beyond its kept lines. */
const OMISSION_MARKER_RESERVE_BYTES = 96

export const utf8Bytes = (text: string): number => Buffer.byteLength(text, 'utf8')

/** Keep the head of `text` within `maxBytes` (UTF-8), ending with an explicit omitted-bytes marker. */
export function headWithinBytes(
  text: string,
  maxBytes: number,
  hint = '',
): { readonly text: string; readonly omittedBytes: number } {
  const buf = Buffer.from(text, 'utf8')
  if (buf.byteLength <= maxBytes) return { text, omittedBytes: 0 }
  const keep = Math.max(0, maxBytes - OMISSION_MARKER_RESERVE_BYTES - utf8Bytes(hint))
  const omittedBytes = buf.byteLength - keep
  const marker = `\n…[${omittedBytes} bytes omitted${hint ? `; ${hint}` : ''}]`
  return { text: `${buf.subarray(0, keep).toString('utf8')}${marker}`, omittedBytes }
}

/** `renderNewestWithinBytes` with marker headroom (output <= `maxBytes`); omissions are counted, never silent. */
export function boundedSection(
  rt: KovoScanRuntime,
  counter: string,
  lines: readonly string[],
  maxBytes: number,
  hint: string,
): string {
  const room = Math.max(0, maxBytes - OMISSION_MARKER_RESERVE_BYTES - utf8Bytes(hint))
  const out = renderNewestWithinBytes(lines, room, hint)
  if (out.omitted > 0) rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.${counter}`, out.omitted)
  return out.text
}

interface InvalidToolArg {
  readonly field: string
  readonly expected: string
}

/**
 * Strict tool-argument reader: a missing / mistyped field records the FIRST schema violation (returned to the model
 * as a structured `invalid_args` error) instead of silently defaulting. Readers return placeholders only so callers
 * can read every field before checking `invalid`; a call with `invalid !== null` must never execute.
 */
export class ToolArgs {
  invalid: InvalidToolArg | null = null
  private readonly args: Readonly<Record<string, unknown>>

  constructor(args: Readonly<Record<string, unknown>>) {
    this.args = args
  }

  private fail(field: string, expected: string): void {
    this.invalid ??= { field, expected }
  }

  str(field: string): string {
    const v = this.args[field]
    if (typeof v === 'string' && v.trim() !== '') return v
    this.fail(field, 'non-empty string')
    return ''
  }

  optStr(field: string): string | undefined {
    const v = this.args[field]
    if (v === undefined || typeof v === 'string') return v
    this.fail(field, 'string')
    return undefined
  }

  int(field: string, min: number): number {
    const v = this.args[field]
    if (typeof v === 'number' && Number.isInteger(v) && v >= min) return v
    this.fail(field, `integer >= ${min}`)
    return min
  }

  strList(field: string): string[] {
    const v = this.args[field]
    if (Array.isArray(v) && v.every(x => typeof x === 'string')) return v as string[]
    this.fail(field, 'array of strings')
    return []
  }

  optObject(field: string): Record<string, unknown> | undefined {
    const v = this.args[field]
    if (v === undefined) return undefined
    if (typeof v === 'object' && v !== null && !Array.isArray(v))
      return v as Record<string, unknown>
    this.fail(field, 'object')
    return undefined
  }

  optStringMap(field: string): Record<string, string> | undefined {
    const obj = this.optObject(field)
    if (obj && !Object.values(obj).every(v => typeof v === 'string')) {
      this.fail(field, 'object with string values')
      return undefined
    }
    return obj as Record<string, string> | undefined
  }
}

/** Structured `invalid_args` tool result (counted); the tool call is never executed. */
export function invalidToolArgs(
  rt: KovoScanRuntime,
  tool: string,
  invalid: InvalidToolArg,
  detail?: string,
): string {
  rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.tool.invalid_args`)
  return JSON.stringify({ error: 'invalid_args', tool, ...invalid, ...(detail ? { detail } : {}) })
}

const LEAD_SPEC = {
  type: 'object',
  properties: {
    oracle: { type: 'string', description: 'Kernel oracle id (one of the listed oracles).' },
    method: { type: 'string' },
    pathTemplate: { type: 'string', description: 'Route template, e.g. /api/items/{id}.' },
    opId: { type: 'string' },
    brief: {
      type: 'string',
      description:
        'Surgical verification brief: trust boundary, control vs variant, expected kernel evidence.',
    },
  },
  required: ['oracle', 'method', 'pathTemplate', 'brief'],
} as const

const PLAN_TOOLS: readonly RuntimeLlmToolDef[] = [
  {
    type: 'function',
    function: {
      name: 'read_repo_slice',
      description: 'Read lines [startLine, endLine] of a repository file (white-box runs only).',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string' },
          startLine: { type: 'integer' },
          endLine: { type: 'integer' },
        },
        required: ['path', 'startLine', 'endLine'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'list_repo_files',
      description:
        'List repository file paths (optionally under a directory prefix) so read_repo_slice only reads real files.',
      parameters: {
        type: 'object',
        properties: {
          prefix: { type: 'string', description: 'Directory prefix, e.g. app/controllers.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'emit_plan',
      description:
        'Emit the architectural decomposition: secret-free facts (trust boundaries, auth layers, query builders, ' +
        'sinks, workflows) and the verification leads for the execution workers.',
      parameters: {
        type: 'object',
        properties: {
          facts: { type: 'array', items: { type: 'string' } },
          leads: { type: 'array', items: LEAD_SPEC },
        },
        required: ['leads'],
      },
    },
  },
]

export const REFINE_TOOLS: readonly RuntimeLlmToolDef[] = [
  {
    type: 'function',
    function: {
      name: 'refine_lead',
      description:
        'Diagnose the structural mismatch behind the stuck lead and emit a refined verification plan: retry with a ' +
        'new brief, pivot oracle / route, or abandon.',
      parameters: {
        type: 'object',
        properties: {
          leadId: { type: 'string' },
          action: { type: 'string', enum: ['retry', 'pivot', 'abandon'] },
          diagnosis: { type: 'string' },
          brief: { type: 'string' },
          oracle: { type: 'string' },
          method: { type: 'string' },
          pathTemplate: { type: 'string' },
          facts: { type: 'array', items: { type: 'string' } },
        },
        required: ['leadId', 'action', 'diagnosis'],
      },
    },
  },
]

/**
 * Structured, counted tool failure returned to the model instead of crashing the run. `code` is the Node errno code
 * (`ENOENT`, ...) or the error name; the message is byte-bounded with an explicit omission marker.
 */
export function toolErrorOutput(
  rt: KovoScanRuntime,
  scope: string,
  tool: string,
  err: unknown,
  maxBytes: number,
): string {
  rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.${scope}tool_errors`)
  const errno = (err as { code?: unknown } | null)?.code
  const code = typeof errno === 'string' ? errno : err instanceof Error ? err.name : typeof err
  const raw = err instanceof Error ? err.message : String(err)
  const message = headWithinBytes(raw, maxBytes).text
  return JSON.stringify({ ok: false, error: 'tool_error', tool, code, message })
}

/** Coordinator decomposition tools offered for this run (repo tools only when the port supports them). */
export function planToolsFor(repo: HighCoordRepoPort | null): readonly RuntimeLlmToolDef[] {
  return PLAN_TOOLS.filter(t => {
    if (t.function.name === 'read_repo_slice') return repo !== null
    if (t.function.name === 'list_repo_files') return typeof repo?.listFiles === 'function'
    return true
  })
}

/**
 * Run one coordinator repo tool (`read_repo_slice` / `list_repo_files`) with strict args and a byte-bounded result
 * (oversized output keeps the head with an explicit marker). Port errors propagate to the caller's `tool_error` guard.
 */
export async function runCoordinatorRepoTool(
  rt: KovoScanRuntime,
  repo: HighCoordRepoPort,
  name: string,
  args: Readonly<Record<string, unknown>>,
  maxBytes: number,
): Promise<string> {
  const a = new ToolArgs(args)
  let raw: string
  let kind: string
  let hint: string
  if (name === 'list_repo_files') {
    const prefix = a.optStr('prefix')
    if (a.invalid) return invalidToolArgs(rt, name, a.invalid)
    const files = repo.listFiles ? await repo.listFiles(prefix || undefined) : []
    raw = [`${files.length} file(s)${prefix ? ` under ${prefix}` : ''}:`, ...files].join('\n')
    kind = 'repo_list'
    hint = 'pass a narrower prefix'
  } else {
    const path = a.str('path')
    const startLine = a.int('startLine', 1)
    const endLine = a.int('endLine', 1)
    if (!a.invalid && endLine < startLine)
      a.invalid = { field: 'endLine', expected: 'integer >= startLine' }
    if (a.invalid) return invalidToolArgs(rt, name, a.invalid)
    raw = await repo.readSlice(path, startLine, endLine)
    kind = 'repo_slice'
    hint = 'request a narrower line range'
  }
  const out = headWithinBytes(raw, maxBytes, hint)
  if (out.omittedBytes > 0) {
    rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.coordinator.${kind}_truncated`)
    rt.telemetry.recordCounter(
      `${HIGH_COORD_COUNTER}.coordinator.${kind}_omitted_bytes`,
      out.omittedBytes,
    )
  }
  return out.text
}
