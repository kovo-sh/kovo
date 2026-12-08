/**
 * Script compilation, error diagnostics and explore-mode projections for `CodingProveHost` (`layer: verify`).
 *
 *   - `compileProveScript`: wraps a script in the async IIFE the sandbox runs. Explore mode also accepts a 1-line
 *     expression (`await kovo.http('anon', 'GET /api/health')`), whose value becomes the round's return value.
 *     Both wrappers place the script's first line on wrapper line 2 (`PROVE_SCRIPT_LINE_OFFSET`).
 *   - `describeProveScriptError`: name / message / script line (wrapper-offset adjusted) of a compile or runtime
 *     error, read structurally from the (possibly cross-realm) error, plus a structured `reasonCode` when the host
 *     raised it (broker refusal, sandbox misuse, body shaping).
 *   - `projectExploreValue` / `summarizeExploreExchange`: bounded, host-realm JSON projections of what the script
 *     returned and of every exchange it made. Explore mode never settles and never emits findings.
 */
import { Script } from 'node:vm'
import type { ProofScriptErrorClass } from '../../core/ports/kovo-scan-runtime.ts'
import { formatProveValue } from './prove-console.ts'
import { bodyDigestOf } from './prove-http-body.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

/** Wrapper lines that precede the script's first line (`(async () => {` / `(async () => (`). */
export const PROVE_SCRIPT_LINE_OFFSET = 1

export interface ProveExploreInput {
  readonly script: string
  readonly args?: Readonly<Record<string, unknown>>
  /** Wall-clock bound of the single round (defaults to the host's proof-round timeout). */
  readonly timeoutMs?: number
  /** Route family whose proof write lease the explore round holds (default `/`). */
  readonly targetPath?: string
}

export interface ProveExploreExchange {
  readonly exchangeId: string
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly bytes: number
  readonly preview: string
  /** Secret-free request body metadata (byte length + sha256), never the raw body. */
  readonly requestBody?: { readonly bytes: number; readonly sha256: string }
}

export interface ProveScriptErrorInfo {
  readonly name: string
  readonly message: string
  readonly line?: number
  readonly errorClass: ProofScriptErrorClass
  readonly reasonCode?: string
}

export interface ProveExploreOutcome {
  readonly ok: boolean
  readonly exitCode: 0 | 1
  readonly returnValue?: unknown
  readonly consoleLines: readonly string[]
  readonly notes: readonly { readonly label: string; readonly detail?: string }[]
  readonly exchanges: readonly ProveExploreExchange[]
  readonly error?: ProveScriptErrorInfo
}

export interface CompiledProveScript {
  readonly script: Script
  /** True when the source compiled as a single expression whose value is the return value. */
  readonly expression: boolean
}

/**
 * Compile `source` for one sandbox round. `allowExpression` (explore mode) first tries the 1-liner expression form
 * (a single trailing `;` tolerated), then the statement body; a statement-body `SyntaxError` is thrown as-is.
 */
export function compileProveScript(
  source: string,
  filename: string,
  allowExpression: boolean,
): CompiledProveScript {
  if (allowExpression) {
    const expr = source.trim().replace(/;\s*$/, '')
    if (expr.length > 0) {
      try {
        return {
          script: new Script(`(async () => (\n${expr}\n))()`, { filename }),
          expression: true,
        }
      } catch {
        // Not a single expression: compile as a statement body below (its SyntaxError is the real one).
      }
    }
  }
  return { script: new Script(`(async () => {\n${source}\n})()`, { filename }), expression: false }
}

function readString(rec: unknown, key: string): string | undefined {
  try {
    const val = rec !== null && typeof rec === 'object' ? Reflect.get(rec, key) : undefined
    return typeof val === 'string' ? val : undefined
  } catch {
    return undefined
  }
}

/** 1-based script line of `err` inside `filename` (compile or runtime frame), offset-adjusted for the wrapper. */
export function scriptLineOf(err: unknown, filename: string): number | undefined {
  const stack = readString(err, 'stack')
  if (!stack) return undefined
  for (const line of stack.split('\n')) {
    const at = line.indexOf(`${filename}:`)
    if (at === -1) continue
    const digits = /^(\d+)/.exec(line.substring(at + filename.length + 1))
    if (!digits) continue
    const scriptLine = Number(digits[1]) - PROVE_SCRIPT_LINE_OFFSET
    return scriptLine >= 1 ? scriptLine : undefined
  }
  return undefined
}

/**
 * Structured diagnostics for a compile / runtime / host-raised error. `errorClass` and `reasonCode` are supplied by
 * the host's own classification (typed host errors), never inferred from message text.
 */
export function describeProveScriptError(
  err: unknown,
  filename: string,
  errorClass: ProofScriptErrorClass,
  reasonCode?: string,
): ProveScriptErrorInfo {
  const name = readString(err, 'name') ?? (err === null ? 'null' : typeof err)
  const message = readString(err, 'message') ?? formatProveValue(err)
  const line = scriptLineOf(err, filename)
  return {
    name,
    message: clipUtf8(message, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes).text,
    ...(line !== undefined ? { line } : {}),
    errorClass,
    ...(reasonCode !== undefined ? { reasonCode } : {}),
  }
}

/** Verdict-hint suffix naming the failing script line (`at script line N`). */
export function lineSuffixOf(err: unknown, filename: string): string {
  const line = scriptLineOf(err, filename)
  return line === undefined ? '' : ` (at script line ${line})`
}

/**
 * Host-realm JSON projection of a script return value, bounded by `returnValueBytes`. An oversized value comes
 * back as its clipped JSON text (marked) instead of a structure, so no VM-realm object ever leaves the round.
 */
export function projectExploreValue(value: unknown, onClipped?: () => void): unknown {
  if (value === undefined) return undefined
  const text = typeof value === 'string' ? JSON.stringify(value) : formatProveValue(value)
  const clipped = clipUtf8(text, PROVE_SCRIPT_IO_BUDGETS.returnValueBytes)
  if (clipped.clippedBytes > 0) {
    onClipped?.()
    return `${clipped.text}… [+${clipped.clippedBytes} bytes]`
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    return text
  }
}

/** Bounded explore summary of one recorded exchange; the preview passes through the host's mint scrub only. */
export function summarizeExploreExchange(
  ex: {
    readonly exchangeId: string
    readonly actorPersona: string
    readonly method: string
    readonly pathAndQuery: string
    readonly status: number
    readonly responseBody: string
    readonly requestBody: string | undefined
  },
  scrub: (text: string) => string,
  onClipped?: () => void,
): ProveExploreExchange {
  const preview = clipUtf8(scrub(ex.responseBody), PROVE_SCRIPT_IO_BUDGETS.previewBytes)
  if (preview.clippedBytes > 0) onClipped?.()
  return {
    exchangeId: ex.exchangeId,
    persona: ex.actorPersona,
    method: ex.method,
    path: ex.pathAndQuery,
    status: ex.status,
    bytes: Buffer.byteLength(ex.responseBody, 'utf8'),
    preview:
      preview.clippedBytes > 0 ? `${preview.text}… [+${preview.clippedBytes} bytes]` : preview.text,
    ...(ex.requestBody !== undefined ? { requestBody: bodyDigestOf(ex.requestBody) } : {}),
  }
}
