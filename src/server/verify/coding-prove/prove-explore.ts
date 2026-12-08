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
 *   - `runExploreRound`: drives one explore round (`kovo.round === 0`) the host opened with an isolated,
 *     unverifiable mint oracle and zero custody stamps; per-hop route-family leases are taken by the host's
 *     dispatcher, so concurrent explore reads never serialize behind an origin-wide lease.
 */
import { type Context, Script } from 'node:vm'
import type {
  ExploreScriptErrorInfo,
  ExploreScriptExchange,
  ExploreScriptInput,
  ExploreScriptOutcome,
  ProofScriptErrorClass,
} from '../../core/ports/kovo-scan-runtime.ts'
import { formatProveValue } from './prove-console.ts'
import { bodyDigestOf } from './prove-http-body.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import {
  closeAndDrainScope,
  isProveTimeoutError,
  runDeferredCleanups,
  runRoundScriptWithTimeout,
} from './prove-round-lifecycle.ts'
import { ProveSandboxApiMisuseError, type ProveScriptNote } from './prove-sandbox-api.ts'
import type { VmRejectionScope } from './vm-rejection-scope.ts'

/** Wrapper lines that precede the script's first line (`(async () => {` / `(async () => (`). */
export const PROVE_SCRIPT_LINE_OFFSET = 1

/** Explore-mode shapes are the runtime port's (`kernel.runExploreScript`); local aliases keep host call sites short. */
export type ProveExploreInput = ExploreScriptInput
export type ProveExploreExchange = ExploreScriptExchange
export type ProveScriptErrorInfo = ExploreScriptErrorInfo
export type ProveExploreOutcome = ExploreScriptOutcome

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

/** An explore round the host opened (`openRoundSandbox(0, ...)`): VM realm, rejection scope and round state. */
export interface OpenedExploreRound {
  readonly vmContext: Context
  readonly scope: VmRejectionScope
  readonly roundAbort: AbortController
  readonly deferred: Array<() => unknown>
  readonly notes: ReadonlyMap<string, ProveScriptNote>
  readonly exchanges: readonly Parameters<typeof summarizeExploreExchange>[0][]
  consoleSnapshot(): readonly string[]
  scrub(text: string): string
}

export interface ExploreRoundDeps {
  readonly timeoutMs: number
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
  /** Structured reason of a typed host error (`undefined` for plain script errors). */
  readonly reasonCodeOf: (err: unknown) => string | undefined
  /** `http_error` for host transport errors, else `script_error`. */
  readonly errorClassOf: (err: unknown) => ProofScriptErrorClass
}

const INVALID_EXPLORE_SCRIPT: ProveExploreOutcome = Object.freeze<ProveExploreOutcome>({
  ok: false,
  exitCode: 1,
  consoleLines: [],
  notes: [],
  exchanges: [],
  error: {
    name: 'TypeError',
    message: 'script must be a non-empty string of JS (or a 1-line expression) using kovo.*',
    errorClass: 'script_error',
    reasonCode: 'invalid_args',
  },
})

/**
 * Run ONE explore round to completion: compile (1-line expression allowed), execute under the round timeout,
 * always run `kovo.defer` cleanups and drain the realm, then project console / notes / exchanges / return value.
 * Never settles: no confirmation kernel, no `FindingSink`, no custody.
 */
export async function runExploreRound(
  input: ProveExploreInput,
  open: () => OpenedExploreRound,
  deps: ExploreRoundDeps,
): Promise<ProveExploreOutcome> {
  const { timeoutMs, onCounter } = deps
  onCounter?.('coding_prove.explore.calls')
  if (typeof input?.script !== 'string' || input.script.trim().length === 0) {
    return INVALID_EXPLORE_SCRIPT
  }
  const round = open()
  const filename = 'kovo-explore.js'
  let returned: unknown
  let error: ProveScriptErrorInfo | undefined
  try {
    const { script } = compileProveScript(input.script, filename, true)
    await runRoundScriptWithTimeout({
      round: 1,
      timeoutMs,
      start: () =>
        Promise.resolve(script.runInContext(round.vmContext, { timeout: timeoutMs })).then(v => {
          returned = v
        }),
      scope: round.scope,
      abort: round.roundAbort,
      onCounter,
    })
    const floating = round.scope.unhandled()
    if (floating) {
      const code = deps.reasonCodeOf(floating.reason) ?? 'unhandled_script_rejection'
      error = describeProveScriptError(floating.reason, filename, 'script_error', code)
    }
  } catch (err) {
    error = isProveTimeoutError(err)
      ? describeProveScriptError(err, filename, 'sandbox_timeout', 'sandbox_timeout')
      : describeProveScriptError(err, filename, deps.errorClassOf(err), deps.reasonCodeOf(err))
  } finally {
    round.roundAbort.abort(new Error('explore script phase ended'))
    await runDeferredCleanups(round.deferred, timeoutMs, onCounter)
    await closeAndDrainScope(round.scope, timeoutMs, onCounter)
  }
  const clipped = (what: string) => () => onCounter?.(`coding_prove.explore_${what}_clipped`)
  onCounter?.(
    error
      ? `coding_prove.explore.failed.${error.reasonCode ?? error.errorClass}`
      : 'coding_prove.explore.ok',
  )
  const value = error ? undefined : projectExploreValue(returned, clipped('return_value'))
  return {
    ok: error === undefined,
    exitCode: error === undefined ? 0 : 1,
    ...(value !== undefined ? { returnValue: value } : {}),
    consoleLines: round.consoleSnapshot(),
    notes: [...round.notes.values()].map(n => ({ ...n })),
    exchanges: round.exchanges.map(ex =>
      summarizeExploreExchange(ex, t => round.scrub(t), clipped('preview')),
    ),
    ...(error ? { error } : {}),
  }
}

const KOVO_HTTP_SUGAR_USAGE =
  "kovo.http(persona, 'METHOD /path' | url, { json?, body?, headers?, role?, followRedirects? })"

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/**
 * `kovo.http` call-shape sugar shared by proof and explore rounds, resolved BEFORE the strict sandbox normalizer:
 * a `'METHOD /path'` url string and an optional 3rd options argument fold into one request object. Returns the
 * normalizer's `(first, second)` pair plus the caller's `followRedirects` request (the host decides if it is allowed).
 */
export function foldKovoHttpArgs(
  first: unknown,
  second: unknown,
  third: unknown,
): { readonly first: unknown; readonly second: unknown; readonly followRedirects: boolean } {
  if (third !== undefined && (typeof second !== 'string' || !isPlainRecord(third))) {
    throw new ProveSandboxApiMisuseError(
      'kovo.http: a 3rd options argument needs (persona, url string, options object)',
      KOVO_HTTP_SUGAR_USAGE,
    )
  }
  let req = second
  if (typeof second === 'string') {
    const verb = /^([A-Za-z]+)\s+(\S.*)$/.exec(second.trim())
    const url = verb ? verb[2]! : second
    const method = verb ? verb[1]!.toUpperCase() : undefined
    if (verb || third !== undefined) {
      req = { ...(isPlainRecord(third) ? third : {}), url, ...(method ? { method } : {}) }
    }
  }
  const reqObj = isPlainRecord(req) ? req : isPlainRecord(first) ? first : undefined
  return { first, second: req, followRedirects: reqObj?.['followRedirects'] === true }
}

/** `kovo.get/post/put/patch/delete(persona, url, options?)` over the round's `kovo.http`. */
export function kovoHttpVerbs(
  http: (first: unknown, second?: unknown, third?: unknown) => Promise<unknown>,
): Readonly<
  Record<'get' | 'post' | 'put' | 'patch' | 'delete', (...a: unknown[]) => Promise<unknown>>
> {
  const verb = (method: string) => (persona: unknown, url: unknown, opts?: unknown) =>
    http(persona, url, { ...(isPlainRecord(opts) ? opts : {}), method })
  return {
    get: verb('GET'),
    post: verb('POST'),
    put: verb('PUT'),
    patch: verb('PATCH'),
    delete: verb('DELETE'),
  }
}

/** Read-only, secret-free scope metadata exposed as `kovo.origin` / `kovo.origins` / `kovo.personas`. */
export function sandboxScopeMetadataOf(
  origin: string,
  origins: Iterable<string>,
  personas: Iterable<{
    readonly id: string
    readonly tenant: string | null
    readonly role: string | null
    readonly authenticated: boolean
  }>,
) {
  return {
    origin,
    origins: Object.freeze([...origins]),
    personas: Object.freeze(
      [...personas].map(p =>
        Object.freeze({ id: p.id, tenant: p.tenant, role: p.role, authenticated: p.authenticated }),
      ),
    ),
  }
}
