/**
 * `coding-swarm-accelerated` area-worker tool surface.
 *
 * - The offered tool list is run-constant (byte-identical for every area worker, so all workers share one KV-cache
 *   prefix) and derived from the ports the host actually bound: no tool is offered that could only answer
 *   "unavailable".
 * - Arguments are validated strictly against the SAME JSON schema the model was shown (one authoritative contract):
 *   malformed JSON, a missing required field, a wrong type, an unknown key, or a persona outside the run's persona
 *   set returns a structured `invalid_args` result (counted) and the call never executes — nothing is defaulted.
 * - Every verdict comes from `rt.kernel` (`runProofScript` / `prove`). A confirmation scores only with a host-minted
 *   `receiptId` (receipt-less confirmations fail closed) and each receipt scores once run-wide; every rejection keeps
 *   its exact `failedStage` / `reasonCode` / `hint` for the model and the overflow checkpoint brief.
 */
import { readFile } from 'node:fs/promises'
import { isAbsolute, relative, resolve } from 'node:path'
import type {
  KovoScanRuntime,
  ProofScriptInput,
  RuntimeHttpRequest,
} from '../../core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { SwarmFloorLedger } from '../../engine/coding-swarm/swarm-floor.ts'
import type { AreaFamily, SeederRuntime } from './surface-seeder.ts'

/** Structural extension of `KovoScanRuntime` satisfied by the hosted runtime without importing `app/`. */
export interface AcceleratedWorkerRuntime extends SeederRuntime {
  readonly runId?: string
  readonly repo:
    | (NonNullable<KovoScanRuntime['repo']> & {
        listFiles?(prefix?: string): Promise<readonly string[]>
      })
    | null
}

export interface AreaToolDef<N extends string = string> {
  readonly type: 'function'
  readonly function: {
    readonly name: N
    readonly description: string
    readonly parameters: JsonSchema
  }
}

export interface AreaToolCall {
  readonly id: string
  readonly type: 'function'
  readonly function: { readonly name: string; readonly arguments: string }
}

/** The JSON-schema subset the tool contracts use (and the validator enforces). */
interface JsonSchema {
  readonly type: 'object' | 'string' | 'integer' | 'boolean' | 'array'
  readonly description?: string
  readonly minLength?: number
  readonly minimum?: number
  readonly minItems?: number
  readonly enum?: readonly string[]
  readonly items?: JsonSchema
  readonly properties?: Readonly<Record<string, JsonSchema>>
  readonly required?: readonly string[]
  readonly additionalProperties?: false | JsonSchema
}

/** Run ledger shared by the deterministic floor and every area worker (agentic adds to the floor). */
export interface AcceleratedRunLedger extends SwarmFloorLedger {
  /** Completed LLM turns across all workers. */
  turns: number
  /** Canonical `receiptId` of every scored kernel confirmation, floor pre-seeded (one evidence set scores once run-wide,
   *  whatever oracle alias proved it). */
  readonly receipts: Set<string>
}

export interface ConfirmedVerdict {
  readonly oracle: string
  readonly receiptId: string
  readonly opId: string | null
  readonly pathTemplate: string | null
}

export interface RejectedAttempt {
  readonly tool: 'run_proof_script' | 'prove_kernel'
  readonly oracle: string
  readonly opId: string | null
  readonly round: number | null
  readonly failedStage: string | null
  readonly reasonCode: string
  readonly hint: string | null
}

export interface AreaToolContext {
  readonly rt: AcceleratedWorkerRuntime
  readonly area: AreaFamily
  readonly target: string
  readonly tools: readonly AreaToolDef[]
  readonly ledger: AcceleratedRunLedger
  /** This worker's private scratch dir (spilled outputs + checkpoints), readable via `read_scratch_slice`. */
  readonly scratchDir: string
  readonly signal: AbortSignal
  readonly confirmed: ConfirmedVerdict[]
  readonly rejected: RejectedAttempt[]
  readonly counter: (name: string, delta?: number) => void
}

/** Why the run's shared stop signal fired: operator budgets and the normal run end are graceful; a worker failure is not. */
/**
 * Engine stop reasons. `worker_degraded`: the run ended with every worker settled but at least one retired by an
 * isolated upstream LLM outage, so the attested stop never reads like a clean `run_end`.
 */
export type AcceleratedStopReason =
  | 'usd_budget'
  | 'turn_budget'
  | 'run_end'
  | 'worker_degraded'
  | 'worker_failed'

/** Typed abort reason for the run's shared `AbortController`, so in-flight work can tell a graceful stop from a hard one. */
export class AcceleratedRunStop extends Error {
  readonly reason: AcceleratedStopReason
  readonly graceful: boolean
  constructor(engineId: string, reason: AcceleratedStopReason) {
    super(`${engineId} stopped: ${reason}`)
    this.name = 'AcceleratedRunStop'
    this.reason = reason
    this.graceful = reason !== 'worker_failed'
  }
}

/** `true` only when `signal` was aborted by a graceful {@link AcceleratedRunStop} (budget / turn budget / run end). */
export const isGracefulStop = (signal: AbortSignal): boolean =>
  signal.aborted && signal.reason instanceof AcceleratedRunStop && signal.reason.graceful

const str = (description: string): JsonSchema => ({ type: 'string', minLength: 1, description })
const optStr = (description: string): JsonSchema => ({ type: 'string', description })
const line = (description: string): JsonSchema => ({ type: 'integer', minimum: 1, description })
const obj = (
  properties: Readonly<Record<string, JsonSchema>>,
  required: readonly string[],
): JsonSchema => ({ type: 'object', properties, required, additionalProperties: false })
const tool = <N extends string>(
  name: N,
  description: string,
  parameters: JsonSchema,
): AreaToolDef<N> => ({ type: 'function', function: { name, description, parameters } })

const persona = str('Configured persona id.')
const url = str('Absolute in-scope URL, or a path resolved against the target.')

/**
 * The static area-worker tool table (single authoritative contract). `areaWorkerTools` offers the subset whose host
 * port is bound and narrows every `persona` field to the run's persona enum; `dispatch` handles every entry.
 */
export const CODING_SWARM_ACCELERATED_TOOLS = Object.freeze([
  tool(
    'http_request',
    'Send one request through the host broker as a configured persona (the broker injects persona auth). ' +
      'Result: one JSON line {status, headers}, then the raw body. The x-kovo-exchange-id response header is ' +
      'the evidence ref prove_kernel accepts.',
    obj(
      {
        persona,
        method: str('HTTP method.'),
        url,
        headers: {
          type: 'object',
          additionalProperties: { type: 'string' },
          description: 'Extra non-credential headers.',
        },
        body: optStr('Serialized request body.'),
        skipOrigin: {
          type: 'boolean',
          description: 'Suppress same-origin Origin injection on cookie-authed non-GET calls.',
        },
      },
      ['persona', 'method', 'url'],
    ),
  ),
  tool(
    'prove_kernel',
    'Submit exchange-id evidence to the confirmation kernel; only its verdict counts.',
    obj(
      {
        oracle: str('Kernel oracle id from the catalog.'),
        hypothesis: str('Concise contract-verification hypothesis.'),
        opId: optStr('Operation id under verification.'),
        evidenceRefs: {
          type: 'array',
          minItems: 1,
          items: str('x-kovo-exchange-id value.'),
          description: 'Exchange ids of the control and variant requests.',
        },
      },
      ['oracle', 'hypothesis', 'evidenceRefs'],
    ),
  ),
  tool(
    'browser_navigate',
    'Load a page in the host browser as a configured persona; returns status and title.',
    obj({ persona, url }, ['persona', 'url']),
  ),
  tool(
    'read_scratch_slice',
    'Read a 1-based inclusive line range of a file in your scratch dir (spilled outputs, packet.json, checkpoints).',
    obj(
      {
        relPath: str('Path relative to your scratch dir (e.g. outputs/turn-3.txt).'),
        startLine: line('First line (1-based).'),
        endLine: line('Last line (inclusive).'),
      },
      ['relPath', 'startLine', 'endLine'],
    ),
  ),
  tool(
    'run_proof_script',
    'Run an isolated 2-round verification script settled by the host confirmation kernel. A rejection returns ' +
      'the exact failedStage, reasonCode, and hint: repair the proof on the next turn.',
    obj(
      {
        oracle: str('Kernel oracle id from the catalog.'),
        script: str('Verification script body.'),
        hypothesis: optStr('Concise contract-verification hypothesis.'),
        opId: optStr('Operation id under verification.'),
        targetPath: optStr('Target path or route template.'),
        mode: optStr('Oracle-specific verification mode.'),
        timeoutMs: { type: 'integer', minimum: 1, description: 'Per-round timeout in ms.' },
        args: { type: 'object', description: 'Read-only structured arguments (kovo.args).' },
      },
      ['oracle', 'script'],
    ),
  ),
  tool(
    'read_repo_slice',
    'Read a 1-based inclusive line range of a source file (white-box).',
    obj(
      {
        relPath: str('Repository-relative file path.'),
        startLine: line('First line (1-based).'),
        endLine: line('Last line (inclusive).'),
      },
      ['relPath', 'startLine', 'endLine'],
    ),
  ),
  tool(
    'list_repo_files',
    'List source files under an optional repository-relative prefix (white-box).',
    obj({ prefix: optStr('Directory prefix.') }, []),
  ),
  tool(
    'sandbox_bash',
    'Run a command in the isolated workspace sandbox.',
    obj(
      {
        command: str('Shell command.'),
        cwd: optStr('Working directory inside the sandbox.'),
        timeoutMs: { type: 'integer', minimum: 1, description: 'Execution timeout in ms.' },
      },
      ['command'],
    ),
  ),
] as const)

export type AreaToolName = (typeof CODING_SWARM_ACCELERATED_TOOLS)[number]['function']['name']

const isAreaToolName = (name: string): name is AreaToolName =>
  CODING_SWARM_ACCELERATED_TOOLS.some(t => t.function.name === name)

/** Whether the host bound the port a tool needs (no tool is offered that could only answer "unavailable"). */
function portBound(name: AreaToolName, rt: AcceleratedWorkerRuntime): boolean {
  switch (name) {
    case 'run_proof_script':
      return typeof rt.kernel.runProofScript === 'function'
    case 'read_repo_slice':
      return rt.repo !== null
    case 'list_repo_files':
      return typeof rt.repo?.listFiles === 'function'
    case 'sandbox_bash':
      return Boolean(rt.sandbox)
    case 'http_request':
    case 'prove_kernel':
    case 'browser_navigate':
    case 'read_scratch_slice':
      return true
  }
}

/** Narrow every top-level `persona` field to the run's persona enum (unchanged when the run has no personas). */
function withPersonaEnum(def: AreaToolDef, personaIds: readonly string[]): AreaToolDef {
  const props = def.function.parameters.properties
  if (personaIds.length === 0 || !props || !Object.hasOwn(props, 'persona')) return def
  const narrowed: JsonSchema = { ...props.persona, enum: personaIds }
  return {
    type: 'function',
    function: {
      ...def.function,
      parameters: { ...def.function.parameters, properties: { ...props, persona: narrowed } },
    },
  }
}

/** Run-constant tool list, derived from the bound ports (identical for every worker of the run). */
export function areaWorkerTools(
  rt: AcceleratedWorkerRuntime,
  personaIds: readonly string[],
): readonly AreaToolDef[] {
  return Object.freeze(
    CODING_SWARM_ACCELERATED_TOOLS.filter(t => portBound(t.function.name, rt)).map(t =>
      withPersonaEnum(t, personaIds),
    ),
  )
}

// ---- Strict argument validation against the offered schema ----

interface InvalidArg {
  readonly field: string
  readonly expected: string
}

function violation(schema: JsonSchema, v: unknown, field: string): InvalidArg | null {
  const fail = (expected: string): InvalidArg => ({ field, expected })
  switch (schema.type) {
    case 'string':
      if (typeof v !== 'string') return fail('string')
      if (schema.minLength !== undefined && v.trim().length < schema.minLength)
        return fail('non-empty string')
      if (schema.enum && !schema.enum.includes(v)) return fail(`one of ${schema.enum.join(', ')}`)
      return null
    case 'integer':
      if (typeof v !== 'number' || !Number.isInteger(v)) return fail('integer')
      return schema.minimum !== undefined && v < schema.minimum
        ? fail(`integer >= ${schema.minimum}`)
        : null
    case 'boolean':
      return typeof v === 'boolean' ? null : fail('boolean')
    case 'array': {
      if (!Array.isArray(v)) return fail('array')
      if (schema.minItems !== undefined && v.length < schema.minItems)
        return fail(`array with >= ${schema.minItems} item(s)`)
      for (const [i, item] of v.entries()) {
        const bad = schema.items ? violation(schema.items, item, `${field}[${i}]`) : null
        if (bad) return bad
      }
      return null
    }
    case 'object': {
      if (typeof v !== 'object' || v === null || Array.isArray(v)) return fail('JSON object')
      const rec = v as Record<string, unknown>
      const props = schema.properties ?? {}
      for (const key of schema.required ?? []) {
        if (rec[key] === undefined)
          return { field: field ? `${field}.${key}` : key, expected: 'required' }
      }
      for (const [key, val] of Object.entries(rec)) {
        const sub = `${field ? `${field}.` : ''}${key}`
        const propSchema: JsonSchema | false | undefined = Object.hasOwn(props, key)
          ? props[key]
          : schema.additionalProperties
        if (propSchema === false) return { field: sub, expected: 'no such field' }
        const bad = propSchema ? violation(propSchema, val, sub) : null
        if (bad) return bad
      }
      return null
    }
  }
}

/** Parse + validate one tool call against its offered schema; `null` args = the call must not execute. */
function parseArgs(
  def: AreaToolDef,
  raw: string,
): { args: Record<string, unknown> } | { invalid: InvalidArg } {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return { invalid: { field: '(arguments)', expected: 'JSON object' } }
  }
  const bad = violation(def.function.parameters, parsed, '')
  return bad ? { invalid: bad } : { args: parsed as Record<string, unknown> }
}

// ---- Execution ----

const json = (v: unknown): string => JSON.stringify(v)

function scoreVerdict(
  ctx: AreaToolContext,
  tool: RejectedAttempt['tool'],
  v: {
    readonly confirmed: boolean
    readonly oracle: string
    readonly receiptId?: string
    readonly reasonCode?: string
    readonly failedStage?: string
    readonly hint?: string
    readonly round?: number
    readonly pathTemplate?: string
  },
  opId: string | null,
): { readonly scored: boolean } {
  const reject = (reasonCode: string, failedStage: string | null) => {
    ctx.rejected.push({
      tool,
      oracle: v.oracle,
      opId,
      round: v.round ?? null,
      failedStage,
      reasonCode,
      hint: v.hint ?? null,
    })
    ctx.counter(`proof.rejected.${failedStage ?? 'unstaged'}.${reasonCode}`)
    return { scored: false }
  }
  if (!v.confirmed) return reject(v.reasonCode ?? 'unspecified', v.failedStage ?? null)
  // A confirmation without a host receipt id cannot be audited: fail closed (count, never score).
  if (!v.receiptId) return reject('confirmed_without_receipt', 'receipt')
  if (ctx.ledger.receipts.has(v.receiptId)) {
    ctx.counter('proof.duplicate_receipt')
    return { scored: false }
  }
  ctx.ledger.receipts.add(v.receiptId)
  ctx.ledger.confirmedByOracle[v.oracle] = (ctx.ledger.confirmedByOracle[v.oracle] ?? 0) + 1
  ctx.confirmed.push({
    oracle: v.oracle,
    receiptId: v.receiptId,
    opId,
    pathTemplate: v.pathTemplate ?? null,
  })
  ctx.counter(`proof.confirmed.${v.oracle}`)
  return { scored: true }
}

/** 1-based inclusive line slice; `endLine < startLine` is an argument error, not a clamp. */
const sliceLines = (text: string, start: number, end: number): string =>
  text
    .split('\n')
    .slice(start - 1, end)
    .join('\n')

/** A schema-validated optional field, copied only when the model supplied it (never defaulted). */
const supplied = <K extends string, T>(
  a: Record<string, unknown>,
  key: K,
  type: string,
): { [P in K]?: T } => (typeof a[key] === type ? ({ [key]: a[key] } as { [P in K]?: T }) : {})

async function dispatch(
  name: AreaToolName,
  a: Record<string, unknown>,
  ctx: AreaToolContext,
): Promise<string | InvalidArg> {
  const { rt, target, ledger } = ctx
  switch (name) {
    case 'http_request': {
      const rawUrl = String(a.url)
      if (!URL.canParse(rawUrl, target)) return { field: 'url', expected: 'URL or path' }
      const url = new URL(rawUrl, target)
      const method = String(a.method).toUpperCase()
      const req: RuntimeHttpRequest = {
        method,
        url: url.href,
        ...supplied<'headers', Record<string, string>>(a, 'headers', 'object'),
        ...supplied<'body', string>(a, 'body', 'string'),
        ...supplied<'skipOrigin', boolean>(a, 'skipOrigin', 'boolean'),
      }
      const res = await rt.broker.send(String(a.persona), req)
      ledger.sends += 1
      if (res.status >= 200 && res.status < 300) {
        ledger.sends2xx += 1
        ledger.ok2xxOps.add(`${method} ${normalizeRouteTemplate(url.pathname)}`)
      }
      // Status + headers as one JSON line, then the raw body: spilled bodies stay line-addressable.
      return `${json({ status: res.status, headers: res.headers })}\n${res.body}`
    }
    case 'run_proof_script': {
      const runProofScript = rt.kernel.runProofScript!
      const input: ProofScriptInput = {
        oracle: String(a.oracle),
        script: String(a.script),
        ...supplied<'hypothesis', string>(a, 'hypothesis', 'string'),
        ...supplied<'opId', string>(a, 'opId', 'string'),
        ...supplied<'targetPath', string>(a, 'targetPath', 'string'),
        ...supplied<'mode', string>(a, 'mode', 'string'),
        ...supplied<'timeoutMs', number>(a, 'timeoutMs', 'number'),
        ...supplied<'args', Readonly<Record<string, unknown>>>(a, 'args', 'object'),
      }
      const outcome = await runProofScript(input)
      return json({ ...outcome, ...scoreVerdict(ctx, name, outcome, input.opId ?? null) })
    }
    case 'prove_kernel': {
      const opId = typeof a.opId === 'string' ? a.opId : null
      const verdict = await rt.kernel.prove({
        oracle: String(a.oracle),
        hypothesis: String(a.hypothesis),
        ...(opId ? { opId } : {}),
        evidenceRefs: a.evidenceRefs as string[],
      })
      return json({ ...verdict, ...scoreVerdict(ctx, name, verdict, opId) })
    }
    case 'browser_navigate': {
      if (!URL.canParse(String(a.url), target)) return { field: 'url', expected: 'URL or path' }
      return json(await rt.browser.navigate(String(a.persona), new URL(String(a.url), target).href))
    }
    case 'read_scratch_slice':
    case 'read_repo_slice': {
      const [start, end] = [a.startLine as number, a.endLine as number]
      if (end < start) return { field: 'endLine', expected: `integer >= startLine (${start})` }
      const relPath = String(a.relPath)
      if (name === 'read_repo_slice') {
        return json({
          relPath,
          startLine: start,
          endLine: end,
          content: await rt.repo!.readSlice(relPath, start, end),
        })
      }
      const root = resolve(ctx.scratchDir)
      const abs = resolve(root, relPath)
      const rel = relative(root, abs)
      if (rel.startsWith('..') || isAbsolute(rel))
        return { field: 'relPath', expected: 'path inside your scratch dir' }
      return json({
        relPath,
        startLine: start,
        endLine: end,
        content: sliceLines(await readFile(abs, 'utf8'), start, end),
      })
    }
    case 'list_repo_files':
      return json({ files: await rt.repo!.listFiles!(a.prefix as string | undefined) })
    case 'sandbox_bash':
      return json(
        await rt.sandbox!.execBash({
          command: String(a.command),
          ...supplied<'cwd', string>(a, 'cwd', 'string'),
          ...supplied<'timeoutMs', number>(a, 'timeoutMs', 'number'),
        }),
      )
  }
}

/**
 * Structured, counted tool failure returned to the model instead of crashing the worker (a guessed missing repo or
 * scratch path, a transient broker / kernel / browser / sandbox error). `code` is the Node errno code (`ENOENT`, ...)
 * or the error name, so the model can tell "no such file" from a transient fault and repair the call.
 */
function toolError(ctx: AreaToolContext, tool: AreaToolName, err: unknown): string {
  const errno = (err as { code?: unknown } | null)?.code
  const code = typeof errno === 'string' ? errno : err instanceof Error ? err.name : typeof err
  ctx.counter(`tool.error.${tool}`)
  ctx.counter(`tool.error_code.${code}`)
  const message = err instanceof Error ? err.message : String(err)
  return json({ ok: false, error: 'tool_error', tool, code, message })
}

/**
 * Execute one model tool call. Unknown tools and invalid arguments return structured errors (counted) without
 * executing; a port failure returns a structured `tool_error` (counted). After a graceful budget/turn stop the
 * in-flight failure is still a structured result (the worker then exits cleanly); only a hard abort rethrows.
 */
export async function executeAreaTool(call: AreaToolCall, ctx: AreaToolContext): Promise<string> {
  const name = call.function.name
  const def = ctx.tools.find(t => t.function.name === name)
  if (!def || !isAreaToolName(name)) {
    ctx.counter('tool.unknown')
    const offered = ctx.tools.map(t => t.function.name)
    return json({ ok: false, error: 'unknown_tool', tool: name, offered })
  }
  const parsed = parseArgs(def, call.function.arguments)
  const invalid = (bad: InvalidArg) => {
    ctx.counter(`tool.invalid_args.${name}`)
    return json({ ok: false, error: 'invalid_args', tool: name, ...bad })
  }
  if ('invalid' in parsed) return invalid(parsed.invalid)
  ctx.counter(`tool.${name}`)
  try {
    const out = await dispatch(name, parsed.args, ctx)
    return typeof out === 'string' ? out : invalid(out)
  } catch (err) {
    if (ctx.signal.aborted && !isGracefulStop(ctx.signal)) throw err
    if (ctx.signal.aborted) ctx.counter('tool.error_after_graceful_stop')
    return toolError(ctx, name, err)
  }
}
