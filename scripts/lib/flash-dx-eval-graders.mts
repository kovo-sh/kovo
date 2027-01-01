/**
 * flash-dx-eval output-shape detection + deterministic graders (`scripts/flash-dx-eval.mts`): truncation / unclosed
 * fence / empty replies fail closed BEFORE grading; `ts-typecheck` runs the host's real proof-script preflight and a
 * `--strict` tsc pass against the run's `kovo.d.ts` (`renderKovoSdkDts()`).
 */
import { UNBOUND_PERSONAS } from '../../src/server/verify/coding-prove/sdk-persona-ids.ts'
import ts from 'typescript-v6'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { compileProveScript } from '../../src/server/verify/coding-prove/prove-explore.ts'
import { isRoutableOracle } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { resolveOracleRoute } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  lintProofScriptBeforeRun,
  type ProvePreflightOracles,
} from '../../src/server/verify/coding-prove/prove-script-preflight.ts'
import { checkProofTypeScript } from '../../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../../src/server/verify/coding-prove/prove-type-surface.ts'
import {
  type CheckSpec,
  type CustomGrader,
  type GraderFailure,
  type GraderInput,
  isRecord,
  type ReplyFormat,
  type ReplyToolCall,
} from './flash-dx-eval-spec.mts'
import { readToolCalls } from './flash-dx-eval-tool-calls.mts'

/** Every channel one completion answered on. */
export interface ReplyChannels {
  /** The visible answer (`message.content`). */
  readonly text: string
  readonly finishReason: string | null
  /** The hidden reasoning the provider returned beside the answer (`''`: none). */
  readonly reasoning: string
  readonly toolCalls: readonly { readonly name: string; readonly arguments: string }[]
}

export type OutputShape =
  | { readonly kind: 'ok'; readonly code: string }
  /** A `tool_calls` turn: `code` is the first script it has the host prove (`''`: none). */
  | {
      readonly kind: 'tool_calls'
      readonly code: string
      readonly toolCalls: readonly ReplyToolCall[]
    }
  /** A finished `json_object` reply whose visible channel is empty: `code` closes its hidden reasoning. */
  | { readonly kind: 'recovered_from_reasoning'; readonly code: string }
  | { readonly kind: 'malformed'; readonly failureClass: string; readonly detail: string }

const CODE_LANGS = new Set(['', 'ts', 'typescript', 'js', 'javascript', 'mts', 'mjs', 'tsx', 'jsx'])

/** Fenced blocks of `text`; `unclosed` when a fence is still open at the end (a cut-off or malformed reply). */
export function fencedBlocks(text: string): {
  blocks: { lang: string; body: string }[]
  unclosed: boolean
} {
  const blocks: { lang: string; body: string }[] = []
  let open: { marker: string; lang: string; lines: string[] } | null = null
  for (const line of text.split(/\r?\n/)) {
    if (open === null) {
      const m = /^\s*(`{3,}|~{3,})\s*([\w+-]*)/.exec(line)
      if (m) open = { marker: m[1]!, lang: m[2]!.toLowerCase(), lines: [] }
    } else if (line.trim().startsWith(open.marker) && line.trim().replace(/^[`~]+/, '') === '') {
      blocks.push({ lang: open.lang, body: open.lines.join('\n') })
      open = null
    } else open.lines.push(line)
  }
  return { blocks, unclosed: open !== null }
}

/** A `kovo-run --prove` heredoc opener: `<<'EOF'`, `<<"EOF"`, `<<EOF` or `<<-EOF` (group 2 = the delimiter). */
const PROVE_HEREDOC = /\bkovo-run\b.*\s--prove\b.*<<-?\s*(['"]?)([\w.-]+)\1/

/**
 * The `kovo-run --prove` heredoc bodies of one shell command. A heredoc whose delimiter line never comes is cut off
 * (`unterminated`), never graded as a partial script.
 */
export function proveHeredocsOf(command: string): { scripts: string[]; unterminated: boolean } {
  const scripts: string[] = []
  const lines = command.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const open = PROVE_HEREDOC.exec(lines[i]!)
    if (!open) continue
    const close = lines.findIndex((l, j) => j > i && l.trim() === open[2])
    if (close < 0) return { scripts, unterminated: true }
    scripts.push(lines.slice(i + 1, close).join('\n'))
    i = close
  }
  return { scripts, unterminated: false }
}

/** DSML tool-call markup (`<｜DSML｜invoke name="bash">` ... `</｜DSML｜invoke>`) a DeepSeek reply may carry raw. */
const DSML_BASH_INVOKE =
  /<[｜|]DSML[｜|]\s*invoke\s+name\s*=\s*"bash"\s*>([\s\S]*?)(?:<\/[｜|]DSML[｜|]\s*invoke\s*>|$)/g
const DSML_PARAMETER =
  /<[｜|]DSML[｜|]\s*parameter\b[^>]*>([\s\S]*?)(?:<\/[｜|]DSML[｜|]\s*parameter\s*>|$)/g

/** The parameter bodies (the shell commands) of every raw DSML `bash` invoke in `text`. */
export function dsmlBashCommandsOf(text: string): string[] {
  return [...text.matchAll(DSML_BASH_INVOKE)].flatMap(invoke =>
    [...invoke[1]!.matchAll(DSML_PARAMETER)].map(param => param[1]!),
  )
}

const SHELL_LANGS = new Set(['sh', 'bash', 'shell', 'zsh', 'console'])

/**
 * Every proof script one reply carries, in order of preference: TS/JS fenced blocks, then `kovo-run --prove`
 * heredocs inside sh fences or raw DSML `bash` tool calls. `unterminated` when a prove heredoc is cut off.
 */
export function proofScriptsOf(text: string): { scripts: string[]; unterminated: boolean } {
  const { blocks } = fencedBlocks(text)
  const heredocs = [
    ...blocks.filter(b => SHELL_LANGS.has(b.lang)).map(b => b.body),
    ...dsmlBashCommandsOf(text),
  ].map(proveHeredocsOf)
  return {
    scripts: [
      ...blocks.filter(b => CODE_LANGS.has(b.lang)).map(b => b.body),
      ...heredocs.flatMap(h => h.scripts),
    ],
    unterminated: heredocs.some(h => h.unterminated),
  }
}

function isJsonObject(text: string): boolean {
  try {
    return isRecord(JSON.parse(text))
  } catch (err) {
    if (err instanceof SyntaxError) return false
    throw err
  }
}

/** A whole line that is one code fence: its marker and its language tag (`''`: a plain or closing fence). */
const FENCE_LINE = /^[ \t]*(`{3,}|~{3,})[ \t]*([\w+-]*)[ \t]*$/

/**
 * The fenced JSON object `text` ends with (`null`: cut off, not JSON, or followed by anything but blank space). Scans
 * backward from the closing fence, so a stray fence in earlier free-form reasoning cannot shift the pairing. JSON never
 * holds a raw newline inside a string, so the nearest fence line above is the only possible opener.
 */
function trailingFencedJsonOf(text: string): string | null {
  const lines = text.trimEnd().split(/\r?\n/)
  const close = FENCE_LINE.exec(lines.pop() ?? '')
  if (close === null || close[2] !== '') return null
  const openAt = lines.findLastIndex(line => FENCE_LINE.test(line))
  const open = FENCE_LINE.exec(lines[openAt] ?? '')
  if (open === null || !close[1]!.startsWith(open[1]!)) return null
  if (!['', 'json'].includes(open[2]!.toLowerCase())) return null
  const body = lines.slice(openAt + 1).join('\n')
  return isJsonObject(body) ? body : null
}

/** A reply with no visible answer, by the channel that carried something instead. */
function answerlessShapeOf({ reasoning, toolCalls }: ReplyChannels): OutputShape {
  if (toolCalls.length > 0)
    return {
      kind: 'malformed',
      failureClass: 'tool_call_only',
      detail: `no visible answer, only tool calls: ${toolCalls.map(c => c.name).join(', ')}`,
    }
  if (reasoning.trim() !== '')
    return {
      kind: 'malformed',
      failureClass: 'answer_in_reasoning_channel',
      detail: `no visible answer, only ${reasoning.length} characters of reasoning`,
    }
  return { kind: 'malformed', failureClass: 'empty_output', detail: 'empty reply' }
}

/**
 * Classify one reply BEFORE grading: truncated / no visible answer / abnormal finish / unclosed fence or heredoc / no
 * JSON object (`json_object`) fail closed. The one recovery: a `json_object` reply that finished with `stop` but put its
 * complete fenced answer at the end of the reasoning channel.
 */
export function outputShapeOf(reply: ReplyChannels, format: ReplyFormat): OutputShape {
  const { text, finishReason } = reply
  if (finishReason === 'length')
    return {
      kind: 'malformed',
      failureClass: 'truncated',
      detail:
        'finish_reason=length (hit the output token limit' +
        (text.trim() === '' ? ' before any visible answer)' : ')'),
    }
  if (format === 'tool_calls') return toolCallShapeOf(reply)
  if (finishReason === 'tool_calls' && text.trim() === '') return answerlessShapeOf(reply)
  if (finishReason !== 'stop')
    return {
      kind: 'malformed',
      failureClass: 'abnormal_finish',
      detail: `finish_reason=${String(finishReason)}`,
    }
  if (text.trim() === '') {
    const code =
      format === 'json_object' && reply.toolCalls.length === 0
        ? trailingFencedJsonOf(reply.reasoning)
        : null
    return code === null ? answerlessShapeOf(reply) : { kind: 'recovered_from_reasoning', code }
  }
  const { blocks, unclosed } = fencedBlocks(text)
  if (unclosed)
    return {
      kind: 'malformed',
      failureClass: 'unclosed_fence',
      detail: 'a code fence is never closed',
    }
  switch (format) {
    case 'json_object': {
      const bodies = blocks.length === 0 ? [text.trim()] : blocks.map(b => b.body)
      const code = bodies.findLast(isJsonObject)
      return code === undefined
        ? {
            kind: 'malformed',
            failureClass: 'reply_not_json',
            detail: `none of ${blocks.length} fenced blocks (or the bare reply) is a JSON object`,
          }
        : { kind: 'ok', code }
    }
    case 'proof_script':
      return proofScriptShapeOf(text, blocks)
    default:
      return assertNever(format)
  }
}

/** A turn of an arm with tools: its calls, or a visible reply that makes none. */
function toolCallShapeOf(reply: ReplyChannels): OutputShape {
  const { text, finishReason, toolCalls } = reply
  if (finishReason !== 'stop' && finishReason !== 'tool_calls')
    return {
      kind: 'malformed',
      failureClass: 'abnormal_finish',
      detail: `finish_reason=${String(finishReason)}`,
    }
  if (toolCalls.length === 0 && text.trim() === '') return answerlessShapeOf(reply)
  const read = readToolCalls(toolCalls)
  return read.kind === 'malformed'
    ? read
    : { kind: 'tool_calls', code: read.script, toolCalls: read.calls }
}

function proofScriptShapeOf(text: string, blocks: readonly { body: string }[]): OutputShape {
  const proof = proofScriptsOf(text)
  if (proof.unterminated)
    return {
      kind: 'malformed',
      failureClass: 'unterminated_heredoc',
      detail: 'a kovo-run --prove heredoc never reaches its delimiter line',
    }
  const [script] = proof.scripts
  if (script !== undefined) return { kind: 'ok', code: script }
  if (blocks.length === 0) return { kind: 'ok', code: text.trim() }
  return { kind: 'ok', code: blocks[0]!.body }
}

// ---------------------------------------------------------------------------------------------------------------
// Deterministic graders
// ---------------------------------------------------------------------------------------------------------------

export type CheckFailure = GraderFailure

/** The host's own routability decision (route table, registered kernel v8 family, or kernel single-hop class). */
const PREFLIGHT_KERNEL = { kernel: createProveHostKernel() }

/** A two-tenant run that can settle every oracle (topology / capability never refuse the call). */
export const PREFLIGHT_ORACLES: ProvePreflightOracles = {
  routesOracle: oracle => isRoutableOracle(PREFLIGHT_KERNEL, oracle, resolveOracleRoute(oracle)),
  oracleCapabilityStatus: () => ({ available: true }),
  tenantCount: 2,
  personas: UNBOUND_PERSONAS,
  peerPairTenantCount: 1,
}

const LINT_FILENAME = 'flash-dx-eval-script.js'

const SDK_DTS_FILE = '/kovo.d.ts'

/** The host preflight's compiler options, lib-checked: `skipLibCheck` would hide every error inside `kovo.d.ts`. */
const SDK_LIB_CHECK_OPTIONS: ts.CompilerOptions = {
  strict: true,
  noEmit: true,
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
  skipLibCheck: false,
  types: [],
}

let sdkLibCheck: { readonly text: string; readonly diagnostics: readonly string[] } | null = null

/**
 * Every option, global, syntactic and semantic diagnostic of the SDK declaration `text` itself (lib-checked beside the
 * standard libs), as `kovo.d.ts:<line> <message>` / `global <message>`; memoized on `text` (one entry).
 */
export function sdkDeclarationDiagnostics(text: string): readonly string[] {
  if (sdkLibCheck?.text === text) return sdkLibCheck.diagnostics
  const sdk = ts.createSourceFile(SDK_DTS_FILE, text, ts.ScriptTarget.ES2022, true)
  const host = ts.createCompilerHost(SDK_LIB_CHECK_OPTIONS)
  const baseGet = host.getSourceFile.bind(host)
  const baseExists = host.fileExists.bind(host)
  host.getSourceFile = (name, lang, ...rest) =>
    name === SDK_DTS_FILE ? sdk : baseGet(name, lang, ...rest)
  host.fileExists = name => name === SDK_DTS_FILE || baseExists(name)
  const program = ts.createProgram([SDK_DTS_FILE], SDK_LIB_CHECK_OPTIONS, host)
  const diagnostics = [
    ...program.getOptionsDiagnostics(),
    ...program.getGlobalDiagnostics(),
    ...program.getSyntacticDiagnostics(sdk),
    ...program.getSemanticDiagnostics(sdk),
  ].map(d => {
    const message = ts.flattenDiagnosticMessageText(d.messageText, ' ')
    if (d.file === undefined || d.start === undefined) return `global ${message}`
    const { line } = d.file.getLineAndCharacterOfPosition(d.start)
    return `${d.file.fileName.replace(/^\//, '')}:${line + 1} ${message}`
  })
  sdkLibCheck = { text, diagnostics }
  return diagnostics
}

/**
 * Every `tsc --strict` diagnostic of `script` (wrapped like the round's async IIFE, against the run's `kovo.d.ts`): the
 * host's own SDK-surface preflight (`checkProofTypeScript`), hard errors and advisory warnings alike, as
 * `script:<line> <message>` (script-relative 1-based lines), after every lib-checked diagnostic of `kovo.d.ts` itself
 * and every global diagnostic (`sdkDeclarationDiagnostics`; the preflight's `skipLibCheck` never sees those).
 */
export function strictTypeDiagnostics(script: string): string[] {
  const { hardErrors, warnings } = checkProofTypeScript(
    script,
    'body',
    UNBOUND_PERSONAS,
    proveTypeSurface(),
  )
  return [
    ...sdkDeclarationDiagnostics(renderKovoSdkDts()),
    ...[...hardErrors, ...warnings]
      .toSorted((a, b) => a.at.line - b.at.line || a.at.column - b.at.column)
      .map(f => `script:${f.at.line} ${f.message}`),
  ]
}

async function tsTypecheckFailures(
  code: string,
  check: Extract<CheckSpec, { kind: 'ts-typecheck' }>,
): Promise<CheckFailure[]> {
  if (check.oracle !== null) {
    const input = {
      oracle: check.oracle,
      script: code,
      ...(check.mode !== null ? { mode: check.mode } : {}),
    }
    const refused = await lintProofScriptBeforeRun(input, PREFLIGHT_ORACLES, undefined)
    if (refused !== null)
      return [
        {
          failureClass: `ts-typecheck:${refused.diagnostic.code}`,
          detail: refused.diagnostic.observed,
        },
      ]
  } else {
    try {
      compileProveScript(code, LINT_FILENAME, true)
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
      return [{ failureClass: 'ts-typecheck:syntax', detail: err.message }]
    }
  }
  const diags = strictTypeDiagnostics(code)
  return diags.length === 0
    ? []
    : [{ failureClass: 'ts-typecheck:tsc', detail: diags.slice(0, 3).join(' | ') }]
}

/** Callee texts (`kovo.http`, `fetch`, optional chaining folded) and identifier names of `code`'s AST. */
export function astFactsOf(code: string): { calls: Set<string>; identifiers: Set<string> } {
  const sf = ts.createSourceFile('/script.ts', code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const calls = new Set<string>()
  const identifiers = new Set<string>()
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) || ts.isNewExpression(node))
      calls.add(node.expression.getText(sf).replace(/\s+/g, '').replace(/\?\./g, '.'))
    if (ts.isIdentifier(node)) identifiers.add(node.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { calls, identifiers }
}

function astAssertFailures(
  code: string,
  check: Extract<CheckSpec, { kind: 'ast-assert' }>,
): CheckFailure[] {
  const facts = astFactsOf(code)
  return [
    ...check.calls
      .filter(c => !facts.calls.has(c))
      .map(c => ({ failureClass: 'ast-assert:missing_call', detail: `no call to ${c}` })),
    ...check.forbidCalls
      .filter(c => facts.calls.has(c))
      .map(c => ({ failureClass: 'ast-assert:forbidden_call', detail: `calls ${c}` })),
    ...check.forbidIdentifiers
      .filter(i => facts.identifiers.has(i))
      .map(i => ({ failureClass: 'ast-assert:forbidden_identifier', detail: `uses ${i}` })),
  ]
}

export const codeLineCount = (code: string): number =>
  code.split(/\r?\n/).filter(l => l.trim() !== '').length

/** Planning-grade token estimate (~4 chars per token); the live cost always comes from `usage`. */
export const estimateTokens = (text: string): number => Math.ceil(text.length / 4)

/** Run every check of one scenario on one well-formed reply. */
export async function runChecks(
  checks: readonly CheckSpec[],
  text: string,
  code: string,
): Promise<CheckFailure[]> {
  const failuresOf = async (check: CheckSpec): Promise<CheckFailure[]> => {
    switch (check.kind) {
      case 'ts-typecheck':
        return tsTypecheckFailures(code, check)
      case 'ast-assert':
        return astAssertFailures(code, check)
      case 'line-count': {
        const n = codeLineCount(code)
        return n < check.min || n > check.max
          ? [
              {
                failureClass: 'line-count',
                detail: `${n} code lines outside [${check.min}, ${check.max}]`,
              },
            ]
          : []
      }
      case 'token-estimate': {
        const n = estimateTokens(text)
        return n > check.max
          ? [{ failureClass: 'token-estimate', detail: `~${n} tokens > ${check.max}` }]
          : []
      }
      default:
        return assertNever(check)
    }
  }
  return (await Promise.all(checks.map(failuresOf))).flat()
}

function assertNever(x: never): never {
  throw new Error(`unhandled variant: ${JSON.stringify(x)}`)
}

export async function customGraderFailures(
  grader: CustomGrader,
  input: GraderInput,
): Promise<CheckFailure[]> {
  let verdict: unknown
  try {
    verdict = await grader(input)
  } catch (err) {
    return [
      { failureClass: 'grader_error', detail: err instanceof Error ? err.message : String(err) },
    ]
  }
  if (isRecord(verdict) && verdict.pass === true) return []
  if (isRecord(verdict) && verdict.pass === false && typeof verdict.failureClass === 'string')
    return [
      { failureClass: `grader:${verdict.failureClass}`, detail: String(verdict.detail ?? '') },
    ]
  if (isRecord(verdict) && verdict.pass === false && Array.isArray(verdict.failures)) {
    const failures: readonly unknown[] = verdict.failures
    const named = failures.flatMap(f =>
      isRecord(f) && typeof f.failureClass === 'string'
        ? [{ failureClass: `grader:${f.failureClass}`, detail: String(f.detail ?? '') }]
        : [],
    )
    if (named.length > 0 && named.length === failures.length) return named
  }
  return [
    { failureClass: 'grader_contract', detail: `grade() returned ${JSON.stringify(verdict)}` },
  ]
}
