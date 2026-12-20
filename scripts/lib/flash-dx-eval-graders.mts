/**
 * flash-dx-eval output-shape detection + deterministic graders (`scripts/flash-dx-eval.mts`): truncation / unclosed
 * fence / empty replies fail closed BEFORE grading; `ts-typecheck` runs the host's real proof-script preflight and a
 * `--strict` tsc pass against the run's `kovo.d.ts` (`renderKovoSdkDts()`).
 */
import ts from 'typescript-v6'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { compileProveScript } from '../../src/server/verify/coding-prove/prove-explore.ts'
import { isRoutableOracle } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { resolveOracleRoute } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  lintExploreScriptBeforeRun,
  lintProofScriptBeforeRun,
  type ProvePreflightOracles,
} from '../../src/server/verify/coding-prove/prove-script-preflight.ts'
import {
  type CheckSpec,
  type CustomGrader,
  type GraderInput,
  isRecord,
} from './flash-dx-eval-spec.mts'

export type OutputShape =
  | { readonly kind: 'ok'; readonly code: string }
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

/** Classify one reply BEFORE grading: truncated / abnormal finish / unclosed fence / empty fail closed. */
export function outputShapeOf(text: string, finishReason: string | null): OutputShape {
  if (finishReason === 'length')
    return {
      kind: 'malformed',
      failureClass: 'truncated',
      detail: 'finish_reason=length (hit --max-output-tokens)',
    }
  if (finishReason !== 'stop')
    return {
      kind: 'malformed',
      failureClass: 'abnormal_finish',
      detail: `finish_reason=${String(finishReason)}`,
    }
  if (text.trim() === '')
    return { kind: 'malformed', failureClass: 'empty_output', detail: 'empty reply' }
  const { blocks, unclosed } = fencedBlocks(text)
  if (unclosed)
    return {
      kind: 'malformed',
      failureClass: 'unclosed_fence',
      detail: 'a code fence is never closed',
    }
  if (blocks.length === 0) return { kind: 'ok', code: text.trim() }
  return { kind: 'ok', code: (blocks.find(b => CODE_LANGS.has(b.lang)) ?? blocks[0]!).body }
}

// ---------------------------------------------------------------------------------------------------------------
// Deterministic graders
// ---------------------------------------------------------------------------------------------------------------

export interface CheckFailure {
  readonly failureClass: string
  readonly detail: string
}

/** The host's own routability decision (route table, registered kernel v8 family, or kernel single-hop class). */
const PREFLIGHT_KERNEL = { kernel: createProveHostKernel() }

/** A two-tenant run that can settle every oracle (topology / capability never refuse the call). */
const PREFLIGHT_ORACLES: ProvePreflightOracles = {
  routesOracle: oracle => isRoutableOracle(PREFLIGHT_KERNEL, oracle, resolveOracleRoute(oracle)),
  oracleCapabilityStatus: () => ({ available: true }),
  tenantCount: 2,
  peerPairTenantCount: 1,
}

const LINT_FILENAME = 'flash-dx-eval-script.js'
const STRICT_LIBS = ['lib.es2022.d.ts', 'lib.dom.d.ts']
/** Immutable TypeScript lib files, parsed once per process (bounded by the lib set). */
const libSourceCache = new Map<string, ts.SourceFile | undefined>()
let sdkDts: string | null = null

/** `tsc --strict` diagnostics of `script` wrapped like the round's async IIFE, against the run's `kovo.d.ts`. */
export function strictTypeDiagnostics(script: string): string[] {
  sdkDts ??= renderKovoSdkDts()
  const files: Record<string, string> = {
    '/kovo.d.ts': sdkDts,
    '/script.ts': `void (async () => {\n${script}\n})()\n`,
  }
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    lib: STRICT_LIBS,
    // `/kovo.d.ts` IS type-checked (a broken SDK declaration fails every scenario at once); only the immutable
    // TypeScript default libs are skipped.
    skipDefaultLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const baseGet = host.getSourceFile.bind(host)
  const baseExists = host.fileExists.bind(host)
  const baseRead = host.readFile.bind(host)
  host.getSourceFile = (name, lang, ...rest) => {
    if (name in files) return ts.createSourceFile(name, files[name]!, lang)
    if (!libSourceCache.has(name)) libSourceCache.set(name, baseGet(name, lang, ...rest))
    return libSourceCache.get(name)
  }
  host.fileExists = name => name in files || baseExists(name)
  host.readFile = name => files[name] ?? baseRead(name)
  const program = ts.createProgram(Object.keys(files), options, host)
  return ts.getPreEmitDiagnostics(program).map(d => {
    const line =
      d.file && d.start !== undefined ? d.file.getLineAndCharacterOfPosition(d.start).line : null
    // The script sits one line below the IIFE header: report script-relative 1-based lines.
    const where =
      d.file?.fileName === '/script.ts' && line !== null
        ? `script:${line}`
        : (d.file?.fileName ?? '')
    return `${where} ${ts.flattenDiagnosticMessageText(d.messageText, ' ')}`
  })
}

function tsTypecheckFailures(
  code: string,
  check: Extract<CheckSpec, { kind: 'ts-typecheck' }>,
): CheckFailure[] {
  if (check.oracle !== null) {
    const input = {
      oracle: check.oracle,
      script: code,
      ...(check.mode !== null ? { mode: check.mode } : {}),
    }
    const refused = lintProofScriptBeforeRun(input, PREFLIGHT_ORACLES)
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
    const refused = lintExploreScriptBeforeRun(code)
    if (refused !== null)
      return [
        {
          failureClass: `ts-typecheck:${refused.error?.reasonCode ?? 'preflight'}`,
          detail: refused.error?.message ?? 'explore preflight refused the script',
        },
      ]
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
export function runChecks(
  checks: readonly CheckSpec[],
  text: string,
  code: string,
): CheckFailure[] {
  return checks.flatMap((check): CheckFailure[] => {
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
  })
}

function assertNever(x: never): never {
  throw new Error(`unhandled check: ${JSON.stringify(x)}`)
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
  return [
    { failureClass: 'grader_contract', detail: `grade() returned ${JSON.stringify(verdict)}` },
  ]
}
