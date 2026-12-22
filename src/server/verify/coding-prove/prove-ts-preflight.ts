/**
 * The `--prove` SDK-surface preflight (`layer: verify`): ONE cached `tsc --strict` pass of a proof script, wrapped like
 * the round's async IIFE, against the run's generated `kovo.d.ts` (`renderKovoSdkDts()`) plus the ES2022 + DOM libs.
 * It hard-refuses ONLY `kovo.d.ts` misuse the compiler proves, where the object / callee resolves to a declaration in
 * `/kovo.d.ts` (the compiler's own symbol, never a name match):
 *   - an unguarded member the SDK type does not declare (TS2339 / TS2551); a `typeof` / optional-chain feature probe
 *     (`typeof kovo.x`, `kovo.x?.()`) can never throw, so it stays a warning;
 *   - a call to an SDK-declared function with the wrong argument count (TS2554 / TS2555 / TS2575).
 * Every other strict diagnostic (strictNullChecks, implicit any, a lib-typed mismatch) is a non-blocking advisory
 * warning: incidental TS strictness never kills a runnable script.
 * Only the script file's own diagnostics are read; the immutable lib files and the SDK declaration are parsed once per
 * process (`libSourceCache`, bounded by the fixed lib set; the SDK by its rendered text) and the previous program is
 * handed to `ts.createProgram`, so each call re-checks one small file.
 */
import ts from 'typescript-v6'
import { renderKovoSdkDts } from './kovo-sdk-dts.ts'
import type { ScriptPoint } from './prove-ts-typecheck.ts'

/** One script-file diagnostic at its 1-based script position (the script as written, not the IIFE wrapper). */
export interface TsPreflightFinding {
  readonly at: ScriptPoint
  /** The TypeScript diagnostic code (`2339`, `7006`, ...). */
  readonly code: number
  readonly message: string
}

/**
 * The preflight verdict: `ok: false` carries at least one `kovo.d.ts` misuse (the only refusal); `warnings` are every
 * other strict diagnostic, never a refusal.
 */
export type TsPreflightResult =
  | {
      readonly ok: true
      readonly hardErrors: readonly []
      readonly warnings: readonly TsPreflightFinding[]
    }
  | {
      readonly ok: false
      readonly hardErrors: readonly [TsPreflightFinding, ...TsPreflightFinding[]]
      readonly warnings: readonly TsPreflightFinding[]
    }

const SDK_FILE = '/kovo.d.ts'
const SCRIPT_FILE = '/script.ts'
/** The round compiles the script as an async function body: one header line above it, columns unchanged. */
const asRound = (script: string): string => `void (async () => {\n${script}\n})()\n`

const OPTIONS: ts.CompilerOptions = {
  strict: true,
  noEmit: true,
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
  skipLibCheck: true,
  types: [],
}

/** Unknown member of an SDK type (`Property 'x' does not exist on type`, with or without a `Did you mean`). */
const UNKNOWN_MEMBER_CODES: ReadonlySet<number> = new Set([2339, 2551])
/** Wrong argument count of an SDK-declared call (`Expected N arguments`, `at least N`, `No overload expects N`). */
const ARITY_CODES: ReadonlySet<number> = new Set([2554, 2555, 2575])

/** Immutable TypeScript lib files, parsed once per process (bounded by the fixed lib set of `OPTIONS`). */
const libSourceCache = new Map<string, ts.SourceFile | undefined>()
let sdk: { readonly text: string; readonly file: ts.SourceFile } | null = null
let previous: ts.Program | undefined
/** The last verdict (one entry): a `--dry-run` then the real call, or a retried proof, re-checks nothing. */
let last: {
  readonly sdk: ts.SourceFile
  readonly source: string
  readonly result: TsPreflightResult
} | null = null

function sdkSourceFile(): ts.SourceFile {
  const text = renderKovoSdkDts()
  if (sdk === null || sdk.text !== text)
    sdk = { text, file: ts.createSourceFile(SDK_FILE, text, ts.ScriptTarget.ES2022) }
  return sdk.file
}

function programOf(sdkFile: ts.SourceFile, script: string): ts.Program {
  const files: Record<string, ts.SourceFile> = {
    [SDK_FILE]: sdkFile,
    [SCRIPT_FILE]: ts.createSourceFile(SCRIPT_FILE, asRound(script), ts.ScriptTarget.ES2022),
  }
  const host = ts.createCompilerHost(OPTIONS)
  const baseGet = host.getSourceFile.bind(host)
  const baseExists = host.fileExists.bind(host)
  host.getSourceFile = (name, lang, ...rest) => {
    if (Object.hasOwn(files, name)) return files[name]
    if (!libSourceCache.has(name)) libSourceCache.set(name, baseGet(name, lang, ...rest))
    return libSourceCache.get(name)
  }
  host.fileExists = name => Object.hasOwn(files, name) || baseExists(name)
  const program = ts.createProgram([SDK_FILE, SCRIPT_FILE], OPTIONS, host, previous)
  previous = program
  return program
}

/** The nodes of `sf` spanning `pos`, outermost first (`getStart` excludes leading trivia). */
function nodesAt(sf: ts.SourceFile, pos: number): ts.Node[] {
  const chain: ts.Node[] = []
  let node: ts.Node | undefined = sf
  while (node !== undefined) {
    chain.push(node)
    node = node.getChildren(sf).find(child => child.getStart(sf) <= pos && pos < child.getEnd())
  }
  return chain
}

const declaredInSdk = (symbol: ts.Symbol | undefined): boolean =>
  symbol?.declarations?.some(d => d.getSourceFile().fileName === SDK_FILE) ?? false

/**
 * A read the runtime can never throw on or silently consume: the operand of `typeof`, or the object of an optional
 * chain link (`kovo.future?.()`, `kovo.experimental?.value`): a deliberate feature probe, never refused.
 */
function isGuardedRead(n: ts.PropertyAccessExpression): boolean {
  const p = n.parent
  if (ts.isTypeOfExpression(p)) return true
  return (
    (ts.isPropertyAccessExpression(p) ||
      ts.isElementAccessExpression(p) ||
      ts.isCallExpression(p)) &&
    p.expression === n &&
    p.questionDotToken !== undefined
  )
}

/** An unguarded `obj.<name>` reported at `pos`, where `obj`'s type is declared in `kovo.d.ts`. */
function sdkUnknownMember(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): boolean {
  return chain.some(n => {
    if (!ts.isPropertyAccessExpression(n) || n.name.getStart(sf) !== pos || isGuardedRead(n))
      return false
    const type = checker.getTypeAtLocation(n.expression)
    return declaredInSdk(type.getSymbol()) || declaredInSdk(type.aliasSymbol)
  })
}

/** A call reported at its callee name or one of its arguments, whose callee is declared in `kovo.d.ts`. */
function sdkWrongArity(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): boolean {
  return chain.some(n => {
    if (!ts.isCallExpression(n) && !ts.isNewExpression(n)) return false
    const callee = ts.isPropertyAccessExpression(n.expression) ? n.expression.name : n.expression
    const anchored =
      n.getStart(sf) === pos ||
      callee.getStart(sf) === pos ||
      (n.arguments ?? []).some(a => a.getStart(sf) === pos)
    return anchored && declaredInSdk(checker.getSymbolAtLocation(callee))
  })
}

function isSdkMisuse(checker: ts.TypeChecker, sf: ts.SourceFile, d: ts.Diagnostic): boolean {
  if (d.start === undefined) return false
  if (UNKNOWN_MEMBER_CODES.has(d.code))
    return sdkUnknownMember(checker, nodesAt(sf, d.start), d.start, sf)
  if (ARITY_CODES.has(d.code)) return sdkWrongArity(checker, nodesAt(sf, d.start), d.start, sf)
  return false
}

function findingOf(sf: ts.SourceFile, d: ts.Diagnostic): TsPreflightFinding {
  const { line, character } = sf.getLineAndCharacterOfPosition(d.start ?? 0)
  // Wrapper line 0 is the IIFE header: wrapper line N (0-based) is script line N (1-based), clamped onto the script.
  return {
    at: { line: Math.max(1, line), column: character + 1 },
    code: d.code,
    message: ts.flattenDiagnosticMessageText(d.messageText, ' '),
  }
}

/** `script:<line>:<col> TS<code> <message>`: one finding as a single worker-facing line. */
export const tsPreflightLineOf = (f: TsPreflightFinding): string =>
  `script:${f.at.line}:${f.at.column} TS${f.code} ${f.message}`

/**
 * `tsc --strict` of `source` against `kovo.d.ts`: `ok: false` only on SDK misuse (unknown `kovo.d.ts` member or wrong
 * SDK call arity); every other diagnostic is an advisory warning. Deterministic in its input (process-level parse caches and a one-entry memo only).
 */
export function preflightProofTypeScript(source: string): TsPreflightResult {
  const sdkFile = sdkSourceFile()
  if (last !== null && last.sdk === sdkFile && last.source === source) return last.result
  const program = programOf(sdkFile, source)
  const sf = program.getSourceFile(SCRIPT_FILE)!
  const checker = program.getTypeChecker()
  const hard: TsPreflightFinding[] = []
  const warnings: TsPreflightFinding[] = []
  for (const d of [...program.getSyntacticDiagnostics(sf), ...program.getSemanticDiagnostics(sf)])
    (isSdkMisuse(checker, sf, d) ? hard : warnings).push(findingOf(sf, d))
  const [first, ...rest] = hard
  const result: TsPreflightResult =
    first === undefined
      ? { ok: true, hardErrors: [], warnings }
      : { ok: false, hardErrors: [first, ...rest], warnings }
  last = { sdk: sdkFile, source, result }
  return result
}
