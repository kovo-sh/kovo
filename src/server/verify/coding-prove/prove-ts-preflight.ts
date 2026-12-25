/**
 * The `--prove` SDK-surface preflight (`layer: verify`): ONE cached `tsc --strict` pass of a proof script, wrapped like
 * the round's async IIFE, against the run's generated `kovo.d.ts` (`renderKovoSdkDts()`), the ES2022 lib and the
 * realm-exact global declaration (`prove-realm-dts.ts`: the values the sandbox really exposes, never all of the DOM).
 * It hard-refuses ONLY what the compiler proves, resolved through the compiler's own symbols (never a name match):
 *   - an unguarded member the SDK global `kovo` does not declare (TS2339 / TS2551, `kovo.htttp`); a `typeof` /
 *     optional-chain feature probe (`typeof kovo.x`, `kovo.x?.()`) can never throw, so it stays a warning;
 *   - a call of an SDK-declared function missing an argument every declared signature requires (TS2554 / TS2555 /
 *     TS2575, `kovo.mint()`);
 *   - a call / `new` rooted at a name the realm does not define (`setTimeout(...)`, `new AbortController()`,
 *     `performance.now()`) on a path every round run takes (`failsRound`): V8 throws a `ReferenceError` there that
 *     fails the round. A name the script probes (`typeof x`, `x?.()`, `globalThis.x`) or assigns itself, and a call
 *     that may never run (a branch, an uncalled function, a callback) or whose throw a `catch` / `.catch()` absorbs,
 *     stays a warning.
 * A missing member of a value the SDK returns, or an excess argument, is advisory: the round's realm membrane and the
 * checking callees already refuse those at run time with their own structured `sandbox_api_misuse` usage line.
 * Every other strict diagnostic (strictNullChecks, implicit any, a lib-typed mismatch) is a non-blocking advisory
 * warning: incidental TS strictness never kills a runnable script.
 * Only the script file's own diagnostics are read; the immutable lib files and the SDK declaration are parsed once per
 * process (`libSourceCache`, bounded by the fixed lib set; the SDK by its rendered text) and the previous program is
 * handed to `ts.createProgram`, so each call re-checks one small file.
 */
import { dirname, join } from 'node:path'
import ts from 'typescript-v6'
import { renderKovoSdkDts } from './kovo-sdk-dts.ts'
import { renderProveRealmDts } from './prove-realm-dts.ts'
import type { ScriptPoint } from './prove-ts-typecheck.ts'

/** One script-file diagnostic at its 1-based script position (the script as written, not the IIFE wrapper). */
export interface TsPreflightFinding {
  readonly at: ScriptPoint
  /** The TypeScript diagnostic code (`2339`, `7006`, ...). */
  readonly code: number
  readonly message: string
}

/** A refused finding: `kovo.d.ts` misuse, or a call rooted at `name`, which the proof realm does not define. */
export type TsPreflightHardError = TsPreflightFinding &
  ({ readonly kind: 'sdk_misuse' } | { readonly kind: 'undefined_global'; readonly name: string })

/**
 * The preflight verdict: `ok: false` carries at least one hard error (the only refusals); `warnings` are every other
 * strict diagnostic, never a refusal.
 */
export type TsPreflightResult =
  | {
      readonly ok: true
      readonly hardErrors: readonly []
      readonly warnings: readonly TsPreflightFinding[]
    }
  | {
      readonly ok: false
      readonly hardErrors: readonly [TsPreflightHardError, ...TsPreflightHardError[]]
      readonly warnings: readonly TsPreflightFinding[]
    }

const SDK_FILE = '/kovo.d.ts'
const REALM_FILE = '/kovo-realm.d.ts'
const SCRIPT_FILE = '/script.ts'
/** The round compiles the script as an async function body: one header line above it, columns unchanged. */
const asRound = (script: string): string => `void (async () => {\n${script}\n})()\n`

const ES_LIB = 'lib.es2022.d.ts'
const OPTIONS: ts.CompilerOptions = {
  strict: true,
  noEmit: true,
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  lib: [ES_LIB],
  skipLibCheck: true,
  types: [],
}

/** Unknown member (`Property 'x' does not exist on type`, with or without a `Did you mean`). */
const UNKNOWN_MEMBER_CODES: ReadonlySet<number> = new Set([2339, 2551])
/** Argument count mismatch (`Expected N arguments`, `at least N`, `No overload expects N`). */
const ARITY_CODES: ReadonlySet<number> = new Set([2554, 2555, 2575])
/** `Cannot find name 'x'. Did you mean 'y'?` */
const SPELLING_SUGGESTION_CODE = 2552

/** Immutable TypeScript lib files, parsed once per process (bounded by the fixed lib set of `OPTIONS`). */
const libSourceCache = new Map<string, ts.SourceFile | undefined>()
let sdk: { readonly text: string; readonly file: ts.SourceFile } | null = null
/** The realm declaration, rendered once per SDK text (the realm's own globals are fixed for the process). */
let realm: { readonly sdk: ts.SourceFile; readonly file: ts.SourceFile } | null = null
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

/** One bundled TypeScript lib file, parsed for its declarations only (never bound into a program). */
function bundledLib(name: string): ts.SourceFile {
  const path = join(dirname(ts.getDefaultLibFilePath(OPTIONS)), name)
  const text = ts.sys.readFile(path)
  if (text === undefined) throw new Error(`TypeScript lib file missing: ${path}`)
  return ts.createSourceFile(name, text, ts.ScriptTarget.ES2022)
}

function realmSourceFile(sdkFile: ts.SourceFile): ts.SourceFile {
  if (realm === null || realm.sdk !== sdkFile) {
    const text = renderProveRealmDts(ES_LIB, sdkFile, bundledLib)
    realm = {
      sdk: sdkFile,
      file: ts.createSourceFile(REALM_FILE, text, ts.ScriptTarget.ES2022),
    }
  }
  return realm.file
}

function programOf(sdkFile: ts.SourceFile, script: string): ts.Program {
  const files: Record<string, ts.SourceFile> = {
    [SDK_FILE]: sdkFile,
    [REALM_FILE]: realmSourceFile(sdkFile),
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
  const program = ts.createProgram([REALM_FILE, SDK_FILE, SCRIPT_FILE], OPTIONS, host, previous)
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

/**
 * An unguarded `kovo.<name>` reported at `pos`, where `kovo` resolves to the SDK global `kovo.d.ts` declares (a shadowing
 * local never does). A missing member of a value the SDK returns (a response, a user, a mint record) stays advisory: the
 * round's realm membrane already refuses such a read with its own structured `sandbox_api_misuse` and member list.
 */
function sdkUnknownMember(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): boolean {
  return chain.some(n => {
    if (!ts.isPropertyAccessExpression(n) || n.name.getStart(sf) !== pos || isGuardedRead(n))
      return false
    return ts.isIdentifier(n.expression) && declaredInSdk(checker.getSymbolAtLocation(n.expression))
  })
}

/** Arguments a declared signature cannot run without (no `?`, no default, no rest); `null`: no declaration to read. */
function requiredArgCountOf(sig: ts.Signature): number | null {
  const decl = sig.getDeclaration() as ts.SignatureDeclaration | undefined
  if (decl === undefined) return null
  return decl.parameters.filter(
    p =>
      p.questionToken === undefined &&
      p.initializer === undefined &&
      p.dotDotDotToken === undefined &&
      !(ts.isIdentifier(p.name) && p.name.text === 'this'),
  ).length
}

/**
 * A call of an SDK-declared function reported at its callee name or one of its arguments that omits an argument EVERY
 * declared signature requires. Excess arguments stay advisory: JavaScript ignores them unless the callee checks, and a
 * checking callee refuses them at run time with its own usage line.
 */
function sdkMissingArgument(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): boolean {
  return chain.some(n => {
    if (!ts.isCallExpression(n) && !ts.isNewExpression(n)) return false
    const callee = ts.isPropertyAccessExpression(n.expression) ? n.expression.name : n.expression
    const args = n.arguments ?? []
    const anchored =
      n.getStart(sf) === pos ||
      callee.getStart(sf) === pos ||
      args.some(a => a.getStart(sf) === pos)
    if (!anchored || !declaredInSdk(checker.getSymbolAtLocation(callee))) return false
    if (args.some(a => ts.isSpreadElement(a))) return false
    const type = checker.getTypeAtLocation(n.expression)
    const sigs = ts.isNewExpression(n) ? type.getConstructSignatures() : type.getCallSignatures()
    const required = sigs.map(requiredArgCountOf)
    return required.length > 0 && required.every(r => r !== null && args.length < r)
  })
}

/** The identifier at `pos` when it is a value read no declaration (script, SDK, realm) resolves; else `null`. */
function undefinedValueAt(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): ts.Identifier | null {
  const id = chain.at(-1)
  if (id === undefined || !ts.isIdentifier(id) || id.getStart(sf) !== pos) return null
  const p = id.parent
  if (ts.isPartOfTypeNode(id) || (ts.isPropertyAccessExpression(p) && p.name === id)) return null
  const symbol = checker.getSymbolAtLocation(id)
  return symbol !== undefined && (symbol.flags & ts.SymbolFlags.Value) !== 0 ? null : id
}

/** `id` roots an unconditional call / `new` (`id()`, `new id()`, `id.member()`), no optional-chain link on the way. */
function rootsCall(id: ts.Identifier): boolean {
  let n: ts.Expression = id
  for (;;) {
    const p: ts.Node = n.parent
    if (ts.isNewExpression(p)) return p.expression === n
    if (ts.isCallExpression(p)) return p.expression === n && p.questionDotToken === undefined
    const link =
      ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)
        ? p.expression === n && p.questionDotToken === undefined
        : ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p)
    if (!link) return false
    n = p as ts.Expression
  }
}

/** `&&` / `||` / `??` and their assignments evaluate the right operand only on some paths. */
const SHORT_CIRCUIT: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
])

/** `n` under `p` runs only on some paths (a branch, a short-circuit operand, a loop body, a handler), or a throw there lands in a `catch`. */
function isConditionalOrCaught(p: ts.Node, n: ts.Node): boolean {
  if (ts.isIfStatement(p)) return n !== p.expression
  if (ts.isConditionalExpression(p)) return n !== p.condition
  if (ts.isBinaryExpression(p)) return n === p.right && SHORT_CIRCUIT.has(p.operatorToken.kind)
  if (ts.isWhileStatement(p)) return n === p.statement
  if (ts.isForStatement(p)) return n === p.statement || n === p.incrementor
  if (ts.isForInStatement(p) || ts.isForOfStatement(p)) return n !== p.expression
  if (ts.isTryStatement(p)) return n === p.tryBlock && p.catchClause !== undefined
  if (ts.isOptionalChain(p)) return n !== p.expression
  return ts.isCaseBlock(p) || ts.isCatchClause(p) || ts.isClassLike(p)
}

/**
 * An earlier statement of `block` than `n` can complete the block before `n`: a `return`, a `break` / `continue` leaving
 * it, or a `throw` a `catch` inside that statement absorbs (an uncaught throw fails the round on that path anyway).
 */
function exitsBefore(block: ts.Block, n: ts.Node): boolean {
  const exits = (s: ts.Node, nested: boolean, caught: boolean): boolean => {
    if (ts.isFunctionLike(s) || ts.isClassLike(s)) return false
    if (ts.isReturnStatement(s)) return true
    if (ts.isThrowStatement(s)) return caught
    if (ts.isBreakOrContinueStatement(s)) return !nested || s.label !== undefined
    const loop = nested || ts.isIterationStatement(s, false) || ts.isSwitchStatement(s)
    return (
      ts.forEachChild(s, c => {
        const inTry = ts.isTryStatement(s) && c === s.tryBlock && s.catchClause !== undefined
        return exits(c, loop, caught || inTry) || undefined
      }) ?? false
    )
  }
  const at = block.statements.findIndex(s => s === n)
  return block.statements.some((s, i) => i < at && exits(s, false, false))
}

/** `e` with the parentheses wrapping it. */
function outerOf(e: ts.Node): ts.Node {
  let n = e
  while (ts.isParenthesizedExpression(n.parent)) n = n.parent
  return n
}

/** The `await` of promise `e` (parenthesized or not): the round sees its rejection there; `null` when nothing awaits it. */
function awaitOf(e: ts.Expression): ts.AwaitExpression | null {
  const p = outerOf(e).parent
  return ts.isAwaitExpression(p) ? p : null
}

/** The unconditional call of an SDK-declared function taking `arg` directly or as an object-literal argument property. */
function sdkCallTaking(checker: ts.TypeChecker, arg: ts.Node): ts.CallExpression | null {
  let a = arg
  if (ts.isPropertyAssignment(a.parent) && a.parent.initializer === a) a = outerOf(a.parent.parent)
  const call = a.parent
  if (!ts.isCallExpression(call) || call.questionDotToken !== undefined) return null
  if (!call.arguments.some(x => x === a)) return null
  const callee = ts.isPropertyAccessExpression(call.expression)
    ? call.expression.name
    : call.expression
  return declaredInSdk(checker.getSymbolAtLocation(callee)) ? call : null
}

/**
 * Where a throw in the body of nested function `f` surfaces in its caller: the call of a sync IIFE, or the `await` of
 * an async IIFE / of a `new Promise(executor)` (the standard constructor runs its executor synchronously and turns a
 * throw into a rejection), or the `await` of a `kovo.*` call handed `f` as an argument or an object-literal argument's
 * property (`kovo.prove({ probe: () => ... })`: the host runs it and the call rejects with its throw). `null`: nothing
 * proves `f` runs or its throw escapes (a non-SDK callback, a declared function, a promise left to `.then` / `.catch`).
 */
function surfaceOf(checker: ts.TypeChecker, f: ts.SignatureDeclaration): ts.Expression | null {
  if (!ts.isArrowFunction(f) && !ts.isFunctionExpression(f)) return null
  if (f.asteriskToken !== undefined) return null
  const isAsync = f.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword) ?? false
  const outer = outerOf(f)
  const p = outer.parent
  if (ts.isCallExpression(p) && p.expression === outer && p.questionDotToken === undefined)
    return isAsync ? awaitOf(p) : p
  const sdkCall = sdkCallTaking(checker, outer)
  if (sdkCall !== null) return awaitOf(sdkCall)
  if (!ts.isNewExpression(p) || p.arguments?.[0] !== outer || isAsync) return null
  const ctor = checker.getSymbolAtLocation(p.expression)
  const standard =
    ctor?.getName() === 'Promise' &&
    (ctor.declarations ?? []).every(d => d.getSourceFile().fileName !== SCRIPT_FILE)
  return standard ? awaitOf(p) : null
}

/**
 * A throw at `node` fails the round whenever the round runs: every hop up to the round's own async body is unconditional
 * and uncaught, no earlier statement can leave the block first, and each nested function on the way provably runs with
 * its throw surfacing in its caller (`surfaceOf`). Code that may never run, or a `.catch()`-swallowed callback, is not.
 */
function failsRound(checker: ts.TypeChecker, node: ts.Node): boolean {
  let n = node
  for (let p = n.parent; p !== undefined; p = n.parent) {
    if (ts.isFunctionLike(p)) {
      if (ts.findAncestor(p.parent, ts.isFunctionLike) === undefined) return true
      const surface = surfaceOf(checker, p)
      if (surface === null) return false
      n = surface
      continue
    }
    if (isConditionalOrCaught(p, n) || (ts.isBlock(p) && exitsBefore(p, n))) return false
    n = p
  }
  return true
}

const isAssignment = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) &&
  n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
  n.operatorToken.kind <= ts.SyntaxKind.LastAssignment

/**
 * The script itself tests for or creates global `name`: `typeof name`, any `globalThis.name` / `globalThis['name']` /
 * `'name' in ...` mention, or a bare assignment to it (sloppy mode creates the global). Its calls may then be reachable.
 */
function scriptProbesOrDefines(sf: ts.SourceFile, name: string): boolean {
  const names = (n: ts.Node): boolean =>
    (ts.isIdentifier(n) && n.text === name) || (ts.forEachChild(n, names) ?? false)
  const literal = (n: ts.Node): boolean => ts.isStringLiteralLike(n) && n.text === name
  const visit = (n: ts.Node): boolean => {
    if (ts.isTypeOfExpression(n) && names(n.expression)) return true
    if (isAssignment(n) && names(n.left)) return true
    if ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && names(n.initializer)) return true
    if (ts.isPropertyAccessExpression(n) && n.name.text === name)
      if (ts.isIdentifier(n.expression) && n.expression.text === 'globalThis') return true
    if (ts.isElementAccessExpression(n) && literal(n.argumentExpression)) return true
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.InKeyword)
      if (literal(n.left)) return true
    return ts.forEachChild(n, visit) ?? false
  }
  return visit(sf)
}

function isSdkMisuse(checker: ts.TypeChecker, sf: ts.SourceFile, d: ts.Diagnostic): boolean {
  if (d.start === undefined) return false
  if (UNKNOWN_MEMBER_CODES.has(d.code))
    return sdkUnknownMember(checker, nodesAt(sf, d.start), d.start, sf)
  if (ARITY_CODES.has(d.code)) return sdkMissingArgument(checker, nodesAt(sf, d.start), d.start, sf)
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

/** One diagnostic as a refusal (`hard`) or an advisory; an undefined name reads as the realm fact, not a tsc lib tip. */
function classify(
  checker: ts.TypeChecker,
  sf: ts.SourceFile,
  d: ts.Diagnostic,
): { readonly hard: TsPreflightHardError } | { readonly warning: TsPreflightFinding } {
  const finding = findingOf(sf, d)
  if (isSdkMisuse(checker, sf, d)) return { hard: { ...finding, kind: 'sdk_misuse' } }
  const id =
    d.start === undefined ? null : undefinedValueAt(checker, nodesAt(sf, d.start), d.start, sf)
  if (id === null) return { warning: finding }
  const near = d.code === SPELLING_SUGGESTION_CODE ? ` (${finding.message})` : ''
  const undefinedName = {
    ...finding,
    message: `'${id.text}' is not defined in the proof-script realm${near}`,
  }
  return rootsCall(id) && failsRound(checker, id) && !scriptProbesOrDefines(sf, id.text)
    ? { hard: { ...undefinedName, kind: 'undefined_global', name: id.text } }
    : { warning: undefinedName }
}

/** `script:<line>:<col> TS<code> <message>`: one finding as a single worker-facing line. */
export const tsPreflightLineOf = (f: TsPreflightFinding): string =>
  `script:${f.at.line}:${f.at.column} TS${f.code} ${f.message}`

/**
 * `tsc --strict` of `source` against `kovo.d.ts` and the realm's globals: `ok: false` only on SDK misuse (an unknown
 * `kovo` member or a missing required SDK call argument) or an unguarded call of a name the realm does not define; every
 * other diagnostic is an advisory warning. Deterministic in its input (process-level parse caches and a one-entry memo).
 */
export function preflightProofTypeScript(source: string): TsPreflightResult {
  const sdkFile = sdkSourceFile()
  if (last !== null && last.sdk === sdkFile && last.source === source) return last.result
  const program = programOf(sdkFile, source)
  const sf = program.getSourceFile(SCRIPT_FILE)!
  const checker = program.getTypeChecker()
  const hard: TsPreflightHardError[] = []
  const warnings: TsPreflightFinding[] = []
  for (const d of [...program.getSyntacticDiagnostics(sf), ...program.getSemanticDiagnostics(sf)]) {
    const c = classify(checker, sf, d)
    if ('hard' in c) hard.push(c.hard)
    else warnings.push(c.warning)
  }
  const [first, ...rest] = hard
  const result: TsPreflightResult =
    first === undefined
      ? { ok: true, hardErrors: [], warnings }
      : { ok: false, hardErrors: [first, ...rest], warnings }
  last = { sdk: sdkFile, source, result }
  return result
}
