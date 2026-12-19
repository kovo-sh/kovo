/**
 * Realm-scope + `kovo.d.ts` lints of a `kovo` round script (`layer: verify`), shared by the `--prove` preflight
 * and the explore preflight (`prove-script-preflight.ts`) so both modes refuse the same never-runnable text. Both
 * read the ONE source file the preflight parses per script (`roundScriptSourceOf`: the script wrapped exactly like
 * the round's async IIFE with TypeScript annotations erased in place (`stripRoundScriptTypes`, the same text the
 * sandbox compiles), so its first line sits on wrapper line `PROVE_SCRIPT_LINE_OFFSET + 1`):
 *   - `undefinedGlobalFindings`: a name neither the script declares nor the round realm defines (`setTimeout`, a
 *     `ko.http` typo). The TypeScript checker resolves scopes over that shared source file against ambient
 *     declarations of every global name of a REAL `buildProveSandboxGlobals` realm (no hand-kept list), so a realm
 *     change re-derives the allowed set.
 *   - `sdkCallShapeFindings`: a sure misuse of the run's own `kovo.d.ts` (`renderKovoSdkDts()`, the second ambient
 *     file of the same checker program, typed against a compact realm lib so `await kovo.http(...)` is a real
 *     `KovoResponse`): an argument / overload / excess-key / assignability mismatch of a direct `kovo.<member>(...)`
 *     call reported at its exact LITERAL LEAF (`{ json: { name: mc }, csrf: 'never' }` reports `csrf`; the computed
 *     `mc` never shields it), and a call of a non-callable SDK member (`res.text()`). Request option keys
 *     ride the same check (`KovoHttpOptions` declares exactly the normalizer's `KOVO_HTTP_OPTION_KEYS`).
 * Conservative: `typeof x`, references inside a `try` block, names the script assigns as sloppy-mode globals and
 * scripts with a `with` statement are never flagged; a script TypeScript cannot parse cleanly is skipped (V8 is the
 * compile authority), and computed / spread option keys are never guessed.
 */
import { createContext, Script } from 'node:vm'
import ts from 'typescript-v6'
import { PROVE_SCRIPT_LINE_OFFSET } from './prove-explore.ts'
import { KOVO_REALM_LIB_DECLARATIONS } from './prove-realm-lib-dts.ts'
import { stripRoundScriptTypes } from './prove-round-source.ts'
import {
  buildProveSandboxGlobals,
  INERT_PROVE_SCRIPT_GLOBALS,
  KOVO_HTTP_OPTION_KEYS,
} from './prove-sandbox-api.ts'
import { ProveRoundClock } from './prove-realm-microtasks.ts'
import { renderKovoSdkDts } from './kovo-sdk-dts.ts'
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'

/** One script-text finding (1-based line / column in the caller's script). */
export interface ScopeLintFinding {
  readonly code: 'sandbox_api_misuse' | 'preflight_undefined_global'
  readonly line: number
  readonly column: number
  readonly message: string
  readonly fix: string
}

/** Every own + inherited property name of the realm's global object, evaluated INSIDE the realm. */
const REALM_GLOBAL_NAMES_SOURCE =
  'const s = new Set(); for (let o = globalThis; o; o = Object.getPrototypeOf(o)) ' +
  'for (const n of Object.getOwnPropertyNames(o)) s.add(n); [...s]'

const realmGlobalNames = (realm: object): string[] => [
  ...(new Script(REALM_GLOBAL_NAMES_SOURCE).runInContext(realm) as string[]),
]

const IDENTIFIER_NAME_RE = /^[A-Za-z_$][\w$]*$/
const AMBIENT_FILENAME = 'kovo-round-globals.d.ts'
const SCRIPT_FILENAME = 'kovo-round-script.js'
const SDK_FILENAME = 'kovo.d.ts'

/**
 * Parse a round script ONCE, wrapped exactly like the round's async IIFE (first script line on wrapper line 2); every preflight lint (AST scan, realm scope, request options,
 * browser steps) reads this one source file. Callers memoize it per script (`prove-script-preflight.ts`).
 */
export const roundScriptSourceOf = (script: string): ts.SourceFile =>
  ts.createSourceFile(
    SCRIPT_FILENAME,
    stripRoundScriptTypes(`(async () => {\n${script}\n})()`),
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  )

/** 1-based script line / column of a position in a `roundScriptSourceOf` source file (wrapper offset removed). */
export function scriptPositionOf(
  sf: ts.SourceFile,
  pos: number,
): { readonly line: number; readonly column: number } {
  const p = sf.getLineAndCharacterOfPosition(pos)
  return { line: p.line + 1 - PROVE_SCRIPT_LINE_OFFSET, column: p.character + 1 }
}
/** Checker codes for an unresolved value name: `Cannot find name 'x'.` and its `Did you mean 'y'?` variant. */
const UNRESOLVED_NAME_CODES: ReadonlySet<number> = new Set([2304, 2552])

interface RoundRealmScope {
  /**
   * The compact realm lib (`KOVO_REALM_LIB_DECLARATIONS`: the global types `kovo.d.ts` and `await` resolve against)
   * plus `declare var <name>: any;` for every round global the SDK declaration below does not type.
   */
  readonly ambient: ts.SourceFile
  /** The run's `kovo.d.ts` (`renderKovoSdkDts()`): `kovo` / `archive` typed exactly as workers read them. */
  readonly sdk: ts.SourceFile
  /** Round globals beyond ECMAScript intrinsics (`kovo`, the URL / text / binary shims), for the fix line. */
  readonly hostGlobals: readonly string[]
}

let roundRealmScope: RoundRealmScope | undefined

/** Value names a `declare global { ... }` block of a declaration file declares (`const kovo`, `const archive`). */
function globalValueNamesOf(dts: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  for (const st of dts.statements) {
    if (!ts.isModuleDeclaration(st) || st.name.text !== 'global' || st.body === undefined) continue
    if (!ts.isModuleBlock(st.body)) continue
    for (const g of st.body.statements) {
      if (ts.isVariableStatement(g))
        for (const d of g.declarationList.declarations)
          if (ts.isIdentifier(d.name)) names.add(d.name.text)
      if (ts.isFunctionDeclaration(g) && g.name !== undefined) names.add(g.name.text)
    }
  }
  return names
}

/** Derived once per process from a real round realm (an inert `kovo` / `console`: names only, never called). */
function roundRealmScopeOf(): RoundRealmScope {
  if (roundRealmScope !== undefined) return roundRealmScope
  const names = realmGlobalNames(
    buildProveSandboxGlobals(
      Object.freeze({}),
      Object.freeze({}),
      new ProveRoundClock(),
      INERT_PROVE_SCRIPT_GLOBALS,
    ),
  )
  const intrinsic = new Set(realmGlobalNames(createContext(Object.create(null) as object)))
  const sdk = ts.createSourceFile(SDK_FILENAME, renderKovoSdkDts(), ts.ScriptTarget.Latest, true)
  const typed = globalValueNamesOf(sdk)
  const decls = names
    .filter(n => IDENTIFIER_NAME_RE.test(n) && !typed.has(n))
    .map(n => `declare var ${n}: any;`)
  roundRealmScope = {
    ambient: ts.createSourceFile(
      AMBIENT_FILENAME,
      [KOVO_REALM_LIB_DECLARATIONS, ...decls].join('\n'),
      ts.ScriptTarget.Latest,
      true,
    ),
    sdk,
    hostGlobals: names.filter(n => !intrinsic.has(n)),
  }
  return roundRealmScope
}

const COMPILER_OPTIONS: ts.CompilerOptions = {
  allowJs: true,
  checkJs: true,
  noLib: true,
  noResolve: true,
  types: [],
  target: ts.ScriptTarget.Latest,
}

/** Identifiers keyed by start offset, plus the names the script binds as sloppy-mode globals (`x = 1`). */
function identifierIndexOf(sf: ts.SourceFile): {
  readonly at: ReadonlyMap<number, ts.Identifier>
  readonly assigned: ReadonlySet<string>
  readonly dynamicScope: boolean
} {
  const at = new Map<number, ts.Identifier>()
  const assigned = new Set<string>()
  let dynamicScope = false
  const visit = (node: ts.Node): void => {
    if (ts.isWithStatement(node)) dynamicScope = true
    if (ts.isIdentifier(node)) at.set(node.getStart(sf), node)
    const target = ts.isBinaryExpression(node)
      ? node.operatorToken.kind === ts.SyntaxKind.EqualsToken
        ? node.left
        : undefined
      : ts.isForInStatement(node) || ts.isForOfStatement(node)
        ? node.initializer
        : undefined
    if (target !== undefined && ts.isIdentifier(target)) assigned.add(target.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { at, assigned, dynamicScope }
}

/** Inside a `try` block: the script may be probing the sandbox on purpose (its catch handles the throw). */
export function insideTryBlock(node: ts.Node): boolean {
  for (let n: ts.Node = node; n.parent !== undefined; n = n.parent) {
    if (ts.isTryStatement(n.parent) && n.parent.tryBlock === n) return true
  }
  return false
}

/** `typeof x` never throws; a `try`-wrapped reference may be a deliberate probe. */
const isGuardedReference = (id: ts.Identifier): boolean =>
  ts.isTypeOfExpression(id.parent) || insideTryBlock(id)

/** Single-slot memo: the realm-scope and response-property lints of one script share one checker program. */
let lastProgram: { readonly sf: ts.SourceFile; readonly program: ts.Program } | undefined

/** The `noLib` checker program over a `roundScriptSourceOf` file plus the realm's ambient globals (never re-parsed). */
function roundProgramOf(sf: ts.SourceFile): ts.Program {
  if (lastProgram?.sf === sf) return lastProgram.program
  const scope = roundRealmScopeOf()
  const files = new Map([
    [SCRIPT_FILENAME, sf],
    [AMBIENT_FILENAME, scope.ambient],
    [SDK_FILENAME, scope.sdk],
  ])
  const host: ts.CompilerHost = {
    getSourceFile: name => files.get(name),
    getDefaultLibFileName: () => AMBIENT_FILENAME,
    writeFile: () => undefined,
    getCurrentDirectory: () => '/',
    getCanonicalFileName: name => name,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: name => files.has(name),
    readFile: () => undefined,
  }
  const program = ts.createProgram([...files.keys()], COMPILER_OPTIONS, host)
  lastProgram = { sf, program }
  return program
}

/**
 * Every unguarded reference to a name neither declared by the script nor defined by the round realm: the round
 * would throw a `ReferenceError` there. `sf` is the shared `roundScriptSourceOf` parse (handed to the checker as
 * is, never re-parsed). `[]` when the wrapped script does not parse cleanly or uses `with`.
 */
export function undefinedGlobalFindings(sf: ts.SourceFile): ScopeLintFinding[] {
  const realm = roundRealmScopeOf()
  const program = roundProgramOf(sf)
  if (program.getSyntacticDiagnostics(sf).length > 0) return []
  const index = identifierIndexOf(sf)
  if (index.dynamicScope) return []
  const fix =
    'declare it in the script (const / let / function) or use a round global: the realm defines only ' +
    `ECMAScript built-ins plus ${realm.hostGlobals.join(', ')}`
  return program.getSemanticDiagnostics(sf).flatMap(d => {
    const id = d.start === undefined ? undefined : index.at.get(d.start)
    if (!UNRESOLVED_NAME_CODES.has(d.code) || id === undefined) return []
    if (index.assigned.has(id.text) || isGuardedReference(id)) return []
    return [
      {
        code: 'preflight_undefined_global' as const,
        ...scriptPositionOf(sf, d.start!),
        message: `${unresolvedText(d)}: the round would throw ReferenceError`,
        fix,
      },
    ]
  })
}

const unresolvedText = (d: ts.Diagnostic): string =>
  ts.flattenDiagnosticMessageText(d.messageText, ' ').replace(/\.$/, '')

const skipParens = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? skipParens(e.expression) : e

/** The `kovo.<member>` call the `kovo.http` normalizer validates (closed option keys), for the fix line. */
export const HTTP_REQUEST_MEMBER = 'http'

/** Argument / overload / excess-property (and its `Did you mean` variant) / assignability checker codes. */
const CALL_SHAPE_CODES: ReadonlySet<number> = new Set([2345, 2769, 2353, 2561, 2322])
const NO_OVERLOAD_MATCHES = 2769
const EXCESS_PROPERTY_CODES: ReadonlySet<number> = new Set([2353, 2561])
/** `This expression is not callable.` */
const NOT_CALLABLE = 2349

/** A literal, or an object / array literal composed (recursively) only of literals: no value the round computes. */
function isLiteralComposed(e: ts.Expression): boolean {
  const x = skipParens(e)
  if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x) || ts.isNumericLiteral(x))
    return true
  if (ts.isPrefixUnaryExpression(x))
    return (
      (x.operator === ts.SyntaxKind.MinusToken || x.operator === ts.SyntaxKind.PlusToken) &&
      ts.isNumericLiteral(x.operand)
    )
  const k = x.kind
  if (k === ts.SyntaxKind.TrueKeyword || k === ts.SyntaxKind.FalseKeyword) return true
  if (k === ts.SyntaxKind.NullKeyword) return true
  if (ts.isArrayLiteralExpression(x)) return x.elements.every(isLiteralComposed)
  if (!ts.isObjectLiteralExpression(x)) return false
  return x.properties.every(
    p =>
      ts.isPropertyAssignment(p) &&
      !ts.isComputedPropertyName(p.name) &&
      !ts.isPrivateIdentifier(p.name) &&
      isLiteralComposed(p.initializer),
  )
}

/** The deepest node of `sf` whose span covers `[pos, pos + length)` (the checker's diagnostic anchor). */
function smallestEnclosingNode(sf: ts.SourceFile, pos: number, length: number): ts.Node {
  let found: ts.Node = sf
  const visit = (n: ts.Node): void => {
    if (n.getStart(sf) > pos || n.end < pos + length) return
    found = n
    ts.forEachChild(n, visit)
  }
  ts.forEachChild(sf, visit)
  return found
}

/**
 * Whether `node` sits in the literal SKELETON of `arg`: reached from the argument through object literals, array
 * literals, (non-computed) property assignments and parentheses only, so the round always evaluates it as written
 * (never under a conditional, a call, a spread or a computed key).
 */
function inLiteralSkeleton(node: ts.Node, arg: ts.Expression): boolean {
  for (let n: ts.Node = node; n !== arg; n = n.parent) {
    const p = n.parent
    const ok =
      ts.isParenthesizedExpression(p) ||
      ts.isArrayLiteralExpression(p) ||
      ts.isObjectLiteralExpression(p) ||
      ts.isShorthandPropertyAssignment(p) ||
      (ts.isPropertyAssignment(p) && !ts.isComputedPropertyName(p.name))
    if (!ok) return false
  }
  return true
}

/** A union contextual type (beyond `undefined` / `null`): the checker may elaborate against the wrong member. */
function unionContext(checker: ts.TypeChecker, obj: ts.Node): boolean {
  if (!ts.isObjectLiteralExpression(obj)) return false
  const ctx = checker.getContextualType(obj)
  if (ctx === undefined || !ctx.isUnion()) return false
  const nullish = ts.TypeFlags.Undefined | ts.TypeFlags.Null
  return ctx.types.filter(t => (t.flags & nullish) === 0).length > 1
}

/**
 * Whether a call-shape diagnostic of `call` anchored at the LEAF `[pos, pos + length)` is a sure runtime misuse:
 *   - an excess key (`TS2353` / `TS2561`) in the argument's literal skeleton: the key itself is the literal;
 *   - a property-type mismatch (`TS2322`) whose property value is literal-composed, in the skeleton, of an object
 *     whose contextual type is not a union (the checker cannot have picked the wrong member);
 *   - an argument mismatch (`TS2345`) whose anchored argument is literal-composed;
 *   - no overload matches (`TS2769`, anchored on one argument or the callee for all of them): every argument is.
 * Values the round computes elsewhere in the same argument (`{ json: { name: mc }, csrf: 'never' }`) never
 * shield a literal leaf, and a computed leaf (`kovo.args.id`, a variable, a call) is never flagged.
 */
function sureLeafMisuse(
  sf: ts.SourceFile,
  checker: ts.TypeChecker,
  call: ts.CallExpression,
  d: ts.Diagnostic,
): boolean {
  if (d.code === NO_OVERLOAD_MATCHES) return call.arguments.every(isLiteralComposed)
  const pos = d.start!
  const arg = call.arguments.find(a => a.getStart(sf) <= pos && pos < a.end)
  if (arg === undefined) return false
  const leaf = smallestEnclosingNode(sf, pos, d.length ?? 0)
  const prop = leaf.parent
  const isKey =
    (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) && prop.name === leaf
  if (!inLiteralSkeleton(leaf, arg)) return false
  if (EXCESS_PROPERTY_CODES.has(d.code)) return isKey
  if (isKey)
    return (
      ts.isPropertyAssignment(prop) &&
      isLiteralComposed(prop.initializer) &&
      !unionContext(checker, prop.parent)
    )
  return ts.isExpression(leaf) && isLiteralComposed(leaf)
}

/** The `kovo.d.ts` contract of one `kovo.<member>` call, for the fix line (`kovo.mint` names its kind's options). */
function callShapeFix(call: ts.CallExpression, member: string): string {
  const kind = call.arguments[0]
  const mints: Readonly<Record<string, { readonly opts: string }>> = SDK_SURFACE_SPEC.mints
  if (
    member === 'mint' &&
    kind !== undefined &&
    ts.isStringLiteralLike(kind) &&
    Object.hasOwn(mints, kind.text)
  )
    return `kovo.mint(${JSON.stringify(kind.text)}, opts) takes opts ${mints[kind.text]!.opts}`
  if (member === HTTP_REQUEST_MEMBER)
    return `kovo.${member} options take only: ${[...KOVO_HTTP_OPTION_KEYS].join(', ')} (or the role tags of kovo.d.ts KovoExchangeRole)`
  return `match the kovo.${member} signature in kovo-sdk/kovo.d.ts (rg -n '${member}' kovo-sdk/kovo.d.ts)`
}

/** Start of a callee's member name (`kovo.<member>`) or of an argument: where `TS2769` anchors for one call. */
const anchorStartOf = (sf: ts.SourceFile, n: ts.Expression): number =>
  ts.isPropertyAccessExpression(n) ? n.name.getStart(sf) : n.getStart(sf)

/** Whether the checker types `e` as a type `kovo.d.ts` declares (`KovoResponse`, ...). */
const sdkTyped = (checker: ts.TypeChecker, sdk: ts.SourceFile, e: ts.Expression): boolean =>
  checker.getTypeAtLocation(e).getSymbol()?.declarations?.[0]?.getSourceFile() === sdk

/** Whether `id` is the target of a destructuring assignment (`[r] = ...`, `({ r } = ...)`). */
function destructuringTarget(id: ts.Identifier): boolean {
  let n: ts.Node = id
  while (
    ts.isArrayLiteralExpression(n.parent) ||
    ts.isObjectLiteralExpression(n.parent) ||
    ts.isShorthandPropertyAssignment(n.parent) ||
    ts.isPropertyAssignment(n.parent) ||
    ts.isSpreadElement(n.parent) ||
    ts.isSpreadAssignment(n.parent) ||
    ts.isParenthesizedExpression(n.parent)
  )
    n = n.parent
  return n !== id && ts.isBinaryExpression(n.parent) && n.parent.left === n
}

/**
 * Whether one reference `id` of a script variable writes it with anything but a `kovo.d.ts`-typed value: a plain
 * `=` / initializer of an SDK-typed value is fine, any other write (compound assignment, `++`, destructuring, a
 * loop variable) is not; a read is not a write.
 */
function foreignWrite(checker: ts.TypeChecker, sdk: ts.SourceFile, id: ts.Identifier): boolean {
  const p = id.parent
  if (ts.isVariableDeclaration(p) && p.name === id)
    return p.initializer !== undefined && !sdkTyped(checker, sdk, p.initializer)
  if (ts.isBinaryExpression(p) && p.left === id) {
    const op = p.operatorToken.kind
    if (op === ts.SyntaxKind.EqualsToken) return !sdkTyped(checker, sdk, p.right)
    return op >= ts.SyntaxKind.FirstAssignment && op <= ts.SyntaxKind.LastAssignment
  }
  if (ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p))
    return (
      p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken
    )
  if ((ts.isForInStatement(p) || ts.isForOfStatement(p)) && p.initializer === id) return true
  return destructuringTarget(id)
}

/**
 * Whether `e` is rooted (through property accesses, calls, awaits, parens) in the SDK `kovo` or in a plain script
 * variable (`const` / `let` / `var`, never a parameter, loop variable or destructured name) EVERY write of which is
 * a `kovo.d.ts`-typed value, so the checker's flow type cannot be an assignment the script made of another value.
 */
function rootedInSdkBinding(
  sf: ts.SourceFile,
  checker: ts.TypeChecker,
  sdk: ts.SourceFile,
  e: ts.Expression,
): boolean {
  let x: ts.Expression = e
  for (;;) {
    if (ts.isParenthesizedExpression(x) || ts.isAwaitExpression(x)) x = x.expression
    else if (ts.isPropertyAccessExpression(x) && !x.questionDotToken) x = x.expression
    else if (ts.isCallExpression(x) && !x.questionDotToken) x = x.expression
    else break
  }
  if (!ts.isIdentifier(x)) return false
  const sym = checker.getSymbolAtLocation(x)
  const decl = sym?.valueDeclaration
  if (sym === undefined || decl === undefined) return false
  if (decl.getSourceFile() === sdk) return true
  if (!ts.isVariableDeclaration(decl) || !ts.isIdentifier(decl.name)) return false
  const loop = decl.parent.parent
  if (ts.isForInStatement(loop) || ts.isForOfStatement(loop)) return false
  let foreign = false
  const visit = (n: ts.Node): void => {
    if (foreign) return
    if (ts.isIdentifier(n) && n.text === x.text && checker.getSymbolAtLocation(n) === sym)
      foreign = foreignWrite(checker, sdk, n)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return !foreign
}

/**
 * A call of a non-callable `kovo.d.ts` member (`res.text()` on a `KovoResponse`, `TS2349`): the receiver's type and
 * the member are declared by the SDK and the receiver is rooted in `kovo` or a variable only ever written SDK-typed
 * values (`rootedInSdkBinding`), so the round throws `TypeError: ... is not a function`. An optional call
 * (`res.text?.()`), a parameter, a loop variable or a variable the script also writes another value is skipped.
 */
function notCallableFinding(
  sf: ts.SourceFile,
  checker: ts.TypeChecker,
  sdk: ts.SourceFile,
  d: ts.Diagnostic,
): ScopeLintFinding | null {
  const leaf = smallestEnclosingNode(sf, d.start!, d.length ?? 0)
  const access = ts.isPropertyAccessExpression(leaf) ? leaf : leaf.parent
  if (!ts.isPropertyAccessExpression(access) || access.questionDotToken) return null
  const call = access.parent
  if (!ts.isCallExpression(call) || call.expression !== access || call.questionDotToken) return null
  if (insideTryBlock(call)) return null
  const fromSdk = (n: ts.Node): boolean => {
    const decl = checker.getSymbolAtLocation(n)?.declarations?.[0]
    return decl !== undefined && decl.getSourceFile() === sdk
  }
  const receiverType = checker.getTypeAtLocation(access.expression)
  const typeDecl = receiverType.getSymbol()?.declarations?.[0]
  if (typeDecl?.getSourceFile() !== sdk || !fromSdk(access.name)) return null
  if (!rootedInSdkBinding(sf, checker, sdk, access.expression)) return null
  const name = skipParens(access.expression).getText(sf)
  const prop = access.name.text
  const kind = checker.typeToString(checker.getTypeAtLocation(access))
  return {
    code: 'sandbox_api_misuse',
    ...scriptPositionOf(sf, access.name.getStart(sf)),
    message:
      `${name}.${prop}() calls a non-function: ${checker.typeToString(receiverType)}.${prop} is a ` +
      `${kind} (the round would throw TypeError)`,
    fix: `${name}.${prop} is a ${kind} property: read ${name}.${prop} without calling it`,
  }
}

/**
 * Every sure `kovo.d.ts` misuse the checker reports against the run's own SDK declaration, outside any `try` block:
 *   - a call-shape mismatch (`TS2345` / `TS2769` / `TS2353` / `TS2561` / `TS2322`) of a direct `kovo.<member>(...)`
 *     call (its `kovo` resolves to the SDK's own global, never a script binding) at a literal LEAF
 *     (`sureLeafMisuse`): reported at the exact leaf `line:col`;
 *   - a call of a non-callable SDK member (`notCallableFinding`).
 * Fail-open: a computed leaf, a diagnostic outside a call's arguments / callee, a `with` statement or a script that
 * does not parse cleanly is never flagged.
 */
export function sdkCallShapeFindings(sf: ts.SourceFile): ScopeLintFinding[] {
  const program = roundProgramOf(sf)
  if (program.getSyntacticDiagnostics(sf).length > 0 || identifierIndexOf(sf).dynamicScope)
    return []
  const checker = program.getTypeChecker()
  const sdk = roundRealmScopeOf().sdk
  const calls: Array<{ readonly call: ts.CallExpression; readonly member: string }> = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && !node.questionDotToken) {
      const c = node.expression
      const direct =
        ts.isPropertyAccessExpression(c) &&
        !c.questionDotToken &&
        ts.isIdentifier(c.expression) &&
        c.expression.text === 'kovo'
      const decl = direct ? checker.getSymbolAtLocation(c.expression)?.valueDeclaration : undefined
      if (direct && decl?.getSourceFile() === sdk && !insideTryBlock(node))
        calls.push({ call: node, member: c.name.text })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  const within = (n: ts.Node, pos: number): boolean => n.getStart(sf) <= pos && pos < n.end
  return program.getSemanticDiagnostics(sf).flatMap(d => {
    const pos = d.start
    if (pos === undefined) return []
    if (d.code === NOT_CALLABLE) {
      const f = notCallableFinding(sf, checker, sdk, d)
      return f === null ? [] : [f]
    }
    if (!CALL_SHAPE_CODES.has(d.code)) return []
    const anchoredAt = (c: ts.CallExpression): boolean =>
      d.code === NO_OVERLOAD_MATCHES
        ? [c.expression, ...c.arguments].some(n => anchorStartOf(sf, n) === pos)
        : c.arguments.some(a => within(a, pos))
    const site = calls
      .filter(c => anchoredAt(c.call))
      .sort((a, b) => a.call.end - a.call.getStart(sf) - (b.call.end - b.call.getStart(sf)))[0]
    if (site === undefined || !sureLeafMisuse(sf, checker, site.call, d)) return []
    const text = ts.flattenDiagnosticMessageText(d.messageText, ' ')
    return [
      {
        code: 'sandbox_api_misuse' as const,
        ...scriptPositionOf(sf, pos),
        message:
          d.code === NO_OVERLOAD_MATCHES
            ? `kovo.${site.member}(...) arguments match no kovo.d.ts overload: ${text}`
            : `kovo.${site.member}(...) does not match kovo.d.ts: ${text}`,
        fix: callShapeFix(site.call, site.member),
      },
    ]
  })
}
