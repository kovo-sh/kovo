/**
 * NestJS declarative permission-flag access policies (`@UseGuards(XPolicyGuard({ requiredPermissionFlags: [Flag.X] }))`,
 * or the same guard over a `const POLICY = { requiredPermissionFlags: [..] }` object) bound to the decorated GraphQL resolver
 * (`@Query` / `@Mutation`) or REST controller (`@Get` / `@Post` ..) method, class-level `@UseGuards` included.
 *
 * Grammar only: the caller maps a hit to its operation key and role. A non-empty list of STATIC flags is a hit only
 * when the repo carries enforcement evidence: some source reads the key back (`policy.requiredPermissionFlags`,
 * `{ requiredPermissionFlags } = policy`), so a policy object no guard consumes never restricts. 0-FP direction: an empty flag
 * list, any dynamic / spread flag item, an opt-out guard (`NoPermissionGuard`), an ambiguous or missing policy constant, a key
 * outside a `@UseGuards(...)` policy, or a guard list without `requiredPermissionFlags` (a bare authn guard) yields
 * nothing, as does a guard factory whose `canActivate` body is vacuous (`guardIndex`). Key and constant NAMES never decide.
 * A permission-guard FACTORY over static flags (`XPermissionGuard(Flag.X)`) contributes its flags ONLY when its
 * `canActivate` body is `proven_enforced` over a privilege subject (`guardIndex`, C6-P1); an unresolved / unproven body never
 * does. Flag NAMES never decide either: the caller drops every flag a repo role preset grants to a non-privileged role
 * (`memberGrantedFlags`, a structural AST scan with the role vocabulary injected), so a member-held capability never binds.
 * `authPrincipals` (the principal kinds a policy admits, e.g. session vs. API-key bearer) is carried as metadata. REST routes
 * take the framework mount prefix (`policy-framework-prefixes.ts`) when the caller supplies a resolver.
 */

import ts from 'typescript-v6'
import type { GuardVerdictIndex } from './guard-body-liveness.ts'

const FLAG_KEY = 'requiredPermissionFlags'
/** Opt-out guard classes (`NoPermissionGuard`, `PublicGuard` ..): a prefix, then a capitalized word, ending in `Guard`. */
const OPT_OUT_GUARD_PREFIXES = ['No', 'Public', 'Custom', 'Optional', 'Skip', 'Anonymous'] as const
const GQL_DECOS: ReadonlySet<string> = new Set(['Query', 'Mutation'])
const HTTP_DECOS: ReadonlySet<string> = new Set(['Get', 'Post', 'Put', 'Patch', 'Delete'])
const TRIVIA: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.WhitespaceTrivia,
  ts.SyntaxKind.NewLineTrivia,
  ts.SyntaxKind.SingleLineCommentTrivia,
  ts.SyntaxKind.MultiLineCommentTrivia,
  ts.SyntaxKind.ShebangTrivia,
  ts.SyntaxKind.ConflictMarkerTrivia,
])

// ---- character classes (ASCII `\w`, plus `$` for identifiers) -------------------------------------------------------
const isWordChar = (c: string | undefined): boolean =>
  c !== undefined &&
  ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c === '_')
const isIdentChar = (c: string | undefined): boolean => isWordChar(c) || c === '$'
const isUpper = (c: string | undefined): boolean => c !== undefined && c >= 'A' && c <= 'Z'
const isWordName = (s: string): boolean => s.length > 0 && [...s].every(isWordChar)
/** Plain ASCII identifier (`[A-Za-z_$][\w$]*`): the only key shape a policy object property is read under. */
const isIdentName = (s: string): boolean =>
  s.length > 0 && !(s[0]! >= '0' && s[0]! <= '9') && [...s].every(isIdentChar)
/** Static flag string literal body: word characters, `:`, `.`, space and `-` (`'scope:verb'`). */
const isFlagLiteralBody = (s: string): boolean =>
  s.length > 0 &&
  [...s].every(c => isWordChar(c) || c === ':' || c === '.' || c === ' ' || c === '-')
const isOptOutGuard = (guard: string): boolean =>
  guard.endsWith('Guard') &&
  isWordName(guard) &&
  OPT_OUT_GUARD_PREFIXES.some(p => guard.startsWith(p) && isUpper(guard[p.length]))
const trimSlashes = (s: string): string => {
  let a = 0,
    b = s.length
  while (a < b && s[a] === '/') a += 1
  while (b > a && s[b - 1] === '/') b -= 1
  return s.slice(a, b)
}

// ---- TypeScript AST primitives --------------------------------------------------------------------------------------
/** Exactly one expression of `text`, parsed by the TypeScript compiler; undefined when `text` is not one expression. */
function parseExpression(
  text: string,
): { readonly sf: ts.SourceFile; readonly expr: ts.Expression } | undefined {
  const sf = ts.createSourceFile('expression.ts', `(${text}\n)`, ts.ScriptTarget.Latest, true)
  const st = sf.statements[0]
  if (sf.statements.length !== 1 || !st || !ts.isExpressionStatement(st)) return undefined
  const paren = st.expression
  return ts.isParenthesizedExpression(paren) && paren.end === sf.text.length
    ? { sf, expr: paren.expression }
    : undefined
}
/** Static property key text (`key`, `'key'`) when it is a plain identifier name, else undefined (computed / numeric). */
const propKey = (name: ts.PropertyName | ts.BindingName): string | undefined =>
  (ts.isIdentifier(name) || ts.isStringLiteral(name)) && isIdentName(name.text)
    ? name.text
    : undefined
/** Value of the first `key: value` property named `prop` of an object literal (shorthand / methods / spreads never match). */
function firstProp(obj: ts.ObjectLiteralExpression, prop: string): ts.Expression | undefined {
  for (const p of obj.properties)
    if (ts.isPropertyAssignment(p) && propKey(p.name) === prop) return p.initializer
  return undefined
}
const unwrapAssertions = (e: ts.Expression): ts.Expression => {
  while (ts.isAsExpression(e) || ts.isSatisfiesExpression(e)) e = e.expression
  return e
}
/** Last name of an identifier / property-access chain callee (`UseGuards`, `nest.UseGuards` -> `UseGuards`), else undefined. */
function chainName(e: ts.Expression): string | undefined {
  if (ts.isIdentifier(e)) return e.text
  if (!ts.isPropertyAccessExpression(e) || e.questionDotToken || !ts.isIdentifier(e.name))
    return undefined
  return chainName(e.expression) === undefined ? undefined : e.name.text
}
/** Bare flag of one static flag expression: an enum member chain (`Flag.X` -> `X`) or a string literal (`'scope:verb'`). */
function staticFlagOfNode(e: ts.Expression, sf: ts.SourceFile): string | undefined {
  if (ts.isStringLiteral(e)) {
    const body = e.getText(sf).slice(1, -1)
    return isFlagLiteralBody(body) ? body : undefined
  }
  if (!ts.isPropertyAccessExpression(e)) return undefined
  let n: ts.Expression = e
  while (ts.isPropertyAccessExpression(n)) {
    if (n.questionDotToken || !ts.isIdentifier(n.name) || !isWordName(n.name.text)) return undefined
    n = n.expression
  }
  return ts.isIdentifier(n) && isUpper(n.text[0]) && isWordName(n.text) ? e.name.text : undefined
}
/** Bare flag of one static factory argument (`Flag.X` -> `X`, `'scope:verb'`), else undefined. */
export function staticFlagOf(item: string): string | undefined {
  const parsed = parseExpression(item.trim())
  return parsed ? staticFlagOfNode(parsed.expr, parsed.sf) : undefined
}
/** The object literal a `const NAME = ..` initializer declares: `{ .. }` (`as const` allowed) or `wrap({ .. })` / `wrap<T>({ .. })`. */
function declaredObject(init: ts.Expression): ts.ObjectLiteralExpression | undefined {
  const e = unwrapAssertions(init)
  if (ts.isObjectLiteralExpression(e)) return e
  if (!ts.isCallExpression(e) || chainName(e.expression) === undefined) return undefined
  const first = e.arguments[0] && unwrapAssertions(e.arguments[0])
  return first && ts.isObjectLiteralExpression(first) ? first : undefined
}
/** Object literals of every `const|let|var NAME = { .. }` declaration of one parsed file, keyed by name (TypeScript AST). */
function constObjectNodes(sf: ts.SourceFile): Map<string, ts.ObjectLiteralExpression[]> {
  const out = new Map<string, ts.ObjectLiteralExpression[]>()
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const obj = declaredObject(n.initializer)
      if (obj) out.set(n.name.text, [...(out.get(n.name.text) ?? []), obj])
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}
const parseFile = (text: string, rel = 'source.ts'): ts.SourceFile =>
  ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)

export interface NestPermissionFlagHit {
  readonly line: number
  readonly method: string
  /** GraphQL operation decorator (`query` / `mutation`) and its raw argument text. */
  readonly gql?: { readonly kind: string; readonly decoArgs: string }
  /** REST route (`POST /settings/security`) from `@Controller(prefix)` + the method decorator path. */
  readonly route?: string
  /** Static `requiredPermissionFlags` (only when some source reads the key back), or a proven factory's static flags. */
  readonly flags: readonly string[]
  /** Principal kinds the policy admits (`authPrincipals` keys not set to `false`, e.g. `userSession`, `apiKey`). */
  readonly authPrincipals?: readonly string[]
}
interface FlagSource {
  readonly rel: string
  readonly text: string
}

// ---- text helpers shared with sibling extractors (string API over the TypeScript parser / scanner) -----------------
/** Index of the bracket closing `text[open]`, skipping JS strings / template literals / comments; -1 if unbalanced. */
export function jsClose(text: string, open: number): number {
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' }
  const stack: string[] = []
  for (let k = open; k < text.length; k += 1) {
    const ch = text[k]!
    if (ch === '"' || ch === "'" || ch === '`') {
      for (k += 1; k < text.length && text[k] !== ch; k += text[k] === '\\' ? 2 : 1);
      continue
    }
    if (ch === '/' && text[k + 1] === '/') {
      const nl = text.indexOf('\n', k)
      if (nl < 0) return -1
      k = nl
      continue
    }
    if (ch === '/' && text[k + 1] === '*') {
      const end = text.indexOf('*/', k + 2)
      if (end < 0) return -1
      k = end + 1
      continue
    }
    if (pairs[ch]) stack.push(pairs[ch]!)
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (stack.pop() !== ch) return -1
      if (stack.length === 0) return k
    }
  }
  return -1
}
/** `item` without leading / trailing whitespace and comments (TypeScript scanner trivia; strings and templates stay whole). */
function stripItemComments(item: string): string {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, item)
  const templates: number[] = [] // brace depth of every open template `${`
  let start = -1,
    end = -1,
    depth = 0
  for (let tok = scanner.scan(); tok !== ts.SyntaxKind.EndOfFileToken; tok = scanner.scan()) {
    if (TRIVIA.has(tok)) continue
    if (tok === ts.SyntaxKind.TemplateHead) templates.push(depth)
    else if (tok === ts.SyntaxKind.OpenBraceToken) depth += 1
    else if (tok === ts.SyntaxKind.CloseBraceToken) {
      if (templates.at(-1) !== depth) depth -= 1
      else if (scanner.reScanTemplateToken(false) === ts.SyntaxKind.TemplateTail) templates.pop()
    }
    if (start < 0) start = scanner.getTokenStart()
    end = scanner.getTokenEnd()
  }
  return start < 0 ? '' : item.slice(start, end)
}
/** Comma-separated items at bracket depth 0 (strings respected via `jsClose`; comments skipped and stripped). */
export function topLevelItems(s: string): string[] {
  const out: string[] = []
  let start = 0
  const done = (rest: string[]): string[] => rest.map(stripItemComments).filter(Boolean)
  for (let k = 0; k < s.length; k += 1) {
    const ch = s[k]!
    if (ch === '/' && (s[k + 1] === '/' || s[k + 1] === '*')) {
      const end = s[k + 1] === '/' ? s.indexOf('\n', k) : s.indexOf('*/', k + 2) + 1
      if (end <= 0) return done([...out, s.slice(start)])
      k = end
    } else if (ch === '(' || ch === '[' || ch === '{' || ch === '"' || ch === "'" || ch === '`') {
      const end = ch === '(' || ch === '[' || ch === '{' ? jsClose(s, k) : s.indexOf(ch, k + 1)
      if (end < 0) return done([...out, s.slice(start)])
      k = end
    } else if (ch === ',') {
      out.push(s.slice(start, k))
      start = k + 1
    }
  }
  out.push(s.slice(start))
  return done(out)
}
/** Object-literal texts of every `const NAME = { .. }` / `const NAME: T = { .. }` declaration in `text`, keyed by name. */
export function constObjects(text: string): Map<string, string[]> {
  const sf = parseFile(text),
    out = new Map<string, string[]>()
  for (const [name, objs] of constObjectNodes(sf))
    out.set(
      name,
      objs.map(o => text.slice(o.getStart(sf), o.end)),
    )
  return out
}
/** Value of top-level property `prop` of object literal `obj` (`{ ADMIN: { .. } }` -> `{ .. }`). */
export function objectProp(obj: string, prop: string): string | undefined {
  const o = obj.trim()
  if (!o.startsWith('{')) return undefined
  const parsed = parseExpression(o)
  if (!parsed || !ts.isObjectLiteralExpression(parsed.expr)) return undefined
  return firstProp(parsed.expr, prop)?.getText(parsed.sf)
}

// ---- declarative policy objects -------------------------------------------------------------------------------------
/**
 * Static `requiredPermissionFlags` of ONE policy object literal (nested objects such as `authPrincipals: { .. }` are opaque):
 * `[]` when the key is absent or the list is empty; undefined when the literal spreads or lists a dynamic flag.
 */
function policyFlags(obj: ts.ObjectLiteralExpression): string[] | undefined {
  const sf = obj.getSourceFile()
  let flags: string[] = []
  for (const p of obj.properties) {
    if (ts.isSpreadAssignment(p)) return undefined // a spread hides (or overrides) what the policy declares
    if (!ts.isPropertyAssignment(p) || propKey(p.name) !== FLAG_KEY) continue
    const list = p.initializer
    if (!ts.isArrayLiteralExpression(list)) return undefined // a dynamic flag list hides the policy: no signal at all
    const items = list.elements.map(e => staticFlagOfNode(e, sf))
    if (!items.every(i => i !== undefined)) return undefined
    flags = items as string[]
  }
  return flags
}
/** Admitted principal kinds of a policy object's `authPrincipals: { kind: true | { .. } }` (`false` entries dropped). */
function policyPrincipals(obj: ts.ObjectLiteralExpression): string[] {
  const value = firstProp(obj, 'authPrincipals')
  if (!value || !ts.isObjectLiteralExpression(value)) return []
  return value.properties.flatMap(p => {
    const key = ts.isPropertyAssignment(p) ? propKey(p.name) : undefined
    return key !== undefined &&
      (p as ts.PropertyAssignment).initializer.kind !== ts.SyntaxKind.FalseKeyword
      ? [key]
      : []
  })
}

// ---- enforcement evidence: some source reads the policy key back ----------------------------------------------------
/** True when object literal `n` is a destructuring-assignment target (`({ key } = x)`, nested `{ a: { key } } = x`). */
function isAssignmentPattern(n: ts.Node): boolean {
  if (!ts.isObjectLiteralExpression(n)) return false
  const p = n.parent
  if (ts.isBinaryExpression(p))
    return p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.left === n
  if (ts.isForOfStatement(p) || ts.isForInStatement(p)) return p.initializer === n
  return ts.isPropertyAssignment(p) && p.initializer === n && isAssignmentPattern(p.parent)
}
/** One parsed file reads `key` back: member / element access or a destructuring entry (never a literal declaration). */
function keyConsumedIn(sf: ts.SourceFile, key: string): boolean {
  const visit = (n: ts.Node): boolean => {
    if (ts.isPropertyAccessExpression(n) && n.name.text === key) return true
    if (
      ts.isElementAccessExpression(n) &&
      ts.isStringLiteralLike(n.argumentExpression) &&
      n.argumentExpression.text === key
    )
      return true
    if (ts.isBindingElement(n) && ts.isObjectBindingPattern(n.parent) && !n.dotDotDotToken) {
      if (propKey(n.propertyName ?? n.name) === key) return true
    }
    if (
      (ts.isShorthandPropertyAssignment(n) || ts.isPropertyAssignment(n)) &&
      propKey(n.name) === key &&
      isAssignmentPattern(n.parent)
    )
      return true
    return ts.forEachChild(n, visit) ?? false
  }
  return visit(sf)
}
/**
 * Enforcement evidence for a declarative policy key: some source reads `key` back (`policy.key`, `policy?.key`,
 * `policy['key']`, `{ key } = policy`, `{ key: alias } = policy`, `{ policy: { key } } = ctx`, `{ key = [] }: T = ..`,
 * `({ key }: T) =>`), by TypeScript AST (`sourceOf`: the caller's parse cache); an object-literal property declaration
 * (`key: [..]`, `key: true`) never counts.
 */
export function hasKeyConsumer<F extends { readonly text: string }>(
  files: readonly F[],
  key: string,
  sourceOf: (f: F) => ts.SourceFile = f => parseFile(f.text),
): boolean {
  return files.some(f => f.text.includes(key) && keyConsumedIn(sourceOf(f), key))
}

// ---- decorators -----------------------------------------------------------------------------------------------------
interface Deco {
  readonly name: string
  readonly args: readonly ts.Expression[]
  /** Raw argument text between the call parens (`''` for an argument-less decorator). */
  readonly argsText: string
}
/** Decorators of one class / method (`@A`, `@A(..)`, `@ns.A(..)` -> `A`), in source order. */
function decoratorsOf(node: ts.HasDecorators, sf: ts.SourceFile): Deco[] {
  return (ts.getDecorators(node) ?? []).flatMap(d => {
    const call = ts.isCallExpression(d.expression) ? d.expression : undefined
    const name = chainName(call ? call.expression : d.expression)
    if (name === undefined || call?.typeArguments) return []
    return [
      {
        name,
        args: call?.arguments ?? [],
        argsText: call ? sf.text.slice(call.arguments.pos, call.end - 1) : '',
      },
    ]
  })
}
/** One static string (`'x'`, `"x"`, `` `x` `` with no `${..}`): its raw body, else undefined (escapes / quotes / `$`). */
function staticRouteLiteral(e: ts.Expression | undefined, sf: ts.SourceFile): string | undefined {
  if (!e || !(ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e))) return undefined
  const body = e.getText(sf).slice(1, -1)
  return [...body].some(c => c === "'" || c === '"' || c === '`' || c === '$' || c === '\\')
    ? undefined
    : body
}
/**
 * Static route argument of `@Controller(..)` / `@Get(..)`: `''` for empty args, the literal for exactly one static string
 * (`'x'`, `['x']`, `{ path: 'x' }`), else `undefined` (constants, templates with `${..}`, multi-element arrays, expressions).
 */
function staticRouteArg(args: readonly ts.Expression[], sf: ts.SourceFile): string | undefined {
  if (args.length === 0) return ''
  const a = args[0]!
  if (args.length !== 1) return undefined
  if (ts.isArrayLiteralExpression(a))
    return a.elements.length === 1 ? staticRouteLiteral(a.elements[0], sf) : undefined
  if (!ts.isObjectLiteralExpression(a)) return staticRouteLiteral(a, sf)
  let path: string | undefined,
    paths = 0
  for (const p of a.properties) {
    if (ts.isShorthandPropertyAssignment(p)) continue
    if (!ts.isPropertyAssignment(p)) return undefined // a spread / method hides (or overrides) the static path
    if (ts.isIdentifier(p.name) && p.name.text === 'path') {
      paths += 1
      path = staticRouteLiteral(p.initializer, sf)
    } else if (
      ts.isObjectLiteralExpression(p.initializer) ||
      ts.isArrayLiteralExpression(p.initializer)
    )
      return undefined
  }
  return paths === 1 ? path : undefined
}

// ---- guard lists ----------------------------------------------------------------------------------------------------
/** A resolved guard argument that is object-shaped but no plain policy literal (`{ .. } as T`): binds no flags at all. */
const OPAQUE_POLICY = 'opaque_policy'
type PolicyArg = ts.ObjectLiteralExpression | typeof OPAQUE_POLICY | undefined
interface ResolveCtx {
  readonly resolve: (name: string) => ts.ObjectLiteralExpression | undefined
  readonly consumed: () => boolean
  readonly guardIndex?: GuardVerdictIndex | undefined
}
/** An object-shaped expression: a plain literal binds, any other `{ .. }`-led expression is opaque. */
const objectShaped = (e: ts.Expression): PolicyArg =>
  ts.isObjectLiteralExpression(e)
    ? e
    : e.getText(e.getSourceFile()).startsWith('{')
      ? OPAQUE_POLICY
      : undefined
/** Policy object of a guard-factory argument: inline literal, a resolved constant, or `OBJ.PROP` of a resolved constant. */
function policyArg(arg: ts.Expression, ctx: ResolveCtx): PolicyArg {
  if (ts.isIdentifier(arg)) return ctx.resolve(arg.text)
  if (!ts.isPropertyAccessExpression(arg)) return objectShaped(arg)
  if (arg.questionDotToken || !ts.isIdentifier(arg.expression) || !ts.isIdentifier(arg.name))
    return undefined
  const base = ctx.resolve(arg.expression.text)
  const prop = base && firstProp(base, arg.name.text)
  if (!prop) return undefined
  return ts.isIdentifier(prop) ? ctx.resolve(prop.text) : objectShaped(prop)
}
interface GuardListPolicy {
  readonly flags: string[]
  readonly principals: string[]
  /** Flags of a declarative policy object (a proven factory's flags are in `flags` only). */
  readonly policyFlags: string[]
}
/**
 * Static flags carried by a `@UseGuards(...)` argument list (opt-out and vacuous guards never contribute): a declarative policy
 * object, or a static-flag guard factory whose `canActivate` body is proven to deny non-privileged callers.
 */
function guardListFlags(items: readonly ts.Expression[], ctx: ResolveCtx): GuardListPolicy {
  const flags: string[] = [],
    principals: string[] = [],
    declared: string[] = []
  for (const item of items) {
    const call = ts.isCallExpression(item) || ts.isNewExpression(item) ? item : undefined
    const guard = call?.arguments && !call.typeArguments ? chainName(call.expression) : undefined
    if (!call?.arguments || !guard?.endsWith('Guard') || isOptOutGuard(guard)) continue
    const ev = ctx.guardIndex?.verdicts?.get(guard)
    if (ctx.guardIndex?.has(guard) || ev?.verdict === 'vacuous') continue // enforces nothing it declares
    const args = call.arguments
    const obj = args.length === 1 ? policyArg(args[0]!, ctx) : undefined
    const found = obj && obj !== OPAQUE_POLICY ? policyFlags(obj) : undefined
    if (obj && obj !== OPAQUE_POLICY && found?.length && ctx.consumed()) {
      flags.push(...found)
      declared.push(...found)
      principals.push(...policyPrincipals(obj))
      continue
    }
    const sf = call.getSourceFile()
    const factoryFlags = obj ? [] : args.map(a => staticFlagOfNode(a, sf))
    // C6-P1: only a proven privilege-restricting `canActivate` body certifies a factory's static flags.
    if (
      factoryFlags.length &&
      factoryFlags.every(f => f !== undefined) &&
      ev?.verdict === 'proven_enforced' &&
      ev.admin
    )
      flags.push(...(factoryFlags as string[]))
  }
  return { flags: [...new Set(flags)], principals: [...new Set(principals)], policyFlags: declared }
}
const guardPolicyOf = (decos: readonly Deco[], ctx: ResolveCtx): GuardListPolicy => {
  const lists = decos.filter(d => d.name === 'UseGuards').map(d => guardListFlags(d.args, ctx))
  return {
    flags: [...new Set(lists.flatMap(l => l.flags))],
    principals: lists.flatMap(l => l.principals),
    policyFlags: lists.flatMap(l => l.policyFlags),
  }
}
/** Controller-class policy: class-level guards plus the `@Controller(..)` prefix (`undefined`: non-literal, fail closed). */
type ClassPolicy = GuardListPolicy & { readonly prefix: string | undefined; readonly name: string }
/** 1-based line of a method's first non-decorator token (modifier, `*`, or name). */
function declLine(m: ts.MethodDeclaration, sf: ts.SourceFile): number {
  const first = ts.getModifiers(m)?.[0] ?? m.asteriskToken ?? m.name
  return sf.getLineAndCharacterOfPosition(first.getStart(sf)).line + 1
}

/**
 * Every decorated resolver / controller method guarded (method- or class-level) by a declarative access policy: a static
 * `requiredPermissionFlags` list, bound only when some source reads the key back (enforcement evidence). `files` is the whole
 * source index: an identifier policy argument resolves to a same-file constant first, else to the single repo-wide definition
 * of that name (an ambiguous or missing definition binds no object). `guardIndex` carries `canActivate` body verdicts: a
 * vacuous guard factory binds nothing. `mountPrefix` (file, controller class, controller route) returns the framework mount
 * prefix of a REST route (`''` when none); `undefined` there is ambiguous and binds no REST route (fail closed).
 * Decorators, classes, policy objects and key consumers are read from the TypeScript AST (comments / strings never count).
 */
export function extractNestPermissionFlagHits(
  files: readonly FlagSource[],
  guardIndex?: GuardVerdictIndex,
  mountPrefix?: (rel: string, controller: string, path: string) => string | undefined,
): { readonly rel: string; readonly hits: NestPermissionFlagHit[] }[] {
  // Run-scoped parse caches: released with this call.
  const parsed = new Map<FlagSource, ts.SourceFile>(),
    constsByFile = new Map<FlagSource, Map<string, ts.ObjectLiteralExpression[]>>(),
    globalDefs = new Map<string, readonly ts.ObjectLiteralExpression[]>()
  const sourceOf = (f: FlagSource): ts.SourceFile => {
    let sf = parsed.get(f)
    if (!sf) parsed.set(f, (sf = parseFile(f.text, f.rel)))
    return sf
  }
  const constsOf = (f: FlagSource): Map<string, ts.ObjectLiteralExpression[]> => {
    let defs = constsByFile.get(f)
    if (!defs) constsByFile.set(f, (defs = constObjectNodes(sourceOf(f))))
    return defs
  }
  let flagKeyConsumed: boolean | undefined
  const consumed = (): boolean => (flagKeyConsumed ??= hasKeyConsumer(files, FLAG_KEY, sourceOf))
  const globalConst = (name: string): ts.ObjectLiteralExpression | undefined => {
    let defs = globalDefs.get(name)
    if (!defs)
      globalDefs.set(
        name,
        (defs = files.flatMap(f => (f.text.includes(name) ? (constsOf(f).get(name) ?? []) : []))),
      )
    return defs.length === 1 ? defs[0] : undefined
  }
  const out: { rel: string; hits: NestPermissionFlagHit[] }[] = []
  for (const f of files) {
    if (!f.text.includes('@UseGuards')) continue
    const sf = sourceOf(f),
      hits: NestPermissionFlagHit[] = []
    const resolve = (name: string): ts.ObjectLiteralExpression | undefined => {
      const local = constsOf(f).get(name) ?? []
      return local.length === 1 ? local[0] : local.length ? undefined : globalConst(name)
    }
    const ctx: ResolveCtx = { resolve, consumed, guardIndex }
    // Class-level guards / controller prefix of each decorated, named class; a method binds only its own enclosing class.
    const classInfo = new Map<ts.ClassLikeDeclaration, ClassPolicy>()
    const methodHit = (m: ts.MethodDeclaration, owner: ClassPolicy | undefined): void => {
      const decos = decoratorsOf(m, sf)
      if (!decos.length || !ts.isIdentifier(m.name)) return
      const own = guardPolicyOf(decos, ctx),
        prefix = owner ? owner.prefix : ''
      const flags = [...new Set([...(owner?.flags ?? []), ...own.flags])]
      const principals = [...new Set([...(owner?.principals ?? []), ...own.principals])]
      const gql = decos.find(d => GQL_DECOS.has(d.name)),
        http = decos.find(d => HTTP_DECOS.has(d.name))
      const sub = http && !gql ? staticRouteArg(http.args, sf) : ''
      const route = [prefix ?? '', sub ?? ''].map(trimSlashes).filter(Boolean).join('/')
      const mount = gql || !mountPrefix ? '' : mountPrefix(f.rel, owner?.name ?? '', route)
      // Unresolved controller prefix, method path or mount prefix: never collapse it to an unrelated route (clean-twin 0 FP).
      const restUnresolved =
        !gql && (prefix === undefined || sub === undefined || mount === undefined)
      // A proven factory alone binds only a mounted REST key: the extractor's own guard shape already keys GraphQL and
      // unmounted routes (`nestGuardShape`, same member-grant predicate), so a second premise there would only duplicate it.
      const declared = (owner?.policyFlags.length ?? 0) + own.policyFlags.length > 0
      if (!flags.length || !(gql || http) || restUnresolved || !(declared || (!gql && mount)))
        return
      const path = `/${[mount ?? '', route].filter(Boolean).join('/')}`
      hits.push({
        line: declLine(m, sf),
        method: m.name.text,
        flags,
        ...(principals.length ? { authPrincipals: principals } : {}),
        ...(gql
          ? { gql: { kind: gql.name.toLowerCase(), decoArgs: gql.argsText } }
          : { route: `${http!.name.toUpperCase()} ${path}` }),
      })
    }
    const visit = (n: ts.Node): void => {
      if (ts.isClassLike(n) && n.name) {
        const decos = decoratorsOf(n, sf)
        if (decos.length) {
          const ctrl = decos.find(d => d.name === 'Controller')
          classInfo.set(n, {
            ...guardPolicyOf(decos, ctx),
            prefix: ctrl ? staticRouteArg(ctrl.args, sf) : '',
            name: n.name.text,
          })
        }
      } else if (ts.isMethodDeclaration(n) && ts.isClassLike(n.parent))
        methodHit(n, classInfo.get(n.parent))
      ts.forEachChild(n, visit)
    }
    visit(sf)
    if (hits.length) out.push({ rel: f.rel, hits })
  }
  return out
}

/** Role vocabulary of the extractor (injected: this module carries no role or flag word list of its own). */
export interface FlagGrantRoleTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
}
/** Text of a static property key (`MEMBER`, `'member'`, computed `[Role.MEMBER]`), else undefined. */
const propertyKeyText = (name: ts.PropertyName, sf: ts.SourceFile): string | undefined =>
  ts.isComputedPropertyName(name)
    ? name.expression.getText(sf)
    : ts.isIdentifier(name) || ts.isStringLiteral(name)
      ? name.text
      : undefined
/** A static scalar initializer (`'Member'`, `Role.MEMBER`) a preset may carry as its role identity. */
const isStaticScalar = (e: ts.Expression): boolean =>
  ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isPropertyAccessExpression(e)
/** Roles a flag array is granted to: its property key, else its object's static scalar siblings; `[]` when unattributed. */
function presetRoles(
  arr: ts.ArrayLiteralExpression,
  sf: ts.SourceFile,
  tools: FlagGrantRoleTools,
): string[] {
  const prop = arr.parent
  if (!ts.isPropertyAssignment(prop) || prop.initializer !== arr) return []
  const byKey = tools.rolesInArgs(propertyKeyText(prop.name, sf) ?? '')
  if (byKey.length) return byKey
  const siblings = prop.parent.properties.flatMap(p =>
    p !== prop && ts.isPropertyAssignment(p) && isStaticScalar(p.initializer)
      ? [p.initializer.getText(sf)]
      : [],
  )
  return tools.rolesInArgs(siblings.join(','))
}
/**
 * A requirement-shaped flag list (never a grant): inside a decorator (`@UseGuards(..)`, `@RequirePermissions([..])`), a
 * declarative policy's `requiredPermissionFlags`, or a direct call argument (`hasAll(ctx, [..])`, `Guard([..])`).
 */
function isRequirementList(arr: ts.ArrayLiteralExpression): boolean {
  const parent = arr.parent
  if (
    (ts.isCallExpression(parent) || ts.isNewExpression(parent)) &&
    parent.arguments?.includes(arr)
  )
    return true
  if (
    ts.isPropertyAssignment(parent) &&
    parent.initializer === arr &&
    ts.isIdentifier(parent.name) &&
    parent.name.text === FLAG_KEY
  )
    return true
  for (let n: ts.Node | undefined = parent; n && !ts.isSourceFile(n); n = n.parent)
    if (ts.isDecorator(n)) return true
  return false
}
interface FlagList {
  readonly flags: readonly string[]
  /** Granted to a non-privileged (or unattributed) role: never proof of admin exclusivity. */
  readonly grant: boolean
}
/** Every static, non-requirement flag array literal of one file (TypeScript AST) with its preset attribution. */
function flagLists(f: FlagSource, tools: FlagGrantRoleTools): FlagList[] {
  const out: FlagList[] = [],
    sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, true)
  const visit = (node: ts.Node): void => {
    if (ts.isArrayLiteralExpression(node) && node.elements.length > 0 && !isRequirementList(node)) {
      const flags = node.elements.map(e => staticFlagOfNode(e, sf))
      if (flags.every(x => x !== undefined)) {
        const roles = presetRoles(node, sf, tools)
        out.push({
          flags: flags as string[],
          grant: !roles.length || tools.privRoles(roles).length < roles.length,
        })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}
/** True when `name` occurs in `text` as a whole identifier / token (not inside a longer one). */
const hasToken = (text: string, name: string): boolean => {
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + name.length))
    if (!isIdentChar(text[at - 1]) && !isIdentChar(text[at + name.length])) return true
  return false
}
/** Member-grant predicate over static permission flags (`memberFlagGrants`), carried on the extractor's guard index. */
export type MemberFlagGrants = (flag: string) => boolean
/** Guard verdict index plus the repo's structural member grants (absent: no flag ever certifies a role, fail closed). */
export type FlagGrantIndex = GuardVerdictIndex & { readonly memberGranted?: MemberFlagGrants }
/**
 * Lazy predicate: does some repo role preset grant `flag` to a non-privileged role? By TypeScript AST over the files that
 * carry the flag token: every static flag array literal (`[Flag.A, 'b:c']`) that is not requirement-shaped
 * (`isRequirementList`) is a grant UNLESS its role attribution (`presetRoles`: the property key, e.g. `{ ADMIN: [..] }` /
 * `{ [Role.OWNER]: [..] }`, else static scalar siblings, e.g. `{ label: 'Admin', flags: [..] }`) resolves to privileged
 * roles only. An unattributed listing (`const FLAGS = [..]`) is no proof of admin exclusivity, so it counts as a grant
 * (0-FP direction). Flag and constant NAMES never decide; per-file parses and per-flag answers are memoized.
 */
export function memberFlagGrants(
  files: readonly FlagSource[],
  tools: FlagGrantRoleTools,
): MemberFlagGrants {
  const parsed = new Map<FlagSource, readonly FlagList[]>(),
    memo = new Map<string, boolean>()
  return flag => {
    let hit = memo.get(flag)
    if (hit !== undefined) return hit
    hit = false
    for (const f of files) {
      if (!hasToken(f.text, flag)) continue
      let lists = parsed.get(f)
      if (!lists) parsed.set(f, (lists = flagLists(f, tools)))
      if (lists.some(l => l.grant && l.flags.includes(flag))) {
        hit = true
        break
      }
    }
    memo.set(flag, hit)
    return hit
  }
}
