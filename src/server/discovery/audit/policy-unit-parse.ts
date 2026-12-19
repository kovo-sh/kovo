/**
 * Handler-unit parser of the policy model (`policy-model-extractor.ts`): splits one live-code source file into classes,
 * handler units (with route hints, role-write and deny signals) and class-level guards, and binds JAX-RS resource
 * methods. The extractor's pinned guard grammar, resource normalizer and deny grammar arrive through `PolicyUnitParseHost`.
 */
import ts from 'typescript-v6'
import {
  enclosingSymbolAt,
  identifierAt,
  identifiersIn,
  type RepoSourceFile,
  type SymbolStyle,
} from './data-access-obligations.ts'
import { blockEnd, decoratorRoutePath } from './policy-callee-guards.ts'
import { maskDeadCode } from './dead-code-mask.ts'
import { parseTsSource } from './ts-parse-memo.ts'
import {
  classDecoratorGroupStart,
  classDecoratorRoutePrefix,
  decoratorArgSpanLines,
  decoratorLineShape,
} from './policy-decorator-spans.ts'
import {
  decoratorGroupStart,
  decoratorTexts,
  multiLineUseGuardsSpans,
} from './policy-decorator-spans.ts'
import { nestGqlOperationHint } from './policy-schema-premises.ts'
import { lineGuardContext } from './policy-role-sets.ts'
import { collectJaxRsRoutes } from './policy-java-routes.ts'
import {
  isRouteLine,
  joinPath,
  resKey,
  trpcRouterDirInfo,
  trpcRouterName,
} from './policy-surface-cohorts.ts'
import { unwrapHandler } from './privilege-tier-lattice.ts'
import {
  builderSpine,
  graphqlOperationTypeOf,
  isConstructorMember,
  isHttpMethodExport,
  nextAppRouteSegments,
  normNextSeg,
  procedureKey,
  isNonPublicKind,
  isNonPublicWord,
  isTrpcRouterCall,
  namesProcedure,
} from './policy-unit-grammar.ts'
import type { Guard, ParsedFile, PolicyLanguage, Unit } from './policy-model-types.ts'
import type {
  PolicySyntaxCoverage,
  PolicySyntaxOf,
  PolicySyntaxSource,
} from './policy-model-types.ts'
import { syntaxFileOf } from './policy-syntax-phase.ts'
import { alwaysExits, walkDecl, walkStmts } from '../syntax/flow.ts'
import type { Decl, Expr, ParsedSyntaxFile, Stmt, TypeForm } from '../syntax/polyglot-ir.ts'

/** Extractor-owned grammar the unit parser reads (bound once, frozen, by `policy-model-extractor.ts`). */
export interface PolicyUnitParseHost {
  readonly detectGuards: (
    text: string,
    lang: PolicyLanguage,
    line: number,
    pre?: string,
    post?: () => string,
  ) => Guard[]
  readonly normRes: (cls: string) => string
  readonly opaqueDeny: (body: string, lang: PolicyLanguage) => boolean
  readonly inWhereCtx: (before: string) => boolean
  readonly rolesInName: (name: string) => string[]
  readonly isHandlerPath: (rel: string) => boolean
  readonly CLASS_RE: RegExp
  readonly POLICY_CLASS_RE: RegExp
  readonly HANDLER_CLASS_RE: RegExp
  readonly WRITE_VERB_RE: RegExp
}
const ACTION_FILTER_RE = /\b(only|except)(?::\s*|\(\s*)\[?([^\]\n)]*)/g
/** `only:` / `except:` (Rails) and `->only([...])` / `->except([...])` (Laravel) action filters on a class-level guard. */
function actionFilter(text: string, key: 'only' | 'except'): string[] | undefined {
  for (let from = 0; from <= text.length;) {
    ACTION_FILTER_RE.lastIndex = from // first `key` filter, never the other key's list
    const m = ACTION_FILTER_RE.exec(text)
    if (!m) return undefined
    if (m[1] === key) return identifiersIn(m[2] ?? '').map(s => s.toLowerCase())
    from = m.index + 1
  }
  return undefined
}
const STYLE: Readonly<Record<PolicyLanguage, SymbolStyle>> = {
  typescript: 'js',
  python: 'py',
  ruby: 'rb',
  go: 'go',
  php: 'php',
  java: 'java',
  csharp: 'java', // never parsed here: `.cs` units come from `policy-csharp-attributes.ts`
  rust: 'java', // brace bodies; `fn name(..) {` heads read like Java method heads (IR sites name the units)
}
const GO_RECV_RE = /^func\s*\(\s*\w*\s*\*?\s*(\w+)\s*\)/
const ROLE_WRITE_RE =
  /\brole['"]?\s*(?:=>|:)|(?:\.|->)role\s*=(?!=)|\bset_?role\s*\(|\[['"]role['"]\]\s*=(?!=)/i
/**
 * The ONE role-defining-mutation predicate for every language grammar (C# attributes included): a line-local exact `role`
 * write (not a `where` predicate) whose write verb sits on the same or the previous line. Never fork a looser copy.
 */
export function bodyMutatesRole(
  host: Pick<PolicyUnitParseHost, 'inWhereCtx' | 'WRITE_VERB_RE'>,
  body: readonly string[],
): boolean {
  return body.some(
    (l, k) =>
      ROLE_WRITE_RE.test(l) &&
      !host.inWhereCtx(`${body[k - 1] ?? ''}${l.split(/\brole\b/i)[0]}`) &&
      (host.WRITE_VERB_RE.test(l) || host.WRITE_VERB_RE.test(body[k - 1] ?? '')),
  )
}
const ROUTE_DECO_RE =
  /@(?:(Get|Post|Put|Patch|Delete|All)(?:Mapping)?|\w+\.(get|post|put|patch|delete|route))\(\s*(?:value\s*=\s*|path\s*=\s*)?['"]?([^'")]*)/
/** Handler-file stem suffixes a resource key never keeps (`users.controller` / `userRoutes` -> `users` / `user`). */
const HANDLER_FILE_SUFFIXES: readonly string[] = [
  ...['controller', 'handlers', 'handler', 'router', 'routes', 'route', 'views', 'view'],
  ...['resolver', 'api', 'endpoints', 'endpoint', 'actions', 'action', 'procedures', 'procedure'],
  'service',
]
/** Directory-entry file stems (whole stem only): the file is its directory's module, so the directory names the resource. */
const DIRECTORY_ENTRY_STEMS: readonly string[] = ['index', 'main', 'page']
/** `named` minus its longest handler-role suffix and the separator before it (`users.controller` -> `users`). */
function stripHandlerSuffix(named: string): string {
  const lower = named.toLowerCase(),
    suffix = HANDLER_FILE_SUFFIXES.filter(x => lower.endsWith(x)).sort(
      (a, b) => b.length - a.length,
    )[0]
  let cut = named.length - (suffix?.length ?? 0)
  if (suffix && cut > 0 && '._-'.includes(named[cut - 1]!)) cut -= 1
  return named.slice(0, cut)
}
/** A stem names no resource when handler-role suffixes consume it whole (`api.routes`) or it is a directory entry file. */
function isGenericStem(stem: string): boolean {
  let rest = stem
  for (
    let next = stripHandlerSuffix(rest);
    next.length < rest.length;
    next = stripHandlerSuffix(rest)
  )
    rest = next
  return !rest || DIRECTORY_ENTRY_STEMS.includes(rest.toLowerCase())
}
function fileRes(rel: string): string {
  const parts = rel.split('/'),
    base = parts[parts.length - 1] ?? '',
    dot = base.lastIndexOf('.'),
    named = dot >= 0 && dot < base.length - 1 ? base.slice(0, dot) : base
  const stem = stripHandlerSuffix(named)
  return resKey(isGenericStem(stem) ? (parts[parts.length - 2] ?? stem) : stem)
}
/** Ruby `class A::B::C < Base` (`CLASS_RE` stops its name capture at the first `::`) -> `C` and ` < Base`. */
function qualifiedClassTail(name: string, rest: string): { name: string; ext: string } {
  for (let seg = identifierAt(rest, 2); rest.startsWith('::') && seg; seg = identifierAt(rest, 2)) {
    name = seg
    rest = rest.slice(2 + seg.length)
  }
  return { name, ext: rest }
}

/** One handler-unit candidate: 0-based declaration line / end line, enclosing class (or Go receiver type) and visibility. */
interface UnitSite {
  readonly i: number
  readonly name: string
  readonly end: number
  readonly cls: string | undefined
  readonly isPrivate: boolean
  /** tRPC procedure builder unit (`list: publicProcedure.query(..)`): the builder chain names a procedure. */
  readonly trpcProc: boolean
}
type ClassSpan = { name: string; start: number; end: number; ext: string }
/** Class spans and unit-level function sites of one file, read from a real parser (never from line text). */
interface UnitStructure {
  readonly classes: readonly ClassSpan[]
  readonly sites: readonly UnitSite[]
}
/** Non-TS file structure read from the polyglot IR (C61 Wave 2d): class spans, unit-level functions and dead lines. */
interface SyntaxStructure extends UnitStructure {
  /** 0-based lines that never run (after an unconditional exit, constant-false branches) or hold only string content. */
  readonly deadLines: ReadonlySet<number>
}
const lastSegment = (name: string): string =>
  name.replaceAll('::', '.').replaceAll('\\', '.').split('.').at(-1) ?? name
/** Ruby predicate / bang method suffix: unit keys stay the bare identifier, as the line grammar and policy keys read it. */
const bareRubyName = (name: string): string =>
  name.endsWith('?') || name.endsWith('!') ? name.slice(0, -1) : name
const unitName = (lang: ParsedSyntaxFile['lang'], name: string): string =>
  lang === 'ruby' ? bareRubyName(name) : name
/** Go receiver `*T`, `T[K]`, `pkg.T` -> `T`. */
function receiverType(typeText: string | null): string | undefined {
  if (typeText === null) return undefined
  let from = 0
  while (
    from < typeText.length &&
    (typeText[from] === '*' || typeText[from] === '&' || !typeText[from]!.trim())
  )
    from += 1
  const bare = typeText.slice(from),
    bracket = bare.indexOf('[')
  return lastSegment(bracket >= 0 ? bare.slice(0, bracket) : bare) || undefined
}
const lineSpan = (from: number, to: number): number[] =>
  Array.from({ length: Math.max(0, to - from + 1) }, (_, k) => from + k)
/** Tree-sitter string node kinds (`string`, `string_content`, `interpreted_string_literal`, ...). */
const isStringGrammar = (grammarType: string): boolean => grammarType.includes('string')
const isBareString = (e: Expr): boolean =>
  e.kind === 'string' ||
  e.kind === 'template' ||
  (e.kind === 'opaque' && isStringGrammar(e.grammarType))
/** Lines of `stmts` that never run or are bare (docstring) string statements; nested statement lists included. */
function deadStmtLines(stmts: readonly Stmt[], out: Set<number>): void {
  const never = (): boolean => false // no terminal-call vocabulary: only `return` / `throw` forms prove an exit
  const exitAt = stmts.findIndex(s => alwaysExits([s], never))
  if (exitAt >= 0 && exitAt < stmts.length - 1) {
    const after = stmts[exitAt]!.span.endLine
    for (const l of lineSpan(after + 1, stmts.at(-1)!.span.endLine)) out.add(l - 1)
  }
  for (const s of stmts) {
    if (s.kind === 'expr' && isBareString(s.expr))
      for (const l of lineSpan(s.span.startLine, s.span.endLine)) out.add(l - 1)
    if (s.kind === 'opaque' && isStringGrammar(s.grammarType))
      for (const l of lineSpan(s.span.startLine, s.span.endLine)) out.add(l - 1)
    if (s.kind === 'if') {
      const constant =
        s.test.kind === 'bool' ? s.test.value : s.test.kind === 'null' ? false : undefined
      const dead = constant === undefined ? [] : constant ? s.otherwise : s.then
      for (const d of dead)
        for (const l of lineSpan(d.span.startLine, d.span.endLine)) out.add(l - 1)
      deadStmtLines(s.then, out)
      deadStmtLines(s.otherwise, out)
    } else if (s.kind === 'loop') deadStmtLines(s.body, out)
    else if (s.kind === 'try')
      [s.body, ...s.handlers, s.finalizer].forEach(b => deadStmtLines(b, out))
    else if (s.kind === 'decl') deadDeclLines(s.decl, out)
  }
}
function deadDeclLines(d: Decl, out: Set<number>): void {
  if (d.kind === 'function' && d.body !== null) deadStmtLines(d.body, out)
  if (d.kind !== 'type') return
  for (const m of d.members) {
    if (m.kind === 'opaque' && isStringGrammar(m.grammarType))
      for (const l of lineSpan(m.span.startLine, m.span.endLine)) out.add(l - 1)
    deadDeclLines(m, out)
  }
}
const isStringContent = (e: Expr): boolean => e.kind === 'opaque' && isStringGrammar(e.grammarType)
/** Interior lines of every multi-line string literal (heredocs, `"""` blocks): string content, never code. */
function stringInteriorLines(decls: readonly Decl[], top: readonly Stmt[], out: Set<number>): void {
  const expr = (e: Expr): void => {
    if (e.kind !== 'string' && e.kind !== 'template') return
    const code = new Set( // interpolated expressions stay live
      e.kind === 'template'
        ? e.parts.flatMap(p =>
            p.kind === 'expr' && !isStringContent(p.expr)
              ? lineSpan(p.expr.span.startLine, p.expr.span.endLine)
              : [],
          )
        : [],
    )
    for (const l of lineSpan(e.span.startLine + 1, e.span.endLine - 1))
      if (!code.has(l)) out.add(l - 1)
  }
  const visitor = { expr, decl: (): void => undefined }
  for (const d of decls) walkDecl(d, visitor)
  walkStmts(top, visitor)
}
/** Declarations directly in a top-level statement list (`if (!function_exists(..)) { function f() {} }`), not in bodies. */
const stmtDecls = (stmts: readonly Stmt[]): Decl[] =>
  stmts.flatMap((s): Decl[] =>
    s.kind === 'decl'
      ? [s.decl]
      : s.kind === 'if'
        ? [...stmtDecls(s.then), ...stmtDecls(s.otherwise)]
        : [],
  )
/** Classes, unit-level functions (top level + type members; never function-local) and dead lines of one parsed file. */
function syntaxStructure(sf: ParsedSyntaxFile, text: string): SyntaxStructure {
  const classes: ClassSpan[] = [],
    sites: UnitSite[] = [],
    deadLines = new Set<number>()
  const walk = (
    decls: readonly Decl[],
    cls: string | undefined,
    form: TypeForm | undefined,
  ): void => {
    for (const d of decls) {
      deadDeclLines(d, deadLines)
      if (d.kind === 'type') {
        const name = lastSegment(d.name),
          isClass = d.form === 'class'
        if (isClass) {
          const ext = d.bases.map(b => text.slice(b.span.startOffset, b.span.endOffset)).join(', ')
          classes.push({ name, start: d.nameSpan.startLine - 1, end: d.span.endLine - 1, ext })
        }
        walk(d.members, isClass ? name : cls, d.form)
        continue
      }
      if (d.kind !== 'function') continue
      if (d.body === null && (form === 'interface' || d.modifiers.includes('abstract'))) continue // bodiless signature
      sites.push({
        i: d.nameSpan.startLine - 1,
        name: unitName(sf.lang, d.name),
        end: d.span.endLine - 1,
        cls: cls ?? receiverType(d.receiver?.typeText ?? null),
        isPrivate:
          d.modifiers.some(isNonPublicWord) || (sf.lang === 'python' && d.name.startsWith('_')),
        trpcProc: false,
      })
    }
  }
  walk([...sf.decls, ...stmtDecls(sf.topLevel)], undefined, undefined)
  // PHP hoists top-level `function` / `class` declarations (lowered into `decls`, interleaved with `topLevel`): they
  // exist before any top-level statement runs, so an always-exiting top-level statement never masks them.
  const hoisted = new Set(
    sf.lang === 'php'
      ? sf.decls
          .filter(d => d.kind === 'function' || d.kind === 'type')
          .flatMap(d => lineSpan(d.span.startLine, d.span.endLine).map(l => l - 1))
      : [],
  )
  const topDead = new Set<number>()
  deadStmtLines(sf.topLevel, topDead)
  for (const l of topDead) if (!hoisted.has(l)) deadLines.add(l)
  stringInteriorLines(sf.decls, sf.topLevel, deadLines)
  sites.sort((a, b) => a.i - b.i)
  return { classes, sites, deadLines }
}
/**
 * Live-code lines of a parsed non-TS file: the IR dead-code mask (`maskDeadCode` over `sf`: constant-branch arms,
 * post-exit statements, comments; PHP's hoisted top-level declarations sit outside `topLevel`, so they stay live), then
 * the IR dead lines (`syntaxStructure`) blanked whole.
 */
function syntaxLiveLines(
  sf: ParsedSyntaxFile,
  text: string,
  deadLines: ReadonlySet<number>,
): string[] {
  return maskDeadCode(text, sf)
    .split('\n')
    .map((l, k) => (deadLines.has(k) ? '' : l))
}

interface ClassInfo {
  readonly name: string
  readonly start: number
  readonly end: number
  readonly ext: string
  readonly deco: number
  readonly prefix: string | undefined
}

/** TS / JS unit facts read from the compiler AST (the unit node, its decorators and descendants; never comments/strings). */
interface TsUnitFacts {
  /** Object-literal property unit (`list: publicProcedure.query(..)`): its key is the tRPC procedure name. */
  readonly objProp: boolean
  /** First `@Mutation(..)` / `@Query(..)` method decorator: operation kind and its raw argument text. */
  readonly gql: { readonly kind: string; readonly args: string } | null
  readonly query: boolean
  readonly mutation: boolean
  /** Some identifier in the unit names a procedure builder (`publicProcedure`, `t.procedure`). */
  readonly mentionsProcedure: boolean
}
/** TypeScript / JavaScript file structure from `ts.createSourceFile`: units, classes, tRPC routers, `'use server'`. */
interface TsStructure extends UnitStructure {
  readonly facts: ReadonlyMap<UnitSite, TsUnitFacts>
  /** `const xRouter = router({..})` and nested sub-router properties `settings: router({..})` (BH21-02). */
  readonly trpcRouters: ReadonlyArray<{ name: string; start: number; end: number }>
  /** A `'use server'` directive opens the file or a function body. */
  readonly useServer: boolean
}
/** First statements of a file / function body that are string-literal directives hold `'use server'`. */
function opensWithUseServer(stmts: ts.NodeArray<ts.Statement>): boolean {
  for (const s of stmts) {
    if (!ts.isExpressionStatement(s) || !ts.isStringLiteral(s.expression)) return false
    if (s.expression.text === 'use server') return true
  }
  return false
}
const propertyName = (sf: ts.SourceFile, n: ts.PropertyName): string | undefined =>
  ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNumericLiteral(n)
    ? n.text
    : ts.isPrivateIdentifier(n)
      ? n.getText(sf)
      : undefined
/** Unit-level declarations of a TS / JS file (top level, class and object members; never function-local). */
function tsStructure(rel: string, text: string): TsStructure {
  const sf = parseTsSource(rel, text, true) // script kind from the extension
  const line0 = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line
  const classes: ClassSpan[] = [],
    sites: UnitSite[] = [],
    facts = new Map<UnitSite, TsUnitFacts>(),
    trpcRouters: Array<{ name: string; start: number; end: number }> = []
  let useServer = false
  const handlerInit = (e: ts.Expression): boolean =>
    unwrapHandler(e) !== undefined || builderSpine(e).some(namesProcedure)
  type UnitHead = { name: string; at: ts.Node; init: ts.Expression | null }
  const unitHead = (n: ts.Node): UnitHead | undefined => {
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name && n.body) {
      const name = propertyName(sf, n.name)
      return name === undefined ? undefined : { name, at: n.name, init: null }
    }
    if (ts.isConstructorDeclaration(n) && n.body) return { name: 'constructor', at: n, init: null }
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
      return handlerInit(n.initializer)
        ? { name: n.name.text, at: n.name, init: n.initializer }
        : undefined
    if (!(ts.isPropertyAssignment(n) || ts.isPropertyDeclaration(n)) || !n.initializer)
      return undefined
    const name = propertyName(sf, n.name)
    return name !== undefined && handlerInit(n.initializer)
      ? { name, at: n.name, init: n.initializer }
      : undefined
  }
  const unitFacts = (n: ts.Node): TsUnitFacts => {
    let query = false,
      mutation = false,
      mentionsProcedure = false
    const visit = (x: ts.Node): void => {
      if (ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression)) {
        query ||= x.expression.name.text === 'query'
        mutation ||= x.expression.name.text === 'mutation'
      }
      if (ts.isIdentifier(x) && x.text.toLowerCase().includes('procedure')) mentionsProcedure = true
      ts.forEachChild(x, visit)
    }
    visit(n)
    let gql: TsUnitFacts['gql'] = null
    for (const d of ts.canHaveDecorators(n) ? (ts.getDecorators(n) ?? []) : []) {
      const e = d.expression
      if (!ts.isCallExpression(e) || !ts.isIdentifier(e.expression)) continue
      const kind = graphqlOperationTypeOf(e.expression.text) // `@Query` / `@Mutation` / `@Subscription`
      if (kind) {
        gql = { kind, args: text.slice(e.arguments.pos, e.arguments.end) }
        break
      }
    }
    return { objProp: ts.isPropertyAssignment(n), gql, query, mutation, mentionsProcedure }
  }
  const routerDecl = (n: ts.Node): void => {
    if (!(ts.isVariableDeclaration(n) || ts.isPropertyAssignment(n)) || !ts.isIdentifier(n.name))
      return
    const call = n.initializer
    if (!call || !ts.isCallExpression(call) || !isTrpcRouterCall(call)) return
    const name = ts.isVariableDeclaration(n) ? trpcRouterName(n.name.text) : n.name.text
    trpcRouters.push({ name, start: line0(n.getStart(sf)), end: line0(n.getEnd()) })
  }
  const visit = (n: ts.Node, cls: string | undefined, inUnit: boolean): void => {
    if (ts.isDecorator(n)) return // decorator arguments (`@Module({ useFactory: () => .. })`) never hold units
    if ((ts.isSourceFile(n) || (ts.isBlock(n) && ts.isFunctionLike(n.parent))) && !useServer)
      useServer = opensWithUseServer(n.statements)
    routerDecl(n)
    if (ts.isClassDeclaration(n) && n.name) {
      const name = n.name.text,
        ext = (n.heritageClauses ?? []).map(h => h.getText(sf)).join(' ')
      classes.push({ name, start: line0(n.name.getStart(sf)), end: line0(n.getEnd()), ext })
      ts.forEachChild(n, c => visit(c, name, inUnit))
      return
    }
    const head = inUnit ? undefined : unitHead(n)
    if (head) {
      const modifiers = ts.canHaveModifiers(n) ? (ts.getModifiers(n) ?? []) : []
      const site: UnitSite = {
        i: line0(head.at.getStart(sf)),
        name: head.name,
        end: line0(n.getEnd()),
        cls,
        isPrivate: modifiers.some(m => isNonPublicKind(m.kind)) || ts.isPrivateIdentifier(head.at),
        trpcProc: head.init !== null && builderSpine(head.init).some(namesProcedure),
      }
      sites.push(site)
      facts.set(site, unitFacts(n))
    }
    ts.forEachChild(n, c => visit(c, cls, inUnit || !!head))
  }
  visit(sf, undefined, false)
  sites.sort((a, b) => a.i - b.i)
  return { classes, sites, facts, trpcRouters, useServer }
}

/**
 * Split one source file into classes, handler units and class guards. `syntax` is the file's polyglot IR (non-TS files
 * under a `syntax_index` source): classes, unit spans, receivers, visibility and dead lines then come from the IR.
 * TypeScript / JavaScript structure comes from the TypeScript compiler AST; `null` on any other language keeps the line
 * grammar (Java, or a non-TS file whose caller attached no grammar host).
 */
export function parseFile(
  host: PolicyUnitParseHost,
  f: RepoSourceFile,
  lang: PolicyLanguage,
  syntax: ParsedSyntaxFile | null,
  trpcKeys: ReadonlyMap<string, string> = new Map(),
): ParsedFile {
  const { detectGuards, normRes, opaqueDeny, rolesInName, isHandlerPath } = host
  const { CLASS_RE, POLICY_CLASS_RE, HANDLER_CLASS_RE } = host
  const ir = syntax ? syntaxStructure(syntax, f.text) : null
  const lines =
      syntax && ir
        ? syntaxLiveLines(syntax, f.text, ir.deadLines)
        : maskDeadCode(f.text, lang === 'typescript' ? 'typescript' : 'lexical').split('\n'),
    brace = lang !== 'python' && lang !== 'ruby',
    style = STYLE[lang] // live code only: dead / post-exit guards & denies never count
  // Route-registration lines bind their guards to the registered handler (see `collectRoutes`), not to the enclosing function.
  const lineGuards = lines.map((l, i) =>
    isRouteLine(l) ? [] : detectGuards(l, lang, i + 1, ...lineGuardContext(lines, i)),
  )
  const tsAst = lang === 'typescript' ? tsStructure(f.rel, lines.join('\n')) : null // live code only
  const structure: UnitStructure | null = ir ?? tsAst
  const classes: ClassInfo[] = []
  for (const k of structure?.classes ?? []) {
    const deco = classDecoratorGroupStart(lines, k.start, brace, style)
    classes.push({ ...k, deco, prefix: classDecoratorRoutePrefix(lines, deco, k.start) })
  }
  if (!structure)
    lines.forEach((l, i) => {
      const m = CLASS_RE.exec(l)
      if (!m) return
      const deco = classDecoratorGroupStart(lines, i, brace, style),
        prefix = classDecoratorRoutePrefix(lines, deco, i)
      const { name, ext } = qualifiedClassTail(m[1]!, m[2] ?? '')
      classes.push({ name, start: i, end: blockEnd(lines, i, brace), ext, deco, prefix })
    })
  const classAt = (i: number): ClassInfo | undefined =>
    classes.filter(c => c.start < i && i <= c.end).sort((a, b) => b.start - a.start)[0]
  const privateMarks = // line grammar only: IR visibility sections arrive on each `UnitSite`
    lang === 'ruby' && !structure
      ? lines.flatMap((l, i) => (isNonPublicWord(l.trim()) ? [i] : []))
      : []
  const useServer = tsAst?.useServer ?? false
  const trpcRouterAt = (i: number): string | undefined =>
    (tsAst?.trpcRouters ?? [])
      .filter(r => r.start < i && i <= r.end) // outermost first:
      .sort((a, b) => a.start - b.start)
      .map(r => r.name)
      .join('.') || undefined // `project.settings` (BH21-02)
  const routerDir = lang === 'typescript' ? trpcRouterDirInfo(f.rel) : undefined
  const units: Unit[] = [],
    covered = new Uint8Array(lines.length)
  // multi-line `@UseGuards(\n ..\n)` argument spans (TS decorators) are read joined, never line by line
  const inDecoArgs = lang === 'typescript' ? decoratorArgSpanLines(lines) : undefined
  const lineSites: UnitSite[] = []
  for (let i = 0, lastEnd = -1; !structure && i < lines.length; i += 1) {
    if (i <= lastEnd) continue
    const raw = lines[i] ?? '',
      c = classAt(i),
      name = enclosingSymbolAt([raw], 1, style).name
    if (name === '(module)') continue
    const end = blockEnd(lines, i, brace),
      t0 = raw.trim()
    lastEnd = end
    lineSites.push({
      i,
      name,
      end,
      cls: c?.name ?? (lang === 'go' ? GO_RECV_RE.exec(t0)?.[1] : undefined),
      isPrivate:
        isNonPublicWord(identifierAt(t0, 0)) ||
        (lang === 'python' && name.startsWith('_')) ||
        privateMarks.some(p => p < i && (!c || p > c.start)),
      trpcProc: false,
    })
  }
  for (const site of structure?.sites ?? lineSites) {
    const { i, name, end, cls, isPrivate, trpcProc: isTrpcProc } = site,
      ast = tsAst?.facts.get(site) ?? null,
      c = classAt(i)
    // bracket-balanced: `{` / `}` inside a multi-line `@UseGuards(Policy({ .. }))` never truncates the group
    const deco = decoratorGroupStart(
      lines,
      i,
      c ? c.start : -1,
      24,
      brace,
      decoratorLineShape(lines, style, brace),
    )
    const isCtor = isConstructorMember(lang, name, cls)
    if (!isCtor) for (let k = deco; k <= end; k += 1) covered[k] = 1
    if (isCtor) continue
    const body = lines.slice(deco, end + 1),
      text = body.join('\n')
    let routeHint: string | undefined
    for (const { text: l } of decoratorTexts(lines, deco, i + 1)) {
      // multi-line `@Patch(\n ':id',\n)` spans joined
      const m = ROUTE_DECO_RE.exec(l)
      if (m) {
        const p = decoratorRoutePath(l, c?.prefix)
        if (p !== undefined)
          routeHint = `${(m[1] ?? m[2] ?? 'ANY').toUpperCase().replace('ROUTE', 'ANY').replace('ALL', 'ANY')} ${p}`
        break
      }
    }
    if (!routeHint && ast?.gql) routeHint = nestGqlOperationHint(ast.gql.kind, ast.gql.args, name) // same key as the SDL field
    if (
      !routeHint &&
      ast &&
      (isTrpcProc || ((ast.query || ast.mutation) && ast.mentionsProcedure))
    ) {
      const router = trpcRouterAt(i) ?? routerDir?.routerName ?? fileRes(f.rel)
      const proc = ast.objProp ? name : procedureKey(name)
      const mounted = ast.objProp ? undefined : trpcKeys.get(name) // split-file router key (`get: getEnvelopeRoute`)
      routeHint = `${ast.query && !ast.mutation ? 'GET' : 'POST'} /api/trpc/${mounted ?? `${router ? `${router}.` : ''}${proc}`}`
    }
    const appSegments = isHttpMethodExport(name) ? nextAppRouteSegments(f.rel) : undefined
    if (!routeHint && appSegments) {
      const isGroup = (s: string): boolean => s.length > 1 && s.startsWith('(') && s.endsWith(')')
      routeHint = `${name} ${joinPath(
        appSegments
          .filter(s => !isGroup(s))
          .map(normNextSeg)
          .join('/'),
      )}`
    }
    const mutatesRole = bodyMutatesRole(host, body)
    const policyClass =
      !!cls && (POLICY_CLASS_RE.test(cls) || (c?.ext ?? '').includes('BasePermission'))
    units.push({
      name,
      file: f.rel,
      lang,
      start: i + 1,
      end: end + 1,
      deco: deco + 1,
      ...(cls ? { cls } : {}),
      resource: cls ? normRes(cls) : routerDir?.resource || fileRes(f.rel),
      isPrivate,
      policyClass,
      isServerAction: useServer && !cls,
      mutatesRole,
      denySignal: opaqueDeny(lines.slice(i + 1, end + 1).join('\n'), lang),
      tokens: new Set(identifiersIn(text)),
      guards: [
        ...lineGuards.slice(deco, end + 1).flat(), // + balanced multi-line `@UseGuards(\n ..\n)` spans, joined
        ...(inDecoArgs
          ? multiLineUseGuardsSpans(lines, deco, i).flatMap(g =>
              detectGuards(g.text, lang, g.line + 1),
            )
          : []),
      ],
      ...(routeHint ? { routeHint } : {}),
      handlerLike:
        !policyClass &&
        (!!routeHint ||
          useServer ||
          isTrpcProc ||
          (cls ? HANDLER_CLASS_RE.test(cls) : isHandlerPath(f.rel))),
    })
  }
  const classGuards: Array<{ cls: string; g: Guard }> = []
  for (const c of classes) {
    const scoped = (i: number, gs: readonly Guard[]): void => {
      if (lang === 'ruby' && /\bskip_\w+|\b(?:if|unless):/.test(lines[i] ?? '')) return // conditional / skipped Rails filters prove no role
      const only = actionFilter(lines[i] ?? '', 'only'),
        except = actionFilter(lines[i] ?? '', 'except')
      for (const g of gs)
        classGuards.push({
          cls: c.name,
          g: { ...g, ...(only ? { only } : {}), ...(except ? { except } : {}) },
        })
    }
    for (let j = c.deco; j < c.start; j += 1) scoped(j, lineGuards[j] ?? []) // bracket-balanced class decorator group
    if (inDecoArgs)
      for (const g of multiLineUseGuardsSpans(lines, c.deco, c.start))
        scoped(g.line, detectGuards(g.text, lang, g.line + 1))
    for (let i = c.start + 1; i <= c.end; i += 1) {
      if (covered[i]) continue
      const ba = /\bbefore_action\s+:(\w+[!?]?)/.exec(lines[i] ?? '')
      const gs: Guard[] = ba
        ? [
            {
              kind: 'before_action',
              roles: rolesInName(ba[1]!),
              line: i + 1,
              action: ba[1]!,
              text: (lines[i] ?? '').trim(),
              refs: [bareRubyName(ba[1]!)],
            },
          ]
        : []
      scoped(i, [...gs, ...(lineGuards[i] ?? [])])
    }
  }
  return { file: f.rel, lang, units, classGuards }
}

/** JAX-RS resource methods -> routed units (Allman-style bodies the line parser misses become units); annotation guards only. */
export function applyJaxRsRoutes(
  host: PolicyUnitParseHost,
  parsed: ParsedFile[],
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
): void {
  const { detectGuards, normRes, opaqueDeny } = host
  const fileOf = new Map(files.map(f => [f.rel, f]))
  for (const b of collectJaxRsRoutes(files, syntaxOf)) {
    let p = parsed.find(x => x.file === b.file)
    if (!p) parsed.push((p = { file: b.file, lang: 'java', units: [], classGuards: [] }))
    // Java class-level guards are annotations ABOVE the class; body lines the class scan saw (Allman members) are member guards.
    const cg = p.classGuards
    for (let k = cg.length - 1; k >= 0; k -= 1)
      if (cg[k]!.cls === b.cls && cg[k]!.g.line > b.classLine) cg.splice(k, 1)
    // Overloads share `(name, cls)`: a binding names its own declaration line, never a sibling overload's unit.
    let u = p.units.find(x => x.name === b.symbol && x.cls === b.cls && x.start === b.start)
    if (u?.routeHint) continue // one route per handler unit (first binding wins)
    if (!u) {
      const f = fileOf.get(b.file),
        sf = f ? syntaxOf(f) : null // Java IR: constant branches, post-exit statements, text blocks
      const lines = maskDeadCode(f?.text ?? '', sf ?? 'lexical').split('\n'),
        span = lines.slice(b.deco - 1, b.end)
      const annotations = span.slice(0, b.start - b.deco + 1) // guards come only from standard annotations
      u = {
        name: b.symbol,
        file: b.file,
        lang: 'java',
        start: b.start,
        end: b.end,
        deco: b.deco,
        cls: b.cls,
        resource: normRes(b.cls),
        isPrivate: false,
        policyClass: false,
        handlerLike: true,
        isServerAction: false,
        mutatesRole: false,
        tokens: new Set(identifiersIn(span.join('\n'))),
        denySignal: opaqueDeny(lines.slice(b.start, b.end).join('\n'), 'java'),
        guards: annotations.flatMap((l, k) => detectGuards(l, 'java', b.deco + k)),
      }
      p.units.push(u)
    }
    u.routeHint = `${b.method} ${b.path}`
    u.handlerLike = true
  }
}

/** One extraction's view of its `PolicySyntaxSource`: each file is looked up (and tallied) once, never per call site. */
export interface PolicySyntaxReader {
  /** IR of a non-TS, non-C#, non-Java file; `null` for TS, C#, Java (line grammar) and unparsed files. */
  readonly syntaxOf: (f: RepoSourceFile) => ParsedSyntaxFile | null
  readonly coverage: () => PolicySyntaxCoverage
}
/** Bind `source` for one extraction over `files`; files with no policy grammar (`langOf` undefined) tally unsupported. */
export function policySyntaxReader(
  source: PolicySyntaxSource,
  files: readonly RepoSourceFile[],
  langOf: (ext: string) => PolicyLanguage | undefined,
): PolicySyntaxReader {
  const seen = new Map<string, ParsedSyntaxFile | null>()
  const tally = {
    parsed: 0,
    lineGrammar: 0,
    'unparsed.unsupported_language': 0,
    'unparsed.budget_exceeded': 0,
    'unparsed.parse_fault': 0,
  }
  const read = (f: RepoSourceFile): ParsedSyntaxFile | null => {
    const lang = langOf(f.ext)
    if (lang === undefined || lang === 'typescript' || lang === 'csharp') return null
    // Java stays on the line grammar: IR units span Allman bodies the line grammar never reads, and the pinned JAX-RS
    // body-guard contracts (annotation-only vs. body rights checks) disagree there until review settles one contract.
    if (lang === 'java') {
      tally.lineGrammar += 1
      return null
    }
    const sf = syntaxFileOf(source, f.rel, f.text)
    if (sf.kind === 'parsed') tally.parsed += 1
    else tally[`unparsed.${sf.reason}`] += 1
    return sf.kind === 'parsed' ? sf : null
  }
  return {
    syntaxOf: f => {
      if (seen.has(f.rel)) return seen.get(f.rel) ?? null
      const sf = read(f)
      seen.set(f.rel, sf)
      return sf
    },
    coverage: () => ({
      ...tally,
      'unparsed.unsupported_language':
        tally['unparsed.unsupported_language'] +
        files.filter(f => langOf(f.ext) === undefined).length,
    }),
  }
}
