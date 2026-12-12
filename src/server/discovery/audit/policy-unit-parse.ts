/**
 * Handler-unit parser of the policy model (`policy-model-extractor.ts`): splits one live-code source file into classes,
 * handler units (with route hints, role-write and deny signals) and class-level guards, and binds JAX-RS resource
 * methods. The extractor's pinned guard grammar, resource normalizer and deny grammar arrive through `PolicyUnitParseHost`.
 */
import {
  enclosingSymbolAt,
  identifiersIn,
  jsDeclarations,
  type RepoSourceFile,
  type SymbolStyle,
} from './data-access-obligations.ts'
import {
  blockEnd,
  decoratorRoutePath,
  stripStrings,
  trpcProcedureEnd,
} from './policy-callee-guards.ts'
import { maskDeadCode } from './dead-code-mask.ts'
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
  chainDeclAt,
  isRouteLine,
  joinPath,
  resKey,
  trpcRouterDirInfo,
  trpcRouterName,
} from './policy-surface-cohorts.ts'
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
  readonly TS_MULTILINE_METHOD_RE: RegExp
  readonly CONTROL_KW_RE: RegExp
  readonly isHandlerPath: (rel: string) => boolean
  readonly CLASS_RE: RegExp
  readonly POLICY_CLASS_RE: RegExp
  readonly HANDLER_CLASS_RE: RegExp
  readonly WRITE_VERB_RE: RegExp
}
/** `only:` / `except:` (Rails) and `->only([...])` / `->except([...])` (Laravel) action filters on a class-level guard. */
function actionFilter(text: string, key: 'only' | 'except'): string[] | undefined {
  const m = (
    key === 'only' ? /\bonly(?::\s*|\(\s*)\[?([^\]\n)]*)/ : /\bexcept(?::\s*|\(\s*)\[?([^\]\n)]*)/
  ).exec(text)
  return m ? identifiersIn(m[1] ?? '').map(s => s.toLowerCase()) : undefined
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
const CTOR_NAMES: ReadonlySet<string> = new Set([
  'constructor',
  '__construct',
  'initialize',
  '__init__',
  'init',
  'new',
])
const GENERIC_STEMS: ReadonlySet<string> = new Set([
  'route',
  'routes',
  'index',
  'handler',
  'handlers',
  'controller',
  'views',
  'api',
  'router',
  'page',
  'actions',
  'main',
])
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
const GQL_DECO_RE = /@(Mutation|Query)\s*\(((?:[^()]|\([^()]*\))*)\)/
const TRPC_ROUTER_DECL_RE = // `const xRouter = router({` or an inline nested sub-router property `settings: router({` (BH21-02)
  /(?:\b(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=|^\s*([A-Za-z_$]\w*)\s*:)\s*(?:createTRPCRouter|createRouter|t\.router|router)\s*\(\s*\{/
const NEXT_DYNAMIC_SEG_RE = /^\[\[?(?:\.\.\.)?[^\]]+\]\]?$/
const NEXT_VERBS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
const normNextSeg = (s: string): string => (NEXT_DYNAMIC_SEG_RE.test(s) ? ':id' : s)
function fileRes(rel: string): string {
  const parts = rel.split('/'),
    stem = (parts[parts.length - 1] ?? '')
      .replace(/\.[^.]+$/, '')
      .replace(
        /[._-]?(?:controller|handlers?|router|routes?|views?|resolver|api|endpoints?|actions?|procedures?|service)$/i,
        '',
      )
  return resKey(
    !stem || GENERIC_STEMS.has(stem.toLowerCase()) ? (parts[parts.length - 2] ?? stem) : stem,
  )
}

/** One handler-unit candidate: 0-based declaration line / end line, enclosing class (or Go receiver type) and visibility. */
interface UnitSite {
  readonly i: number
  readonly name: string
  readonly end: number
  readonly cls: string | undefined
  readonly isPrivate: boolean
  /** Declaration line of a TS chained builder head (`client.schema(..).action(..)`), else `null`. */
  readonly chainLine: number | null
  readonly trpcProc: boolean
}
/** Non-TS file structure read from the polyglot IR (C61 Wave 2d): class spans, unit-level functions and dead lines. */
interface SyntaxStructure {
  readonly classes: ReadonlyArray<{ name: string; start: number; end: number; ext: string }>
  readonly sites: readonly UnitSite[]
  /** 0-based lines that never run (after an unconditional exit, constant-false branches) or hold only string content. */
  readonly deadLines: ReadonlySet<number>
}
const lastSegment = (name: string): string => name.split(/::|[.\\]/).at(-1) ?? name
/** Ruby predicate / bang method suffix: unit keys stay the bare identifier, as the line grammar and policy keys read it. */
const unitName = (lang: ParsedSyntaxFile['lang'], name: string): string =>
  lang === 'ruby' ? name.replace(/[?!]$/, '') : name
/** Go receiver `*T`, `T[K]`, `pkg.T` -> `T`. */
const receiverType = (typeText: string | null): string | undefined =>
  typeText === null
    ? undefined
    : lastSegment(typeText.replace(/^[*&\s]+/, '').replace(/\[.*$/, '')) || undefined
const lineSpan = (from: number, to: number): number[] =>
  Array.from({ length: Math.max(0, to - from + 1) }, (_, k) => from + k)
const isBareString = (e: Expr): boolean =>
  e.kind === 'string' ||
  e.kind === 'template' ||
  (e.kind === 'opaque' && /string/.test(e.grammarType))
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
    if (s.kind === 'opaque' && /string/.test(s.grammarType))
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
    if (m.kind === 'opaque' && /string/.test(m.grammarType))
      for (const l of lineSpan(m.span.startLine, m.span.endLine)) out.add(l - 1)
    deadDeclLines(m, out)
  }
}
const isStringContent = (e: Expr): boolean => e.kind === 'opaque' && /string/.test(e.grammarType)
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
const VISIBILITY_SECTION_RE = /^(?:private|protected)$/ // Ruby visibility sections are bare method calls the IR keeps opaque
/** Classes, unit-level functions (top level + type members; never function-local) and dead lines of one parsed file. */
function syntaxStructure(sf: ParsedSyntaxFile, text: string): SyntaxStructure {
  const classes: Array<{ name: string; start: number; end: number; ext: string }> = [],
    sites: UnitSite[] = [],
    deadLines = new Set<number>()
  const walk = (
    decls: readonly Decl[],
    cls: string | undefined,
    form: TypeForm | undefined,
  ): void => {
    let sectionPrivate = false
    for (const d of decls) {
      deadDeclLines(d, deadLines)
      if (d.kind === 'opaque') {
        const word = text.slice(d.span.startOffset, d.span.endOffset).trim()
        if (sf.lang === 'ruby' && VISIBILITY_SECTION_RE.test(word)) sectionPrivate = true
        else if (sf.lang === 'ruby' && word === 'public') sectionPrivate = false
        continue
      }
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
          d.modifiers.some(m => VISIBILITY_SECTION_RE.test(m)) ||
          (sf.lang === 'python' && d.name.startsWith('_')) ||
          sectionPrivate,
        chainLine: null,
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
 * PHP text with its top-level `return` / `throw` statements blanked, so the text mask never reads the hoisted
 * declarations after them as dead (the IR dead lines still mask the non-hoisted top-level statements that follow).
 */
function hoistingExitsHidden(sf: ParsedSyntaxFile, text: string): string {
  if (sf.lang !== 'php') return text
  const exits = sf.topLevel.filter(s => s.kind === 'return' || s.kind === 'throw')
  return exits.reduce(
    (t, s) =>
      t.slice(0, s.span.startOffset) +
      t.slice(s.span.startOffset, s.span.endOffset).replace(/[^\n]/g, ' ') +
      t.slice(s.span.endOffset),
    text,
  )
}
/** Live-code lines of a parsed non-TS file: IR dead lines blanked; C-family languages also keep the brace-aware mask. */
function syntaxLiveLines(
  sf: ParsedSyntaxFile,
  text: string,
  deadLines: ReadonlySet<number>,
): string[] {
  const indentOnly = sf.lang === 'python' || sf.lang === 'ruby' // `"""` / `=begin` / `#` lexing is not C-family
  const lines = (indentOnly ? text : maskDeadCode(hoistingExitsHidden(sf, text))).split('\n')
  return lines.map((l, k) => (deadLines.has(k) || (indentOnly && /^\s*#/.test(l)) ? '' : l))
}

interface ClassInfo {
  readonly name: string
  readonly start: number
  readonly end: number
  readonly ext: string
  readonly deco: number
  readonly prefix: string | undefined
}

function multiLineTsMethodName(
  host: PolicyUnitParseHost,
  lines: readonly string[],
  i: number,
): string | undefined {
  const { TS_MULTILINE_METHOD_RE, CONTROL_KW_RE } = host
  const m = TS_MULTILINE_METHOD_RE.exec(lines[i] ?? '')
  if (!m || CONTROL_KW_RE.test(m[1]!)) return undefined
  for (let j = i + 1; j < lines.length && j - i <= 10; j += 1) {
    const t = stripStrings(lines[j] ?? '').trim()
    if (t.includes('{')) return m[1]
    if (t.endsWith(';')) return undefined
  }
  return undefined
}

/**
 * Split one source file into classes, handler units and class guards. `syntax` is the file's polyglot IR (non-TS files
 * under a `syntax_index` source): classes, unit spans, receivers, visibility and dead lines then come from the IR;
 * `null` keeps the line grammar (TypeScript, or a non-TS file whose caller attached no grammar host).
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
  const structure = syntax ? syntaxStructure(syntax, f.text) : null
  const lines =
      syntax && structure
        ? syntaxLiveLines(syntax, f.text, structure.deadLines)
        : maskDeadCode(f.text).split('\n'),
    brace = lang !== 'python' && lang !== 'ruby',
    style = STYLE[lang] // live code only: dead / post-exit guards & denies never count
  // Route-registration lines bind their guards to the registered handler (see `collectRoutes`), not to the enclosing function.
  const lineGuards = lines.map((l, i) =>
    isRouteLine(l) ? [] : detectGuards(l, lang, i + 1, ...lineGuardContext(lines, i)),
  )
  const classes: ClassInfo[] = []
  for (const k of structure?.classes ?? []) {
    const deco = classDecoratorGroupStart(lines, k.start, brace, style)
    classes.push({ ...k, deco, prefix: classDecoratorRoutePrefix(lines, deco, k.start) })
  }
  if (!structure)
    lines.forEach((l, i) => {
      const m = CLASS_RE.exec(l.replace(/\bclass\s+(?:\w+::)+/, 'class ')) // Ruby `class A::B::C` -> `C`
      if (!m || (lang === 'typescript' && /^\s*\*|\/\//.test(l))) return
      const deco = classDecoratorGroupStart(lines, i, brace, style),
        prefix = classDecoratorRoutePrefix(lines, deco, i)
      classes.push({
        name: m[1]!,
        start: i,
        end: blockEnd(lines, i, brace),
        ext: m[2] ?? '',
        deco,
        prefix,
      })
    })
  const classAt = (i: number): ClassInfo | undefined =>
    classes.filter(c => c.start < i && i <= c.end).sort((a, b) => b.start - a.start)[0]
  const privateMarks = // line grammar only: IR visibility sections arrive on each `UnitSite`
    lang === 'ruby' && !structure
      ? lines.flatMap((l, i) => (/^\s*(?:private|protected)\s*$/.test(l) ? [i] : []))
      : []
  const useServer = /^\s*['"]use server['"]/m.test(f.text)
  const trpcRouters: Array<{ name: string; start: number; end: number }> = []
  if (lang === 'typescript') {
    lines.forEach((l, i) => {
      const m = TRPC_ROUTER_DECL_RE.exec(l)
      if (m)
        trpcRouters.push({
          name: m[1] ? trpcRouterName(m[1]) : m[2]!,
          start: i,
          end: blockEnd(lines, i, true),
        })
    })
  }
  const trpcRouterAt = (i: number): string | undefined =>
    trpcRouters
      .filter(r => r.start < i && i <= r.end) // outermost first:
      .sort((a, b) => a.start - b.start)
      .map(r => r.name)
      .join('.') || undefined // `project.settings` (BH21-02)
  const routerDir = lang === 'typescript' ? trpcRouterDirInfo(f.rel) : undefined
  const units: Unit[] = [],
    covered = new Uint8Array(lines.length),
    astDecls = lang === 'typescript' ? jsDeclarations(lines) : []
  const inDecoArgs = lang === 'typescript' ? decoratorArgSpanLines(lines) : undefined
  const lineSites: UnitSite[] = []
  for (let i = 0, lastEnd = -1; !structure && i < lines.length; i += 1) {
    if (i <= lastEnd || inDecoArgs?.[i]) continue // nested decorator properties (`authPrincipals: {`) are never handlers
    const raw = lines[i] ?? '',
      c = classAt(i),
      ast = /^\s*@/.test(raw) ? undefined : astDecls.find(d => (d.nameLine ?? d.line) === i + 1)
    let name = ast?.name ?? enclosingSymbolAt([raw], 1, style).name
    if (name === '(module)' && lang === 'typescript' && c)
      name = multiLineTsMethodName(host, lines, i) ?? '(module)'
    if (
      name === '(module)' ||
      (lang === 'typescript' && /^\s*(?:if|for|while|switch|catch|return)\b/.test(raw))
    )
      continue
    const chainHead =
      lang === 'typescript' && !c && /^\s*\??\./.test(raw) ? chainDeclAt(lines, i) : undefined // `client.schema(..).action(..)`
    if (chainHead) name = chainHead.name
    const isTrpcProc = lang === 'typescript' && /\b\w*procedure\b/i.test(raw)
    const end = Math.max(
      isTrpcProc ? trpcProcedureEnd(lines, i) : blockEnd(lines, i, brace),
      (ast?.endLine ?? 0) - 1,
    )
    lastEnd = end
    const t0 = raw.trim()
    lineSites.push({
      i,
      name,
      end,
      cls: c?.name ?? (lang === 'go' ? GO_RECV_RE.exec(t0)?.[1] : undefined),
      isPrivate:
        /^(?:private|protected)\b|^#/.test(t0) ||
        (lang === 'python' && name.startsWith('_')) ||
        privateMarks.some(p => p < i && (!c || p > c.start)),
      chainLine: chainHead?.line ?? null,
      trpcProc: isTrpcProc,
    })
  }
  for (const {
    i,
    name,
    end,
    cls,
    isPrivate,
    chainLine,
    trpcProc: isTrpcProc,
  } of structure?.sites ?? lineSites) {
    const raw = lines[i] ?? '',
      c = classAt(i)
    // bracket-balanced: `{` / `}` inside a multi-line `@UseGuards(Policy({ .. }))` never truncates the group
    const deco = decoratorGroupStart(
      lines,
      chainLine ?? i,
      c ? c.start : -1,
      24,
      brace,
      decoratorLineShape(lines, style, brace),
    )
    const isCtor = CTOR_NAMES.has(name)
    if (!isCtor) for (let k = deco; k <= end; k += 1) covered[k] = 1
    if (isCtor) continue
    const body = lines.slice(deco, end + 1),
      text = body.join('\n'),
      t0 = raw.trim()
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
    if (!routeHint && lang === 'typescript' && deco < i) {
      const gqlM = GQL_DECO_RE.exec(lines.slice(deco, i).join('\n'))
      if (gqlM) routeHint = nestGqlOperationHint(gqlM[1]!, gqlM[2] ?? '', name) // same key as the SDL field
    }
    if (
      !routeHint &&
      lang === 'typescript' &&
      (isTrpcProc || (/\.(?:mutation|query)\s*\(/.test(text) && /procedure/i.test(text)))
    ) {
      const isQueryOnly = /\.query\s*\(/.test(text) && !/\.mutation\s*\(/.test(text)
      const router = trpcRouterAt(i) ?? routerDir?.routerName ?? fileRes(f.rel)
      const isObjProp = /^\s*([A-Za-z_$]\w*)\s*:/.exec(raw)?.[1] === name
      const proc = isObjProp ? name : name.replace(/(?:Route|Procedure)$/, '') || name
      const mounted = isObjProp ? undefined : trpcKeys.get(name) // split-file router key (`get: getEnvelopeRoute`)
      routeHint = `${isQueryOnly ? 'GET' : 'POST'} /api/trpc/${mounted ?? `${router ? `${router}.` : ''}${proc}`}`
    }
    if (!routeHint && NEXT_VERBS.has(name) && /(?:^|\/)app\/(.*)\/route\.\w+$/.test(f.rel)) {
      routeHint = `${name} ${joinPath(
        /(?:^|\/)app\/(.*)\/route\.\w+$/
          .exec(f.rel)![1]!
          .split('/')
          .filter(s => !/^\(.*\)$/.test(s))
          .map(normNextSeg)
          .join('/'),
      )}`
    }
    const mutatesRole = bodyMutatesRole(host, body)
    const policyClass = !!cls && (POLICY_CLASS_RE.test(cls) || /BasePermission/.test(c?.ext ?? ''))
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
          /procedure/i.test(t0) ||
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
              refs: [ba[1]!.replace(/[!?]$/, '')],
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
  const textOf = new Map(files.map(f => [f.rel, f.text]))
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
      const lines = maskDeadCode(textOf.get(b.file) ?? '').split('\n'),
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
