/**
 * Track d `$0` advisory entrypoint -> guard -> handler input key -> sink index: ONE deterministic JSONL doc
 * (`/kovo-shared/entrypoint-sink-index.jsonl`, also `kovo index <repo-dir>`) a white-box worker slices with `rg` / `jq`
 * from turn 1. A pure projection of what the session static pass ALREADY holds: the policy walk's files (TS / JS through
 * the TS parser), the run's C61 polyglot IR (`parsedFiles()`, never a second grammar parse) and, when the policy model
 * was built, its guards / unguarded-sibling leads. Row kinds (sorted by file, line): `entrypoint` (syntax only: a call
 * with a `/`-path literal first argument and a callable-shaped last positional argument (keyword arguments never name
 * the handler), a bare call listed in a module-level list literal with a string pattern first (route tables such as
 * `urlpatterns = [path('a/', views.h)]`), a `/`-path annotation / decorator, a route-shaped
 * method decorator / annotation inside a decorated class (`@Get(':id')`, `@Query(() => T)`), or a GraphQL root-type
 * resolver map member; plus, with `origin` naming the source, `rfc9110_export` = a top-level exported function /
 * const-arrow named exactly by an RFC 9110 method (`export async function GET`; no generic exported-callable sniffing)
 * and `policy_handler` = a policy-model guard / lead handler `(file, enclosingSymbol)` the index's walk defines but no
 * syntax row names, promoted before the reach walk (registration unobserved: never `unguarded_in_scope`);
 * `chain` = the registration's middle arguments / sibling decorators as written,
 * `authGuardObserved` = the structural pre-login fact (`guarded` / `unguarded_in_scope` / `unknown`; `authGuardFacts`
 * in `surface-entrypoint-sink-multihop.ts`),
 * `siblingOnlyChain` = chain entries a same-file sibling carries and this one lacks; `policyGuards` = `null` when the
 * policy model degraded (unknown, never a false empty complement); `reachableSinks` = the transitive external-call walk,
 * `surface-entrypoint-sink-multihop.ts`), `handlerAt` / `inputKeys` = the handler definition (cross-file through the
 * call graph's import resolution) and the literal keys read off its formal parameters (`surface-handler-input-keys.ts`),
 * `guard`, `unguarded_sibling` (both only from a built policy model) and `sink` (structurally external call sites: `external_import` /
 * `external_global`, no API wordlist; plus the policy model's `role_write`). Advisory only: rows never seed obligations
 * or premises. Bounded by the caller's `maxBytes` (the registered `ENTRYPOINT_SINK_INDEX_MAX_BYTES` in
 * `core/budgets/run-safety-budgets-whitebox.ts`; a `truncated` trailer row) and the caller's deadline (`filesSkipped`). */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript-v6'
import { isCrudMutationMethod } from '../core/http/crud-methods.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../core/scratch/shared-plane-files.ts'
import type { RepoSourceFile } from './audit/data-access-obligations.ts'
import {
  authGuardFacts,
  createCallGraph,
  push as pushTo,
  type AuthGuardObserved,
  type CallGraph,
  type MountDerive,
  type MountEntry,
  type MountLayer,
  type ReachableSink,
} from './surface-entrypoint-sink-multihop.ts'
import {
  createHandlerInputKeys,
  type HandlerInputKeys,
  type HandlerInputs,
} from './surface-handler-input-keys.ts'
import type { Expr, ParsedSyntaxFile } from './syntax/polyglot-ir.ts'

/** The index doc name (staged in the run scratch root, published onto the run-shared plane). */
export const ENTRYPOINT_SINK_INDEX_DOC = 'entrypoint-sink-index.jsonl'

type Fam = 'js' | ParsedSyntaxFile['lang']
const GRAPHQL_ROOTS: ReadonlySet<string> = new Set(['Query', 'Mutation', 'Subscription'])
const TS_EXTS: ReadonlySet<string> = new Set('.ts .mts .cts .tsx .js .mjs .cjs .jsx'.split(' '))
const scriptKind = (ext: string): ts.ScriptKind => {
  if (!ext.includes('t')) return ts.ScriptKind.JSX // JSX parses plain JS too
  return ext.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
}
const ROW_KINDS = 'entrypoint guard unguarded_sibling sink'.split(' ')

type Row<K extends string, F> = Readonly<{ kind: K; at: string; symbol: string } & F>
type Strs = readonly string[]
/** Where an entrypoint row came from: a registration / decorator / resolver map, an RFC 9110 verb export, a policy handler. */
type EntryOrigin = 'registration' | 'rfc9110_export' | 'policy_handler'
type EntryFields = {
  origin: EntryOrigin
  hint: string
  chain: Strs
  policyGuards: Strs | null
  siblingOnlyChain: Strs
}
type EntryReach = {
  unguardedAmongGuarded: boolean
  authGuardObserved: AuthGuardObserved
  reachableSinks: readonly ReachableSink[]
  /** The resolved handler definition (`file:line`, cross-file through imports) and its formal-rooted literal keys. */
  handlerAt: string | null
  inputKeys: Strs
}
export type EntrypointSinkRow =
  | Row<'entrypoint', EntryFields & EntryReach>
  | Row<'guard', { guardKind: string; roles: Strs; hint: string | null }>
  | Row<'unguarded_sibling', { hint: string; guardedSiblings: Strs; reason: string }>
  | Row<'sink', { sinkKind: string; callee: string }>

/** A located guard / lead anchor in one handler (`enclosingSymbol` names the handler it sits in). */
interface GuardAnchor {
  readonly file: string
  readonly line: number
  readonly enclosingSymbol: string
  readonly routeHint?: string
}
/** The guard facts the index reads from a policy stage: guarded handlers and unguarded-sibling leads. */
interface EntrypointGuardFacts {
  readonly rules: readonly (GuardAnchor & { readonly role: string; readonly guardKind: string })[]
  readonly missingGuardLeads: readonly (GuardAnchor & {
    readonly operationHint: string
    readonly guardedSiblings: readonly string[]
    readonly reason: string
  })[]
}

export interface EntrypointSinkIndexInput {
  /** The policy walk's admitted source files (TypeScript / JavaScript are read here). */
  readonly files: readonly RepoSourceFile[]
  /** The run's polyglot IR (`PolyglotSyntaxIndex.parsedFiles()`): the files the session already lowered. */
  readonly syntaxFiles: readonly ParsedSyntaxFile[]
  /**
   * The guard facts of the run's policy stage, read structurally (only the fields below, so the index never depends on
   * the policy model's producer); `null` when that stage degraded or is absent (guard rows / complements are omitted,
   * never faked).
   */
  readonly policy: EntrypointGuardFacts | null
  readonly maxBytes: number
  /** Deadline / abort probe, checked before each file (skipped files are counted, never silent). */
  readonly shouldStop: () => boolean
}

/** The serialized doc (`text`, JSONL) and its counts-only telemetry. */
export interface EntrypointSinkIndex {
  readonly text: string
  readonly counts: Readonly<Record<string, number>>
}

type Site = Pick<MountEntry, 'receiver' | 'method' | 'path' | 'scope'>
type Entry = MountEntry & { hint: string; origin: EntryOrigin }
type Unplaced = EntrypointSinkRow extends infer R
  ? R extends unknown
    ? Omit<R, 'at'>
    : never
  : never
interface Acc {
  readonly entries: Entry[]
  readonly rows: { file: string; line: number; row: Unplaced }[]
  readonly inputs: HandlerInputKeys
  readonly graph: CallGraph
  /** Keyed `file\0receiver`. */
  readonly layers: Map<string, MountLayer[]>
  readonly derives: Map<string, MountDerive[]>
  /** Every symbol the walk defines, keyed `file\0lastSegment` (the policy-handler promotion's existence check). */
  readonly defs: Set<string>
}
/** A layer written as a function literal or a non-reference expression (never a same-file receiver name). */
const INLINE = '<inline>'
const lastSeg = (s: string): string => s.slice(s.lastIndexOf('.') + 1)
const isPath = (s: string | null | undefined): s is string => !!s && s.startsWith('/')
const pushRow = (acc: Acc, file: string, line: number, row: Unplaced): void =>
  void acc.rows.push({ file, line, row })
const defKey = (file: string, symbol: string): string => `${file}\0${lastSeg(symbol)}`
/** An RFC 9110 method name written exactly (upper case): the replay-safe reads plus the CRUD write verbs. */
const isRfc9110Verb = (name: string): boolean =>
  canonicalMethod(name) === name && (isReplaySafeReadMethod(name) || isCrudMutationMethod(name))

/** One file's recorders: `alias` resolves a callee's first segment (`cp.exec` -> `child_process.exec`). */
function noter(acc: Acc, file: string, alias: ReadonlyMap<string, string>) {
  const head = (text: string): string => {
    const dot = text.indexOf('.')
    return dot === -1 ? text : text.slice(0, dot)
  }
  const canon = (text: string): string => {
    const mod = alias.get(head(text))
    return mod === undefined ? text : mod + text.slice(head(text).length)
  }
  return {
    /** A call / constructor site; the graph classifies it (repo-internal edge or structurally external sink). */
    call(line: number, sym: string | null, rawCallee: string, ctor: boolean): void {
      const raw = rawCallee.replaceAll('::', '.')
      const imported = alias.has(head(raw))
      const from = sym ?? '<module>'
      acc.graph.call({
        file,
        from,
        line,
        raw,
        canon: `${ctor ? 'new.' : ''}${canon(raw)}`,
        imported,
      })
    },
    entry(line: number, symbol: string, hint: string, chain: string[], site: Site): void {
      const imported = alias.has(head(symbol))
      acc.entries.push({
        file,
        line,
        symbol,
        handler: canon(symbol),
        hint,
        chain,
        imported,
        origin: 'registration',
        ...site,
      })
    },
    /** A top-level export named by an RFC 9110 method: the handler is the export itself, no registration chain. */
    verbExport(line: number, verb: string): void {
      const site = { receiver: null, method: verb, path: null, scope: [] }
      const at = { file, line, symbol: verb, handler: verb, hint: `export ${verb}`, chain: [] }
      acc.entries.push({ ...at, imported: false, origin: 'rfc9110_export', ...site })
    },
    /** Middleware on `receiver`: imported names are cross-file mounts, local plain names same-file receivers. */
    layer(line: number, receiver: string | null, names: string[], ordered: boolean): void {
      if (receiver === null || names.length === 0) return
      const mounts = names.filter(n => alias.has(head(n))).map(canon)
      const locals = names.filter(n => n !== INLINE && !alias.has(head(n)) && !n.includes('.'))
      pushTo(acc.layers, `${file}\0${receiver}`, { line, ordered, names, mounts, locals })
    },
    derive(line: number, child: string | null, parent: string | null, names: string[]): void {
      if (child !== null && parent !== null && child !== parent)
        pushTo(acc.derives, `${file}\0${child}`, { line, parent, names })
    },
    def(symbol: string): void {
      acc.defs.add(defKey(file, symbol))
      acc.graph.def(file, symbol)
    },
    bind: (name: string | null): void => void (name !== null && acc.graph.bind(file, name)),
  }
}
/**
 * Route-shaped decorator / annotation arguments: none, string literals, function thunks (`() => T`) or option maps, and
 * (when `needsString`) at least one string. Structural only: a guard decorator naming a class / constant never matches.
 */
function routeShaped<A>(
  args: readonly A[],
  str: (a: A) => string | null,
  inert: (a: A) => boolean,
  needsString: boolean,
): boolean {
  return (
    args.every(a => str(a) !== null || inert(a)) &&
    (!needsString || args.some(a => str(a) !== null))
  )
}
const joinRoute = (prefix: string | null, path: string | null, fallback: string): string =>
  [prefix, path].filter(Boolean).join('/') || fallback
/** Go package name of an import path (`github.com/x/jwt/v5` -> `jwt`); other languages keep the source as written. */
function irModule(lang: Fam, source: string): string {
  const segs = source.split('/')
  const last = segs.at(-1) ?? source
  if (lang !== 'go') return source
  return /^v\d+$/.test(last) && segs.length > 1 ? (segs.at(-2) ?? last) : last
}

// ---- TypeScript / JavaScript (TS parser over the policy walk's files) ----------------------------------------------
function tsText(e: ts.Node): string | null {
  if (ts.isIdentifier(e)) return e.text
  if (!ts.isPropertyAccessExpression(e)) return ts.isCallExpression(e) ? tsText(e.expression) : null
  const head = tsText(e.expression)
  return head === null ? null : `${head}.${e.name.text}`
}
const tsStr = (e: ts.Node | undefined): string | null =>
  e && (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) ? e.text : null
const tsFn = (e: ts.Node): boolean => ts.isArrowFunction(e) || ts.isFunctionExpression(e)
/** Callable-shaped handler syntax (function, reference, factory call, array callable); literals (`s.split('/', 1)`) never. */
const tsCallable = (e: ts.Node): boolean =>
  tsFn(e) ||
  ts.isIdentifier(e) ||
  ts.isPropertyAccessExpression(e) ||
  ts.isCallExpression(e) ||
  ts.isArrayLiteralExpression(e)
const tsName = (n: ts.Node | undefined): string | null =>
  n && (ts.isIdentifier(n) || ts.isStringLiteral(n)) ? n.text : null
const jsModule = (m: string): string => m.replace(/^node:/, '')
/** Callable-shaped arguments as layer names (function literals / unnamed expressions are `INLINE`). */
const tsLayers = (args: readonly ts.Expression[]): string[] =>
  args.filter(tsCallable).flatMap(tsRefs)
/** A layer expression's names: a call's callee plus its reference arguments (`UseGuards(SessionGuard)`). */
function tsRefs(e: ts.Expression): string[] {
  if (tsFn(e)) return [INLINE]
  if (ts.isArrayLiteralExpression(e)) return tsLayers(e.elements)
  const isRef = (a: ts.Expression): boolean =>
    ts.isIdentifier(a) || ts.isPropertyAccessExpression(a)
  const refs = ts.isCallExpression(e) ? e.arguments.filter(isRef).map(a => tsText(a) ?? INLINE) : []
  return [tsText(e) ?? INLINE, ...refs]
}
/** A dotted registration / decorator name's receiver (`app.get` -> `app`); `null` for a bare name. */
const receiverOf = (name: string | null): string | null =>
  name?.includes('.') ? name.slice(0, name.lastIndexOf('.')) : null
/** A top-level statement's named-export RFC 9110 verb handlers (function declarations with a body, const function literals). */
function tsVerbExports(s: ts.Statement): ts.Identifier[] {
  const mods = (ts.canHaveModifiers(s) ? (ts.getModifiers(s) ?? []) : []).map(m => m.kind)
  if (!mods.includes(ts.SyntaxKind.ExportKeyword) || mods.includes(ts.SyntaxKind.DefaultKeyword))
    return []
  const decls = ts.isVariableStatement(s) ? s.declarationList.declarations : []
  const literal = (d: ts.VariableDeclaration): boolean => !!d.initializer && tsFn(d.initializer)
  const consts = decls.flatMap(d => (ts.isIdentifier(d.name) && literal(d) ? [d.name] : []))
  const fn = ts.isFunctionDeclaration(s) && s.body && s.name ? [s.name] : []
  return [...fn, ...consts].filter(n => isRfc9110Verb(n.text))
}

function tsFile(f: RepoSourceFile, acc: Acc): void {
  const sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, false, scriptKind(f.ext))
  const line = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const alias = new Map<string, string>()
  const note = noter(acc, f.rel, alias)
  /** `cls` = the class whose direct member `n` is (the parser sets no parent pointers). */
  const visit = (
    n: ts.Node,
    sym: string | null,
    cls: ts.ClassLikeDeclaration | null = null,
  ): void => {
    let next = sym
    acc.inputs.tsNode(f.rel, sym, n, sf)
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      const mod = jsModule(n.moduleSpecifier.text)
      const nb = n.importClause?.namedBindings
      if (n.importClause?.name) alias.set(n.importClause.name.text, mod)
      if (nb && ts.isNamespaceImport(nb)) alias.set(nb.name.text, mod)
      else
        for (const e of nb?.elements ?? [])
          alias.set(e.name.text, `${mod}.${tsName(e.propertyName ?? e.name)}`)
    } else if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = n.initializer
      const req =
        ts.isCallExpression(init) && tsText(init.expression) === 'require'
          ? tsStr(init.arguments[0])
          : null
      if (ts.isIdentifier(n.name)) note.bind(n.name.text)
      if (req !== null && ts.isIdentifier(n.name)) alias.set(n.name.text, jsModule(req))
      else if (req !== null && ts.isObjectBindingPattern(n.name))
        for (const el of n.name.elements) {
          const local = tsName(el.name)
          if (local !== null)
            alias.set(local, `${jsModule(req)}.${tsName(el.propertyName) ?? local}`)
        }
      if (ts.isIdentifier(n.name) && tsFn(init)) note.def((next = n.name.text))
      if (ts.isIdentifier(n.name) && ts.isCallExpression(init))
        if (ts.isPropertyAccessExpression(init.expression))
          note.derive(
            line(n),
            n.name.text,
            tsText(init.expression.expression),
            tsLayers(init.arguments),
          )
    } else if (ts.isClassDeclaration(n) && n.name) {
      note.def(n.name.text)
      note.bind(n.name.text)
    } else if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name) {
      next = tsName(n.name) ?? sym
      if (next !== null) note.def(next)
      if (next !== null) tsDecoratorEntries(n, cls, next, line(n), note)
    } else if (ts.isPropertyAssignment(n) && GRAPHQL_ROOTS.has(tsName(n.name) ?? '')) {
      if (ts.isObjectLiteralExpression(n.initializer)) {
        for (const m of n.initializer.properties) {
          const symbol = `${tsName(n.name)}.${tsName(m.name)}`
          const site = { receiver: null, method: 'graphql', path: null, scope: [] }
          if (tsName(m.name) !== null) note.entry(line(m), symbol, `graphql ${symbol}`, [], site)
          ts.forEachChild(m, c => visit(c, symbol))
        }
        return
      }
    } else if (ts.isParameter(n) || ts.isBindingElement(n)) {
      note.bind(tsName(n.name))
    } else if (ts.isNewExpression(n)) {
      const callee = tsText(n.expression)
      if (callee !== null) note.call(line(n), sym, callee, true)
    } else if (ts.isCallExpression(n)) {
      const callee = tsText(n.expression)
      const args = n.arguments
      const last = args.at(-1)
      if (callee !== null) note.call(line(n), sym, callee, false)
      const member = ts.isPropertyAccessExpression(n.expression) ? n.expression : null
      const routed = member !== null && isPath(tsStr(args[0]))
      if (member !== null && !routed && tsStr(args[0]) === null)
        note.layer(line(n), tsText(member.expression), tsLayers(args), true)
      if (callee !== null && member && routed && last && args.length > 1 && tsCallable(last)) {
        const hint = `${lastSeg(callee)} ${tsStr(args[0])}`
        const chain = args.slice(1, -1).flatMap(a => tsText(a) ?? [])
        const wrapped = ts.isCallExpression(last) || ts.isArrayLiteralExpression(last)
        const extras = args
          .slice(1, -1)
          .flatMap(a => (ts.isCallExpression(a) ? tsRefs(a).slice(1) : []))
        const scope = [...(wrapped ? tsRefs(last) : []), ...extras]
        const site = { receiver: tsText(member.expression), method: lastSeg(callee), scope }
        const at = { ...site, path: tsStr(args[0]) }
        note.entry(line(n), tsFn(last) ? hint : (tsText(last) ?? hint), hint, chain, at)
        if (tsFn(last)) {
          visit(n.expression, sym)
          for (const a of args) visit(a, a === last ? hint : sym)
          return
        }
      }
    }
    ts.forEachChild(n, c => visit(c, next, ts.isClassLike(n) ? n : null))
  }
  visit(sf, null)
  for (const s of sf.statements) for (const v of tsVerbExports(s)) note.verbExport(line(v), v.text)
}

/**
 * A decorated method's entrypoints: every `/`-path decorator, else (inside a class carrying a call decorator, e.g.
 * `@Controller('users')` / `@Resolver(() => T)`) the first route-shaped decorator call (`@Get(':id')`, `@Get()`,
 * `@Query(() => T)`), its path joined onto the class decorator's string prefix.
 */
function tsDecoratorEntries(
  n: ts.FunctionDeclaration | ts.MethodDeclaration,
  cls: ts.ClassLikeDeclaration | null,
  symbol: string,
  at: number,
  note: ReturnType<typeof noter>,
): void {
  const decos = ts.canHaveDecorators(n) ? (ts.getDecorators(n) ?? []) : []
  const chainWithout = (d: ts.Decorator): string[] =>
    decos.flatMap(o => (o === d ? [] : (tsText(o.expression) ?? [])))
  const classDecos = cls ? (ts.getDecorators(cls) ?? []) : []
  const classCalls = classDecos.flatMap(d =>
    ts.isCallExpression(d.expression) ? [d.expression] : [],
  )
  const prefixCall = classCalls.find(c => tsStr(c.arguments[0]) !== null) ?? null
  // Enclosing-scope layers: class decorators besides the route-prefix one, and `extends` bases.
  const bases = (cls?.heritageClauses ?? []).filter(h => h.token === ts.SyntaxKind.ExtendsKeyword)
  const scope = [
    ...classDecos.filter(d => d.expression !== prefixCall).flatMap(d => tsRefs(d.expression)),
    ...bases.flatMap(h => h.types.map(t => tsText(t.expression) ?? INLINE)),
  ]
  /** Sibling method decorators' reference arguments join the scope (`@UseGuards(JwtGuard)` -> `JwtGuard`). */
  const site = (route: ts.Decorator, name: string | null, path: string | null) => {
    const sib = decos.filter(o => o !== route && ts.isCallExpression(o.expression))
    const extras = sib.flatMap(o => tsRefs(o.expression).slice(1))
    return {
      receiver: receiverOf(name),
      method: lastSeg(name ?? symbol),
      path,
      scope: [...scope, ...extras],
    }
  }
  let routed = false
  for (const d of decos) {
    const call = d.expression
    const path = ts.isCallExpression(call) ? call.arguments.map(tsStr).find(isPath) : null
    const hint = `${tsText(call)} ${path}`
    if (path) note.entry(at, symbol, hint, chainWithout(d), site(d, tsText(call), path))
    routed ||= !!path
  }
  if (routed || classCalls.length === 0) return
  const inert = (a: ts.Expression): boolean => tsFn(a) || ts.isObjectLiteralExpression(a)
  const route = decos.find(
    d =>
      ts.isCallExpression(d.expression) && routeShaped(d.expression.arguments, tsStr, inert, false),
  )
  if (!route || !ts.isCallExpression(route.expression)) return
  const prefix = prefixCall === null ? null : tsStr(prefixCall.arguments[0])
  const path = route.expression.arguments.map(tsStr).find(s => s !== null) ?? null
  const full = joinRoute(prefix, path, symbol)
  const hint = `${tsText(route.expression)} ${full}`
  note.entry(at, symbol, hint, chainWithout(route), site(route, tsText(route.expression), full))
}

// ---- polyglot IR (the run's C61 index; no re-parse) -------------------------------------------------------------
function irText(e: Expr): string | null {
  if (e.kind === 'ident' || e.kind === 'string') return e.kind === 'ident' ? e.name : e.value
  if (e.kind === 'list') return e.items.flatMap(i => irText(i) ?? []).join('.') || null
  if (e.kind !== 'member') return e.kind === 'call' ? irText(e.callee) : null
  const head = irText(e.object)
  return head === null ? null : `${head}.${e.property}`
}
const irStr = (e: Expr | undefined): string | null => (e?.kind === 'string' ? e.value : null)
type IrFunction = Extract<ParsedSyntaxFile['decls'][number], { kind: 'function' }>
type IrType = Extract<ParsedSyntaxFile['decls'][number], { kind: 'type' }>
/** Callable-shaped handler syntax: function literal, (dotted) reference, factory call (`V.as_view()`), array callable. */
const irCallable = (e: Expr): boolean =>
  e.kind === 'func' ||
  e.kind === 'ident' ||
  e.kind === 'member' ||
  e.kind === 'call' ||
  e.kind === 'list'
/** A layer-carrying argument: callable-shaped (a list only when it holds a non-string item). */
const irLayerArg = (e: Expr): boolean =>
  e.kind === 'list' ? e.items.some(i => i.kind !== 'string') : irCallable(e)
const irLayers = (exprs: readonly Expr[]): string[] => exprs.filter(irLayerArg).flatMap(irRefs)
const irRef = (e: Expr): string[] =>
  e.kind === 'ident' || e.kind === 'member' ? [irText(e) ?? INLINE] : []
/** A layer expression's names: a call's callee plus its reference arguments (`Depends(current_user)`). */
function irRefs(e: Expr): string[] {
  if (e.kind === 'func') return [INLINE]
  if (e.kind === 'list') return irLayers(e.items)
  const refs = e.kind === 'call' ? e.args.flatMap(a => irRef(a.value)) : []
  return [irText(e) ?? INLINE, ...refs]
}
/** `child = parent.m(args)` in the IR (variable declarations and assignments alike). */
const irDerive = (note: ReturnType<typeof noter>, line: number, child: string, v: Expr | null) => {
  if (v?.kind === 'call' && v.callee.kind === 'member')
    note.derive(line, child, irText(v.callee.object), irLayers(v.args.map(a => a.value)))
}

function irFile(f: ParsedSyntaxFile, acc: Acc): void {
  const alias = new Map<string, string>()
  for (const imp of f.imports) {
    const mod = irModule(f.lang, imp.source)
    alias.set(imp.alias ?? lastSeg(mod.replaceAll('\\', '.').replaceAll('/', '.')), mod)
    for (const n of imp.names) alias.set(n.alias ?? n.name, `${mod}.${n.name}`)
  }
  const note = noter(acc, f.rel, alias)
  const types = new Map<string, IrType>()
  /** Bare calls listed directly in a module-level list literal (a route table: `urlpatterns = [path(...)]`). */
  const tables = new WeakSet<Expr>()
  /** Structural walk of the plain-JS IR (depth bounded by `POLYGLOT_LOWER_BUDGETS.maxSyntaxDepth`). */
  const walk = (node: unknown, sym: string | null, scope: string | null): void => {
    if (Array.isArray(node)) return void node.forEach(n => walk(n, sym, scope))
    if (node === null || typeof node !== 'object') return
    const n = node as { kind?: string; span?: { startLine: number } }
    acc.inputs.irNode(f.rel, sym, node)
    const line = n.span?.startLine ?? 0
    const next = n.kind === 'type' ? (node as { name: string }).name : sym
    if (n.kind === 'type') {
      const t = node as IrType
      note.def(t.name)
      types.set(t.name, t) // child scope = the bare type name (`childScope` below)
    }
    if (n.kind === 'variable') {
      const v = node as { name: string; value: Expr | null }
      note.bind(v.name)
      irDerive(note, line, v.name, v.value)
    }
    if (n.kind === 'assign') {
      const a = node as { targets: readonly Expr[]; value: Expr }
      for (const t of a.targets) if (t.kind === 'ident') note.bind(t.name)
      for (const t of a.targets) if (t.kind === 'ident') irDerive(note, line, t.name, a.value)
    }
    if (n.kind === 'func')
      for (const p of (node as { params: readonly { name: string }[] }).params) note.bind(p.name)
    if (n.kind === 'function') {
      const fn = node as IrFunction
      const symbol = scope === null ? fn.name : `${scope}.${fn.name}`
      note.def(symbol)
      irAnnotationEntries(fn, symbol, scope === null ? null : (types.get(scope) ?? null), note)
      const params = [...fn.params, ...(fn.receiver ? [fn.receiver] : [])]
      acc.inputs.irFunction(f.rel, symbol, line, params)
      for (const p of params) note.bind(p.name)
      return walk(fn.body, symbol, scope)
    }
    if (n.kind === 'new') note.call(line, sym, (node as { typeText: string }).typeText, true)
    if (n.kind === 'list' && (sym === null || sym === '<module>'))
      for (const i of (node as { items: readonly Expr[] }).items)
        if (i.kind === 'call') tables.add(i)
    if (n.kind === 'call') {
      const c = node as Extract<Expr, { kind: 'call' }>
      const callee = irText(c.callee)
      // Keyword (`name=...`) and spread arguments never name the handler: it is the last positional argument.
      const pos = c.args.filter(a => a.name === null && !a.spread)
      const path = irStr(pos[0]?.value)
      const last = pos.length > 1 ? pos.at(-1)?.value : undefined
      if (callee !== null) note.call(line, sym, callee, false)
      // A receiver call with a `/`-path, or a bare call inside a module-level route table with a (relative) pattern.
      const recv = c.callee.kind === 'member' ? irText(c.callee.object) : null
      const routed =
        c.callee.kind === 'member'
          ? isPath(path)
          : c.callee.kind === 'ident' && tables.has(c) && path !== null
      if (c.callee.kind === 'member' && !routed && path === null)
        note.layer(line, recv, irLayers(c.args.map(a => a.value)), true)
      if (callee !== null && routed && last && irCallable(last)) {
        const hint = `${lastSeg(callee)} ${path}`
        const chain = pos.slice(1, -1).flatMap(a => irText(a.value) ?? [])
        const kw = c.args.filter(a => a.name !== null).map(a => a.value)
        const wrap = last.kind === 'call' || last.kind === 'list' ? irRefs(last) : []
        const site = {
          receiver: recv,
          method: lastSeg(callee),
          path,
          scope: [...wrap, ...irLayers(kw)],
        }
        note.entry(line, last.kind === 'func' ? hint : (irText(last) ?? hint), hint, chain, site)
        if (last.kind === 'func')
          return void (walk(c.callee, sym, scope), walk(c.args, hint, scope))
      }
    }
    const childScope = n.kind === 'type' ? next : scope
    for (const [k, v] of Object.entries(node))
      if (k !== 'span' && k !== 'key') walk(v, next, childScope)
  }
  walk(f.decls, null, null)
  walk(f.topLevel, '<module>', null)
}

/**
 * An annotated function's entrypoints: every `/`-path annotation, else (inside an annotated type) the first annotation
 * carrying a route-shaped string argument (`@GetMapping("users/{id}")`), joined onto the type annotation's prefix.
 */
function irAnnotationEntries(
  fn: IrFunction,
  symbol: string,
  type: IrType | null,
  note: ReturnType<typeof noter>,
): void {
  type Anno = IrFunction['annotations'][number]
  const typeAnnos = type?.annotations ?? []
  const chainWithout = (a: Anno): string[] => fn.annotations.flatMap(o => (o === a ? [] : [o.name]))
  const annoRefs = (a: Anno): string[] => [a.name, ...a.args.flatMap(x => irRef(x.value))]
  const str = (x: Anno['args'][number]): string | null => irStr(x.value)
  const prefixAnno = typeAnnos.find(a => a.args[0] && str(a.args[0]) !== null) ?? null
  // Enclosing-scope layers: type annotations besides the route-prefix one, bases, and call-defaulted parameters.
  const shared = [
    ...typeAnnos.filter(a => a !== prefixAnno).flatMap(annoRefs),
    ...irLayers(type?.bases ?? []),
    ...irLayers(fn.params.flatMap(p => (p.defaultValue?.kind === 'call' ? [p.defaultValue] : []))),
  ]
  const site = (a: Anno, path: string | null) => {
    const kw = a.args.filter(x => x.name !== null).map(x => x.value)
    const sib = fn.annotations.filter(o => o !== a).flatMap(o => annoRefs(o).slice(1))
    const scope = [...shared, ...irLayers(kw), ...sib]
    return { receiver: receiverOf(a.name), method: lastSeg(a.name), path, scope }
  }
  let routed = false
  for (const a of fn.annotations) {
    const path = a.args.map(x => irStr(x.value)).find(isPath)
    if (path)
      note.entry(a.span.startLine, symbol, `${a.name} ${path}`, chainWithout(a), site(a, path))
    // A dotted string-less annotation is a hook on that receiver (`@bp.before_request`): any order.
    else if (!a.args.some(x => str(x) !== null))
      note.layer(a.span.startLine, receiverOf(a.name), [a.name], false)
    routed ||= !!path
  }
  if (routed || typeAnnos.length === 0) return
  const inert = (x: { value: Expr }): boolean => x.value.kind === 'func' || x.value.kind === 'map'
  const route = fn.annotations.find(a => routeShaped(a.args, str, inert, true))
  if (!route) return
  const prefix = prefixAnno?.args[0] ? str(prefixAnno.args[0]) : null
  const full = joinRoute(prefix, route.args.map(str).find(s => s !== null) ?? null, symbol)
  const hint = `${route.name} ${full}`
  note.entry(route.span.startLine, symbol, hint, chainWithout(route), site(route, full))
}

// ---- assembly ---------------------------------------------------------------------------------------------------
export function buildEntrypointSinkIndex(input: EntrypointSinkIndexInput): EntrypointSinkIndex {
  const acc: Acc = {
    entries: [],
    rows: [],
    inputs: createHandlerInputKeys(),
    graph: createCallGraph(),
    layers: new Map(),
    derives: new Map(),
    defs: new Set(),
  }
  let filesSkipped = 0
  const files = input.files.filter(f => TS_EXTS.has(f.ext))
  for (const f of files) input.shouldStop() ? (filesSkipped += 1) : tsFile(f, acc)
  for (const f of input.syntaxFiles) input.shouldStop() ? (filesSkipped += 1) : irFile(f, acc)
  const { policy } = input
  const rules = policy?.rules ?? []
  /** `null` = the policy model degraded: unknown, never an empty-guard complement. */
  const guardsOf = (e: Entry): string[] | null => {
    if (policy === null) return null
    const own = rules.filter(
      r => r.file === e.file && lastSeg(r.enclosingSymbol) === lastSeg(e.symbol),
    )
    return [...new Set(own.map(r => r.guardKind))]
  }
  for (const s of acc.graph.externalCalls()) {
    const { file, line, symbol, sinkKind, callee } = s
    pushRow(acc, file, line, { kind: 'sink', symbol, sinkKind, callee })
  }
  for (const l of policy?.missingGuardLeads ?? []) {
    const base = { symbol: l.enclosingSymbol }
    const hint = l.routeHint ?? l.operationHint
    const lead = { hint, guardedSiblings: l.guardedSiblings, reason: l.reason }
    pushRow(acc, l.file, l.line, { kind: 'unguarded_sibling', ...base, ...lead })
    // The extractor's own role-defining-mutation evidence is the index's role / permission write sink.
    if (l.reason === 'role_defining_mutation')
      pushRow(acc, l.file, l.line, { kind: 'sink', ...base, sinkKind: 'role_write', callee: hint })
  }
  const policyPromoted = promotePolicyHandlers(acc, policy)
  const sinks = acc.rows.flatMap(({ file, line, row: r }) =>
    r.kind === 'sink' ? [{ file, line, ...r }] : [],
  )
  const bounds = { shouldStop: input.shouldStop, maxBytes: input.maxBytes }
  const reach = acc.graph.reach(acc.entries, sinks, bounds)
  let unguardedAmongGuarded = 0
  const guardSymbols = policy && new Set(policy.rules.map(r => lastSeg(r.enclosingSymbol)))
  const guardedHandler = (e: Entry): boolean => (guardsOf(e)?.length ?? 0) > 0
  const authFacts = authGuardFacts({ ...acc, guardSymbols, guardedHandler })
  // A promoted policy handler's registration was never observed: its empty chain is unknown, not unguarded.
  for (const [i, e] of acc.entries.entries())
    if (e.origin === 'policy_handler' && authFacts[i] === 'unguarded_in_scope')
      authFacts[i] = 'unknown'
  const unguardedInScope = authFacts.filter(f => f === 'unguarded_in_scope').length
  const handlers = acc.entries.map(e => handlerInputs(acc, e))
  for (const [i, e] of acc.entries.entries()) {
    const siblings = acc.entries.filter(s => s !== e && s.file === e.file)
    const policyGuards = guardsOf(e)
    const sibChain = [...new Set(siblings.flatMap(s => s.chain))].filter(c => !e.chain.includes(c))
    const guardedSibling = sibChain.length > 0 || siblings.some(s => (guardsOf(s)?.length ?? 0) > 0)
    const flagged = (policyGuards?.length ?? 0) === 0 && guardedSibling
    if (flagged) unguardedAmongGuarded += 1
    const { file, line, symbol, hint, chain, origin } = e
    const row = { origin, hint, chain, policyGuards, siblingOnlyChain: sibChain.sort() }
    const reachableSinks = reach.perEntry[i] ?? []
    pushRow(acc, file, line, {
      kind: 'entrypoint',
      symbol,
      ...row,
      unguardedAmongGuarded: flagged,
      authGuardObserved: authFacts[i] ?? 'unknown',
      reachableSinks,
      handlerAt: handlers[i]?.handlerAt ?? null,
      inputKeys: handlers[i]?.inputKeys ?? [],
    })
  }
  for (const r of rules) {
    const g = { guardKind: r.guardKind, roles: r.role ? [r.role] : [], hint: r.routeHint ?? null }
    pushRow(acc, r.file, r.line, { kind: 'guard', symbol: r.enclosingSymbol, ...g })
  }
  const extra = { filesSkipped, tsFiles: files.length, irFiles: input.syntaxFiles.length }
  const reachableSinks = reach.perEntry.reduce((n, r) => n + r.length, 0)
  const reachCounts = {
    reachableSinks,
    reachEntriesSkipped: reach.entriesSkipped,
    reachEntriesClipped: reach.entriesClipped,
    policyDegraded: policy === null ? 1 : 0,
  }
  return serialize(acc, input.maxBytes, {
    ...extra,
    unguardedAmongGuarded,
    unguardedInScope,
    'surface.entrypoint_sink_index.policy_promoted': policyPromoted,
    'surface.entrypoint_sink_index.input_keys': handlers.reduce(
      (n, h) => n + (h?.inputKeys.length ?? 0),
      0,
    ),
    'surface.entrypoint_sink_index.handlers_resolved': handlers.filter(h => h !== null).length,
    ...reachCounts,
  })
}

/** An entry's handler definition: the registration's own symbol when the walk defined it, else the call graph's import resolution. */
function handlerInputs(acc: Acc, e: Entry): HandlerInputs | null {
  const def = acc.inputs.inputsOf(e.file, e.symbol) === null ? acc.graph.handlerOf(e) : e
  return def === null ? null : acc.inputs.inputsOf(def.file, def.symbol)
}

/**
 * Promote the policy model's already-extracted handlers (`rules` + `missingGuardLeads`, keyed `(file, enclosingSymbol)`)
 * into `acc.entries` so the reach walk starts from them: only a symbol the index's own walk defines (never the
 * extractor's `(module)` fallback) that no syntax entry already names; first anchor wins. Returns the promoted count.
 */
function promotePolicyHandlers(acc: Acc, policy: EntrypointGuardFacts | null): number {
  const named = new Set(acc.entries.map(e => defKey(e.file, e.symbol)))
  let promoted = 0
  for (const a of [...(policy?.rules ?? []), ...(policy?.missingGuardLeads ?? [])]) {
    const { file, line, enclosingSymbol: symbol } = a
    const k = defKey(file, symbol)
    if (named.has(k) || !acc.defs.has(k)) continue
    named.add(k)
    const site = { receiver: null, method: 'policy', path: null, scope: [], chain: [] }
    const hint = a.routeHint ?? `policy ${symbol}`
    const at = { file, line, symbol, handler: symbol, hint, imported: false }
    acc.entries.push({ ...at, origin: 'policy_handler', ...site })
    promoted += 1
  }
  return promoted
}

/** Deduplicate, sort (file, line, row) and emit JSONL up to `maxBytes`; clipped rows end in a `truncated` row. */
function serialize(acc: Acc, maxBytes: number, extra: Record<string, number>): EntrypointSinkIndex {
  const place = ({ file, line, row: { kind, ...rest } }: Acc['rows'][number]): string =>
    JSON.stringify({ kind, at: `${file}:${line}`, ...rest })
  const lines = [...new Map(acc.rows.map(r => [place(r), r])).entries()]
  lines.sort(([ja, a], [jb, b]) => cmp(a.file, b.file) || a.line - b.line || cmp(ja, jb))
  const counts: Record<string, number> = Object.fromEntries(ROW_KINDS.map(k => [k, 0]))
  let text = ''
  let bytes = 0
  let kept = 0
  for (const [json, { row }] of lines) {
    const size = Buffer.byteLength(json) + 1
    if (bytes + size > maxBytes) break
    text += `${json}\n`
    bytes += size
    kept += 1
    counts[row.kind] = (counts[row.kind] ?? 0) + 1
  }
  const droppedRows = lines.length - kept
  if (droppedRows > 0)
    text += `${JSON.stringify({ kind: 'truncated', budgetId: 'ENTRYPOINT_SINK_INDEX_MAX_BYTES', droppedRows })}\n`
  return { text, counts: { ...counts, ...extra, droppedRows } }
}
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Stage the doc in the run scratch root (atomic, shared mode; failures throw). */
export function writeEntrypointSinkIndex(index: EntrypointSinkIndex, dir: string): void {
  writeFileAtomic(join(dir, ENTRYPOINT_SINK_INDEX_DOC), index.text, SHARED_FILE_MODE)
}

/** Publish a staged doc from the run scratch root onto the run-shared plane; `false` when none was staged. */
export function publishStagedEntrypointSinkIndex(runDir: string, planeDir: string): boolean {
  const staged = join(runDir, ENTRYPOINT_SINK_INDEX_DOC)
  if (!existsSync(staged)) return false
  const published = join(planeDir, ENTRYPOINT_SINK_INDEX_DOC)
  writeFileAtomic(published, readFileSync(staged), SHARED_FILE_MODE)
  return true
}
