/**
 * Rails `config/routes.rb` (+ `config/routes/*.rb`) route table read from the Ruby syntax IR, never from line text:
 * `namespace` / `scope` (path, `module:`, `controller:`) / `controller` / nested `resources` + `resource` (`only:` /
 * `except:` / `controller:` / `path:` / `param:`) / `member` / `collection` / `on:` / verb routes (`to: 'c#a'`,
 * `'p' => 'c#a'`, `action:`) / `match via:` / `root` resolve every `controller#action` to a canonical
 * `METHOD /full/path` template. Blocks nest through the IR's call / closure tree, so heredoc and string content never
 * becomes a route.
 *
 * Fail closed (never guess): a file with no IR or with recovered parse-error regions yields no binding; a DSL call whose
 * read option (`only:` / `except:` / `path:` / `to:` / `controller:` / `module:` / `param:` / `on:` / `action:` /
 * `via:`), positional name, or argument list (splat) is not a literal yields no binding and closes its whole block.
 *
 * The call-shape / literal-option readers (`shapeOf`, `OptionReader`, `nameOf`) are shared with the controller filter
 * reader (`policy-ruby-routes.ts`).
 */
import type { RepoSourceFile } from './data-access-obligations.ts'
import type { PolicySyntaxOf } from './policy-model-types.ts'
import type { Arg, Expr, Stmt } from '../syntax/polyglot-ir.ts'

/** One Rails route: canonical HTTP method + joined path template bound to `controller#action`. */
export interface RailsRouteBinding {
  readonly method: string
  readonly path: string
  readonly controller: string
  readonly action: string
  readonly file: string
  readonly line: number
}
const joinMod = (...parts: readonly (string | undefined)[]): string =>
  parts
    .flatMap(p => (p ?? '').split('/'))
    .filter(Boolean)
    .join('/')
const joinPath = (...parts: readonly string[]): string => `/${joinMod(...parts)}`
/** Rails' default singular of a resource / controller name (`agents` -> `agent`, `policies` -> `policy`). */
export function singularize(w: string): string {
  if (w.endsWith('ies')) return `${w.slice(0, -3)}y`
  const stem = w.slice(0, -2)
  if (w.endsWith('es') && ['ss', 'x', 'z', 'ch', 'sh', 'us'].some(e => stem.endsWith(e)))
    return stem
  return w.length > 1 && w.endsWith('s') && !w.endsWith('ss') ? w.slice(0, -1) : w
}
function pluralize(w: string): string {
  if (w.endsWith('s')) return w
  return w.length > 1 && w.endsWith('y') && !'aeiou'.includes(w.at(-2)!)
    ? `${w.slice(0, -1)}ies`
    : `${w}s`
}
/** Optional route segments (`(.:format)`) never take part in the canonical template. */
function cleanRoutePath(p: string): string {
  let out = ''
  for (let i = 0; i < p.length;) {
    const open = p.indexOf('(', i)
    const close = open < 0 ? -1 : p.indexOf(')', open)
    if (close < 0) return out + p.slice(i)
    out += p.slice(i, open)
    i = close + 1
  }
  return out
}
const isWordCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95
const isWord = (s: string, slash: boolean): boolean =>
  s.length > 0 && [...s].every(ch => isWordCode(ch.charCodeAt(0)) || (slash && ch === '/'))
/** `controller#action` of a `to:` / rocket / `root` target (`admin/users#index`), else `null`. */
function targetOf(to: string): readonly [string, string] | null {
  const [ctrl, action, ...rest] = to.split('#')
  return rest.length === 0 &&
    ctrl !== undefined &&
    action !== undefined &&
    isWord(ctrl, true) &&
    isWord(action, false)
    ? [ctrl, action]
    : null
}
const PLURAL_ACTIONS: ReadonlyArray<readonly [string, string, string]> = [
  ['index', 'GET', ''],
  ['create', 'POST', ''],
  ['new', 'GET', 'new'],
  ['edit', 'GET', ':id/edit'],
  ['show', 'GET', ':id'],
  ['update', 'PATCH', ':id'],
  ['update', 'PUT', ':id'],
  ['destroy', 'DELETE', ':id'],
]
/** Singular `resource`: no `index`, no `:id` segment. */
const SINGULAR_ACTIONS: ReadonlyArray<readonly [string, string, string]> = [
  ['create', 'POST', ''],
  ['new', 'GET', 'new'],
  ['edit', 'GET', 'edit'],
  ['show', 'GET', ''],
  ['update', 'PATCH', ''],
  ['update', 'PUT', ''],
  ['destroy', 'DELETE', ''],
]
/** Canonical action names: `on:` / `member` / `collection` routes named after one add no path segment. */
const CANONICAL_ACTIONS = new Set(PLURAL_ACTIONS.map(([a]) => a).filter(a => a !== 'edit'))

interface RouteRes {
  readonly base: string
  readonly member: string
  readonly controller: string
}
/** Nesting scope of one DSL block; `dead` (inside a `concern` or an unreadable call) emits nothing. */
interface RouteScope {
  readonly path: string
  readonly module: string
  readonly controller?: string
  readonly res?: RouteRes
  readonly dead?: boolean
  /** `member` / `collection` block: canonical action names (`destroy`, `update`, ...) add no path segment. */
  readonly level?: 'member' | 'collection'
}
/** Literal name of a string / symbol expression. */
export const nameOf = (e: Expr): string | undefined =>
  e.kind === 'string' ? e.value : e.kind === 'symbol' ? e.name : undefined
/** One DSL call's arguments split into positional values, `key: value` options, and its block. */
export interface CallShape {
  readonly positional: readonly Expr[]
  readonly options: ReadonlyMap<string, Expr>
  readonly rocket?: { readonly path: string; readonly to: string }
  readonly block: readonly Stmt[]
}
/** Split one call's arguments; `null` for a splat or a non-literal `'path' => target` pair (fail closed). */
export function shapeOf(args: readonly Arg[]): CallShape | null {
  const positional: Expr[] = []
  const options = new Map<string, Expr>()
  let rocket: CallShape['rocket']
  let block: readonly Stmt[] = []
  for (const [k, a] of args.entries()) {
    if (a.spread) return null
    const v = a.value
    const isPair =
      v.kind === 'binary' && (v.op === ':' || v.op === '=>') && nameOf(v.left) !== undefined
    if (v.kind === 'func' && k === args.length - 1) block = v.body
    else if (a.name !== null) options.set(a.name, v)
    else if (isPair && v.op === '=>' && v.left.kind === 'string' && k === 0) {
      const to = nameOf(v.right)
      if (to === undefined) return null
      rocket = { path: v.left.value, to }
    } else if (isPair) options.set(nameOf(v.left)!, v.right)
    else if (!(v.kind === 'opaque' && v.grammarType === 'do_block' && k === args.length - 1))
      positional.push(v)
  }
  return { positional, options, ...(rocket ? { rocket } : {}), block }
}
/**
 * Option reader of one call: every option the table READS must be a literal (`:sym` / `'str'` / a list of them);
 * reading a present but non-literal one marks the whole call unreadable, so whatever the table reads fails closed.
 */
export class OptionReader {
  unreadable = false
  private readonly options: ReadonlyMap<string, Expr>
  constructor(options: ReadonlyMap<string, Expr>) {
    this.options = options
  }
  one(key: string): string | undefined {
    const e = this.options.get(key)
    const v = e === undefined ? undefined : nameOf(e)
    if (e !== undefined && v === undefined) this.unreadable = true
    return v
  }
  list(key: string): string[] | undefined {
    const e = this.options.get(key)
    if (e === undefined) return undefined
    const names = (e.kind === 'list' ? e.items : [e]).map(nameOf)
    if (names.some(n => n === undefined)) this.unreadable = true
    return names.filter(n => n !== undefined)
  }
}
type Nest = ReadonlyArray<readonly [RouteScope, readonly Stmt[]]>

/** Walk one routes file's IR into bindings (empty when the file has no IR or carries parse-error regions). */
function fileRailsRoutes(f: RepoSourceFile, syntaxOf: PolicySyntaxOf): RailsRouteBinding[] {
  const sf = syntaxOf(f)
  if (sf === null || sf.errorSpans.length > 0) return []
  const out: RailsRouteBinding[] = []
  const walk = (stmts: readonly Stmt[], cur: RouteScope): void => {
    for (const s of stmts) {
      if (s.kind === 'if') {
        walk(s.then, cur)
        walk(s.otherwise, cur)
      } else if (s.kind === 'expr' && s.expr.kind === 'call') {
        const c = s.expr
        const sh = shapeOf(c.args)
        if (sh === null) continue // an unreadable call closes its block: nothing under it is guessed
        const verb = c.callee.kind === 'ident' ? c.callee.name : ''
        const rd = new OptionReader(sh.options)
        const local: RailsRouteBinding[] = []
        const at = { file: f.rel, line: c.span.startLine }
        const nest = routeCall(verb, sh, rd, cur, (method, path, controller, action) => {
          if (controller && action && !cur.dead)
            local.push({ method, path: joinPath(cleanRoutePath(path)), controller, action, ...at })
        })
        if (rd.unreadable) continue
        out.push(...local)
        for (const [child, body] of nest) walk(body, child)
      }
    }
  }
  walk(sf.topLevel, { path: '', module: '' })
  return out
}
type Emit = (method: string, path: string, controller: string | undefined, action: string) => void
/** One DSL call: its routes go to `emit`; returns the scope(s) its block nests in. */
function routeCall(
  verb: string,
  sh: CallShape,
  rd: OptionReader,
  cur: RouteScope,
  emit: Emit,
): Nest {
  const blk = sh.block
  const dead: Nest = [[{ ...cur, dead: true }, blk]]
  const names = positionalNames(sh)
  switch (verb) {
    case 'namespace': {
      const name = names?.[0]
      if (name === undefined) return dead
      const path = joinPath(cur.path, rd.one('path') ?? name)
      const module = joinMod(cur.module, rd.one('module') ?? name)
      return [[{ path, module, ...(cur.dead ? { dead: true } : {}) }, blk]]
    }
    case 'scope': {
      if (names === null) return dead
      const [ctrl, mod] = [rd.one('controller'), rd.one('module')]
      const child: RouteScope = {
        ...cur,
        path: joinPath(cur.path, names[0] ?? rd.one('path') ?? ''),
        module: joinMod(cur.module, mod),
        ...(ctrl ? { controller: joinMod(cur.module, mod, ctrl) } : {}),
      }
      return [[child, blk]]
    }
    case 'controller': {
      const name = names?.[0]
      return name === undefined ? dead : [[{ ...cur, controller: joinMod(cur.module, name) }, blk]]
    }
    case 'resources':
    case 'resource':
      return names === null || names.length === 0
        ? dead
        : resourceCall(verb, names, rd, cur, emit, blk)
    case 'member':
    case 'collection': {
      if (!cur.res) return dead
      const path = verb === 'member' ? cur.res.member : cur.res.base
      return [[{ ...cur, path, controller: cur.res.controller, level: verb }, blk]]
    }
    case 'get':
    case 'post':
    case 'put':
    case 'patch':
    case 'delete':
    case 'match':
    case 'root':
      if (names === null) return dead
      verbRoute(verb, sh, names, rd, cur, emit)
      return [[cur, blk]]
    case 'concern':
      return dead
    default:
      return [[cur, blk]] // any other block (`draw`, `constraints`, `authenticate`, ...) nests in the current scope
  }
}
/** Positional names of a call: `null` when any positional argument is not a literal. */
function positionalNames(sh: CallShape): string[] | null {
  const names = sh.positional.map(nameOf)
  return names.some(n => n === undefined) ? null : (names as string[])
}
/** `resources` / `resource`: the default action table per name; each name's block nests under its member path. */
function resourceCall(
  verb: 'resources' | 'resource',
  names: readonly string[],
  rd: OptionReader,
  cur: RouteScope,
  emit: Emit,
  blk: readonly Stmt[],
): Nest {
  const plural = verb === 'resources'
  const only = rd.list('only')
  const except = rd.list('except') ?? []
  const [mod, ctrl, path] = [rd.one('module'), rd.one('controller'), rd.one('path')]
  const param = rd.one('param') ?? 'id'
  return names.map(name => {
    const controller = joinMod(cur.module, mod, ctrl ?? (plural ? name : pluralize(name)))
    const base = joinPath(cur.path, path ?? name)
    for (const [action, method, suffix] of plural ? PLURAL_ACTIONS : SINGULAR_ACTIONS) {
      if ((only && !only.includes(action)) || except.includes(action)) continue
      emit(method, joinPath(base, suffix.replace(':id', `:${param}`)), controller, action)
    }
    const member = plural ? joinPath(base, `:${param}`) : base
    const nested = plural ? joinPath(base, `:${singularize(name)}_${param}`) : base
    const child: RouteScope = {
      path: nested,
      module: cur.module,
      controller,
      res: { base, member, controller },
    }
    return [cur.dead ? { ...child, dead: true } : child, blk] as const
  })
}
/** Verb route (`get` / `post` / ... / `match via:` / `root`): `to:` / rocket / `action:` / symbol name targets. */
function verbRoute(
  verb: string,
  sh: CallShape,
  names: readonly string[],
  rd: OptionReader,
  cur: RouteScope,
  emit: Emit,
): void {
  const to = sh.rocket?.to ?? rd.one('to') ?? ''
  const pos = sh.rocket ? sh.rocket.path : verb === 'root' ? '' : names[0]
  const target = targetOf(to) ?? (verb === 'root' ? targetOf(names[0] ?? '') : null)
  const on = rd.one('on')
  const base = on === 'member' ? cur.res?.member : on === 'collection' ? cur.res?.base : cur.path
  const isSym = !sh.rocket && sh.positional[0]?.kind === 'symbol'
  const seg = verb === 'root' ? '' : (rd.one('path') ?? pos ?? '')
  const ctrlOpt = rd.one('controller')
  const actionOpt = rd.one('action')
  const via = verb === 'match' ? (rd.list('via') ?? ['all']) : []
  const controller = target
    ? joinMod(cur.module, target[0])
    : ctrlOpt
      ? joinMod(cur.module, ctrlOpt)
      : on
        ? cur.res?.controller
        : cur.controller
  const action = target?.[1] ?? actionOpt ?? (isSym ? pos : undefined) ?? ''
  const canonical = (on || cur.level) && isSym && CANONICAL_ACTIONS.has(action)
  const methods =
    verb === 'match'
      ? via.map(v => (v === 'all' ? 'ANY' : v.toUpperCase()))
      : [verb === 'root' ? 'GET' : verb.toUpperCase()]
  const path = joinPath(base ?? '', canonical ? '' : seg)
  if (base !== undefined) for (const m of methods) emit(m, path, controller, action)
}
/** True for a Rails routes file (`config/routes.rb`, `config/routes/**.rb`). */
export const isRailsRoutesFile = (f: RepoSourceFile): boolean => {
  const rel = `/${f.rel}`
  return f.ext === '.rb' && (rel.endsWith('/config/routes.rb') || rel.includes('/config/routes/'))
}
/** Route table over every Rails routes file in the index, read through the extraction's injected syntax IR. */
export function collectRailsRouteTable(
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
): RailsRouteBinding[] {
  return files.filter(isRailsRoutesFile).flatMap(f => fileRailsRoutes(f, syntaxOf))
}
