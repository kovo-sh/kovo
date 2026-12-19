/**
 * Ruby on Rails controller-filter + Pundit grammar for the policy model extractor (framework grammar only), read from
 * the Ruby syntax IR (`type.members` / `type.bodyStmts` / method bodies), never from line text.
 *   - Routes: the `config/routes.rb` table comes from `policy-ruby-route-ir.ts`; this module binds each routed
 *     `controller#action` onto its controller action unit.
 *   - Controllers: class-body `before_action` / `skip_before_action` calls (`only:` / `except:`; `if:` / `unless:`
 *     filters are conditional, never a premise) inherited through superclasses and included modules (also inside
 *     class-body blocks such as a concern's `included do`); action visibility is the IR's `private` / `protected`
 *     section modifier. Pundit `authorize` (incl. `super(Model)` and the `controller_name.classify` default) resolves
 *     `<Model>Policy#<action>?`; a filter whose top-level halting calls (`head` / `render` / `redirect_to` / `raise` /
 *     `throw`) deny unless a privileged role predicate holds yields those roles.
 *   - Policies / deny conditions are evaluated over the IR's not / and / or expression tree: a role is claimed ONLY when
 *     every allowing truth assignment requires it. `true`, member-level predicates, record ownership, or anything
 *     uninterpretable yields none (0-FP direction). Roles come from the caller-supplied `rolesOf`.
 *   - Fail closed: a class overlapping a parse-error region, an ancestor whose autoload file has no IR, or a definition
 *     the IR keeps `Opaque` (`private def x ... end`) is an unproven guard (a checked marker, never roles), so its
 *     actions are never published as cleanly unguarded.
 *
 * Residual Heuristic (Debt): IR lowering gaps are read from the `Opaque` node's own source text (a bare `helper!` /
 * `helper?` call, the `alias` keyword, a wrapped `def` name) or the method text (a bare `super`, which the lowering
 * drops); the halting-call names stay `HALT_RE`. Rust has no policy grammar at all. Ticket C61-FOLLOWON-RUBY-RUST.
 */
import type { RepoSourceFile } from './data-access-obligations.ts'
import type { PolicySyntaxOf } from './policy-model-types.ts'
import type { Decl, Expr, Opaque, ParsedSyntaxFile, Span, Stmt } from '../syntax/polyglot-ir.ts'
import {
  collectRailsRouteTable,
  isRailsRoutesFile,
  nameOf,
  OptionReader,
  type RailsRouteBinding,
  shapeOf,
  singularize,
} from './policy-ruby-route-ir.ts'
import {
  exprTree,
  flatExprs,
  flatStmts,
  leadingCalls,
  methodWords,
  type RubyStatementGrammar,
  stmtExpr,
  unprovenHaltingDeny,
} from './policy-ruby-unproven-deny.ts'

/** Privileged roles implied by one identifier (`administrator`, `super_admin`); empty for authn / member words. */
export type RubyRolesOf = (name: string) => readonly string[]
type Chain = readonly RubyClass[]
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
const underscore = (s: string): string =>
  s
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z\d])([A-Z])/g, '$1_$2')
    .toLowerCase()
const camelize = (s: string): string =>
  s
    .split('_')
    .filter(Boolean)
    .map(w => w[0]!.toUpperCase() + w.slice(1))
    .join('')
const stripSuffix = (s: string, suffix: string): string =>
  s.endsWith(suffix) ? s.slice(0, -suffix.length) : s
const lastPart = (name: string): string => name.split('::').pop()!
/** Source text of one IR node. */
const srcOf = (src: string, span: Span): string => src.slice(span.startOffset, span.endOffset)
const isUpperStart = (s: string): boolean => s.charCodeAt(0) >= 65 && s.charCodeAt(0) <= 90
/** One plain word (`Team`, `check_x`): exactly a method-name word without a `?` / `!` suffix. */
const isPlainWord = (s: string): boolean =>
  methodWords(s)[0] === s && !s.endsWith('?') && !s.endsWith('!')
/** Constant path of an expression (`Team`, `Admin::Team`, `::Team`) without a leading `::`, else undefined. */
function constPath(e: Expr, src: string): string | undefined {
  if (e.kind === 'ident') return isUpperStart(e.name) && isPlainWord(e.name) ? e.name : undefined
  if (e.kind === 'member') {
    const head = constPath(e.object, src)
    return head && isUpperStart(e.property) ? `${head}::${e.property}` : undefined
  }
  if (e.kind !== 'opaque' || e.grammarType !== 'scope_resolution') return undefined
  const text = srcOf(src, e.span).trim()
  const path = text.startsWith('::') ? text.slice(2) : text
  return path.split('::').every(p => isUpperStart(p) && isPlainWord(p)) ? path : undefined
}
/** Receiver-less method call / bare method read (`helper`, `helper!(x)`, an opaque bare `helper?`), else `null`. */
function callName(e: Expr, src: string): string | null {
  const name =
    e.kind === 'ident'
      ? e.name
      : e.kind === 'call' && e.callee.kind === 'ident'
        ? e.callee.name
        : e.kind === 'opaque'
          ? srcOf(src, e.span).trim()
          : ''
  const c = name.charCodeAt(0)
  return methodWords(name)[0] === name && ((c >= 97 && c <= 122) || c === 95) ? name : null
}
const junction = (op: string): 'and' | 'or' | null =>
  op === '&&' || op === 'and' ? 'and' : op === '||' || op === 'or' ? 'or' : null
/** Calls that halt a Rails filter chain; a bare / `return false` never does. */
const HALT_RE = /^(?:raise|fail|head|render|redirect_to|throw)$/
const haltWord = (w: string | null): boolean => w !== null && HALT_RE.test(w)
/** Statement grammar of one Ruby file's IR (opaque fallbacks read that file's text). */
function grammarOf(src: string): RubyStatementGrammar {
  const lead = (e: Expr): string | null =>
    e.kind === 'binary' && junction(e.op) ? lead(e.left) : callName(e, src)
  return {
    callName: e => callName(e, src),
    halts: s => {
      const e = stmtExpr(s)
      return s.kind === 'throw' || (e !== null && haltWord(lead(e)))
    },
    opaqueHalts: (o: Opaque) => methodWords(srcOf(src, o.span)).some(haltWord),
  }
}

// ---- Ruby class / module / def index (syntax IR) ------------------------------------------------------------------
interface RubyDef {
  readonly name: string
  readonly params: readonly string[]
  /** Lowered body; `null` when the IR keeps the definition opaque (`private def x ... end`): never read as a proof. */
  readonly body: readonly Stmt[] | null
  readonly isPrivate: boolean
  readonly line: number
  readonly span: Span
  /** Text of the defining file (guard text and opaque fallbacks slice it by span). */
  readonly src: string
}
interface RubyFilter {
  readonly names: readonly string[]
  readonly only?: readonly string[]
  readonly except?: readonly string[]
  readonly conditional: boolean
  readonly skip: boolean
  readonly line: number
  readonly text: string
}
interface RubyClass {
  readonly name: string
  readonly scopes: readonly string[]
  readonly superclass?: string
  readonly file: string
  readonly line: number
  readonly endLine: number
  readonly defs: Map<string, RubyDef>
  readonly filters: RubyFilter[]
  readonly includes: string[]
  readonly aliases: Map<string, string>
  /** The class overlaps a recovered parse-error region: its filters / definitions may be incomplete. */
  readonly degraded: boolean
}
type TypeDecl = Extract<Decl, { kind: 'type' }>
type FunctionDecl = Extract<Decl, { kind: 'function' }>
const irDef = (m: FunctionDecl, src: string): RubyDef => ({
  name: m.name,
  params: m.params.map(p => p.name),
  body: m.body ?? [],
  isPrivate: m.modifiers.includes('private') || m.modifiers.includes('protected'),
  line: m.span.startLine,
  span: m.span,
  src,
})
/** Method name of an opaque `def name ...` / `def self.name ...` node, else undefined. */
function wrappedDefName(text: string): string | undefined {
  const t = text.trimStart()
  if (!t.startsWith('def') || t.slice(3).trimStart() === t.slice(3)) return undefined
  const head = t.slice(3).trimStart()
  const rest = head.startsWith('self.') ? head.slice(5) : head
  const name = methodWords(rest)[0]
  return name !== undefined && rest.startsWith(name) ? name : undefined
}
const isDefNode = (o: Opaque): boolean =>
  o.grammarType === 'method' || o.grammarType === 'singleton_method'
/** A definition the IR keeps opaque (wrapped `private def x`, or a parse-error method): never read as a proof. */
const unreadDef = (name: string, span: Span, src: string, isPrivate: boolean): RubyDef => ({
  name,
  params: [],
  body: null,
  isPrivate,
  line: span.startLine,
  span,
  src,
})
const setDef = (c: RubyClass, d: RubyDef): void => {
  const prev = c.defs.get(d.name)
  if (!prev || prev.span.startOffset < d.span.startOffset) c.defs.set(d.name, d) // the last definition wins
}
/** Filter verb (`before_action`, `prepend_`/`append_` variants, `skip_before_action`), else null. */
function filterVerb(verb: string): { readonly skip: boolean } | null {
  const pre = verb.startsWith('prepend_') ? 8 : verb.startsWith('append_') ? 7 : 0
  const base = verb.slice(pre)
  return base === 'before_action'
    ? { skip: false }
    : base === 'skip_before_action'
      ? { skip: true }
      : null
}
/** One class-body call: filters, `include`, `alias_method`, and visibility-wrapped (opaque) definitions. */
function classBodyCall(c: RubyClass, call: Extract<Expr, { kind: 'call' }>, src: string): void {
  if (call.callee.kind !== 'ident') return
  const verb = call.callee.name
  const fv = filterVerb(verb)
  if (fv) {
    const sh = shapeOf(call.args)
    const rd = new OptionReader(sh?.options ?? new Map())
    const only = rd.list('only')
    const except = rd.list('except')
    c.filters.push({
      names: (sh?.positional ?? []).flatMap(e => (e.kind === 'symbol' ? [e.name] : [])),
      ...(only ? { only } : {}),
      ...(except ? { except } : {}),
      conditional: sh !== null && (sh.options.has('if') || sh.options.has('unless')),
      skip: fv.skip,
      line: call.span.startLine,
      text: srcOf(src, call.span),
    })
  } else if (verb === 'include') {
    c.includes.push(...call.args.flatMap(a => constPath(a.value, src) ?? []))
  } else if (verb === 'alias_method') {
    const [to, from] = call.args.map(a => nameOf(a.value))
    if (to !== undefined && from !== undefined) c.aliases.set(to, from)
  }
  for (const a of call.args) {
    const v = a.value
    const name =
      v.kind === 'opaque' && isDefNode(v) ? wrappedDefName(srcOf(src, v.span)) : undefined
    if (name !== undefined)
      setDef(c, unreadDef(name, v.span, src, verb === 'private' || verb === 'protected'))
  }
}
/** The bare `private` / `protected` / `public` section of one class-body statement list. */
interface Section {
  hidden: boolean
}
/**
 * Class-body statements, descending into conditional branches and class-body blocks (`included do ... end`). Definitions
 * there lower to `decl` statements (not `type.members`), so they are indexed here with the statement list's own bare
 * `private` / `protected` / `public` section: a filter target defined inside a block is never silently unresolved.
 */
function classBody(c: RubyClass, stmts: readonly Stmt[], src: string, sec: Section): void {
  for (const s of stmts) {
    const bare = s.kind === 'expr' && s.expr.kind === 'ident' ? s.expr.name : undefined
    if (bare === 'private' || bare === 'protected' || bare === 'public') {
      sec.hidden = bare !== 'public'
    } else if (s.kind === 'decl' && s.decl.kind === 'function') {
      const d = irDef(s.decl, src)
      setDef(c, sec.hidden ? { ...d, isPrivate: true } : d)
    } else if (s.kind === 'opaque' && isDefNode(s)) {
      const broken = wrappedDefName(srcOf(src, s.span)) // a recovered parse error: never read as a proof
      if (broken !== undefined) setDef(c, unreadDef(broken, s.span, src, sec.hidden))
    } else if (s.kind === 'if') {
      classBody(c, s.then, src, sec)
      classBody(c, s.otherwise, src, sec)
    } else if (s.kind === 'opaque' && s.grammarType === 'alias') {
      const [kw, to, from] = methodWords(srcOf(src, s.span))
      if (kw === 'alias' && to !== undefined && from !== undefined) c.aliases.set(to, from)
    } else if (s.kind === 'expr' && s.expr.kind === 'call') {
      classBodyCall(c, s.expr, src)
      for (const a of s.expr.args)
        if (a.value.kind === 'func') classBody(c, a.value.body, src, { hidden: false })
    }
  }
}
function typeClass(
  f: RepoSourceFile,
  sf: ParsedSyntaxFile,
  d: TypeDecl,
  outer: readonly RubyClass[],
): RubyClass {
  const prefix = outer.length ? `${outer[outer.length - 1]!.name}::` : ''
  const name = d.name.startsWith('::') ? d.name.slice(2) : `${prefix}${d.name}`
  const parts = name.split('::')
  const base = d.form === 'class' ? d.bases[0] : undefined
  const superclass = base ? constPath(base, f.text) : undefined
  const c: RubyClass = {
    name,
    scopes: uniq([
      ...outer.map(o => o.name),
      ...parts.slice(1).map((_, k) => parts.slice(0, k + 1).join('::')),
    ]),
    ...(superclass ? { superclass } : {}),
    file: f.rel,
    line: d.span.startLine,
    endLine: d.span.endLine,
    defs: new Map(),
    filters: [],
    includes: [],
    aliases: new Map(),
    degraded: sf.errorSpans.some(
      e => e.startOffset < d.span.endOffset && d.span.startOffset < e.endOffset,
    ),
  }
  for (const m of d.members) {
    if (m.kind === 'function') setDef(c, irDef(m, f.text))
    const broken =
      m.kind === 'opaque' && isDefNode(m) ? wrappedDefName(srcOf(f.text, m.span)) : undefined
    if (broken !== undefined) setDef(c, unreadDef(broken, m.span, f.text, false)) // a recovered parse error
  }
  classBody(c, d.bodyStmts, f.text, { hidden: false })
  return c
}
/** Every named class / module of one file (nested ones scoped by their lexical parents). */
function fileClasses(f: RepoSourceFile, sf: ParsedSyntaxFile): RubyClass[] {
  const out: RubyClass[] = []
  const visit = (decls: readonly Decl[], outer: readonly RubyClass[]): void => {
    for (const d of decls) {
      if (d.kind !== 'type' || (d.form !== 'class' && d.form !== 'module')) continue
      if (!isUpperStart(d.name.startsWith('::') ? d.name.slice(2) : d.name)) continue // `class << self`
      const c = typeClass(f, sf, d, outer)
      out.push(c)
      visit(d.members, [...outer, c])
    }
  }
  visit(sf.decls, [])
  return out
}
class RubyIndex {
  readonly byName = new Map<string, RubyClass[]>()
  readonly byShort = new Map<string, RubyClass[]>()
  readonly byFile = new Map<string, RubyClass[]>()
  /** `/`-prefixed paths of Ruby files with no syntax IR (budget / parse fault). */
  private readonly unparsed: string[] = []
  constructor(files: readonly RepoSourceFile[], syntaxOf: PolicySyntaxOf) {
    for (const f of files) {
      const sf = syntaxOf(f)
      if (sf === null) {
        this.unparsed.push(`/${f.rel}`)
        continue
      }
      for (const c of fileClasses(f, sf)) {
        const short = lastPart(c.name)
        this.byName.set(c.name, [...(this.byName.get(c.name) ?? []), c])
        this.byShort.set(short, [...(this.byShort.get(short) ?? []), c])
        this.byFile.set(c.file, [...(this.byFile.get(c.file) ?? []), c])
      }
    }
  }
  /** Lexical constant lookup, then a unique short-name match; ambiguous names never resolve. */
  resolve(name: string, scopes: readonly string[]): RubyClass[] {
    const bare = name.startsWith('::') ? name.slice(2) : name
    for (let k = scopes.length; k >= 0; k -= 1) {
      const hit = this.byName.get(k ? `${scopes[k - 1]}::${bare}` : bare)
      if (hit) return hit
    }
    const short = this.byShort.get(lastPart(bare)) ?? []
    return uniq(short.map(c => c.name)).length === 1 ? short : []
  }
  /** Method-resolution chain: the class (all reopenings), its included modules (last first), then the superclass. */
  chain(c: RubyClass, seen = new Set<string>()): RubyClass[] {
    if (seen.has(c.name)) return []
    seen.add(c.name)
    const same = this.byName.get(c.name) ?? [c]
    const incs = same.flatMap(s =>
      [...s.includes].reverse().flatMap(n => this.resolve(n, s.scopes)),
    )
    const sup = same.find(s => s.superclass)
    return [
      ...same,
      ...uniq(incs).flatMap(m => this.chain(m, seen)),
      ...(sup ? this.resolve(sup.superclass!, sup.scopes).flatMap(s => this.chain(s, seen)) : []),
    ]
  }
  /** A chain class overlaps a parse error, or an unresolved ancestor's autoload file has no syntax IR. */
  unreadable(chain: Chain): RubyClass | undefined {
    const lost = (c: RubyClass, n: string): boolean => {
      const path = `/${underscore(n.split('::').join('/'))}.rb`
      return !this.resolve(n, c.scopes).length && this.unparsed.some(rel => rel.endsWith(path))
    }
    return chain.find(
      c =>
        c.degraded ||
        [...(c.superclass ? [c.superclass] : []), ...c.includes].some(n => lost(c, n)),
    )
  }
  classAt(file: string, line: number): RubyClass | undefined {
    return (this.byFile.get(file) ?? [])
      .filter(c => c.line <= line && line <= c.endLine)
      .sort((a, b) => b.line - a.line)[0]
  }
}
interface DefHit {
  readonly def: RubyDef
  readonly at: number
}
function findDef(chain: Chain, name: string, from = 0): DefHit | undefined {
  for (let at = from; at < chain.length; at += 1) {
    const c = chain[at]!
    const def = c.defs.get(name) ?? c.defs.get(c.aliases.get(name) ?? '')
    if (def) return { def, at }
  }
  return undefined
}

// ---- role predicates & Pundit policies ------------------------------------------------------------------------
const RECORD_RECEIVER_RE = /^@?(?:record|resource|scope)$/
const HAS_ROLE_RE = /^has_(any_|all_)?roles?\?$/
/** Roles of a disjunction of role words: proven only when EVERY alternative is privileged. */
function anyOf(words: readonly string[], rolesOf: RubyRolesOf): string[] {
  const each = words.map(w => rolesOf(w))
  return each.length && each.every(r => r.length) ? uniq(each.flat()) : []
}
/** Literal names of every expression (`:a`, `'b'`), else null. */
function literalNames(es: readonly Expr[]): string[] | null {
  const names = es.map(nameOf)
  return names.every(n => n !== undefined) ? (names as string[]) : null
}
const isReceiverChain = (e: Expr): boolean =>
  e.kind === 'ident' || (e.kind === 'member' && isReceiverChain(e.object))
/** Exactly a `role` attribute / method read, bare or on a receiver chain (`member.role`, `x&.role`). */
const isRoleRead = (e: Expr): boolean =>
  e.kind === 'ident'
    ? e.name === 'role'
    : e.kind === 'member' && e.property === 'role' && isReceiverChain(e.object)
/** Privileged roles one positive atom requires (`user.admin?`, `x&.administrator?`, `has_role?(:admin)`), else none. */
function predicateRoles(e: Expr, rolesOf: RubyRolesOf, src: string): string[] {
  if (e.kind === 'binary') {
    const v = e.op === '==' && isRoleRead(e.left) ? nameOf(e.right) : undefined
    return v === undefined ? [] : [...rolesOf(v)]
  }
  const target = e.kind === 'call' ? e.callee : e
  const args = e.kind === 'call' ? e.args.map(a => a.value) : []
  if (target.kind === 'member' && target.property === 'include?' && target.object.kind === 'list')
    return args.length === 1 && isRoleRead(args[0]!)
      ? anyOf(literalNames(target.object.items) ?? [], rolesOf)
      : []
  const pred = target.kind === 'member' ? target.property : callName(target, src)
  if (!pred?.endsWith('?')) return []
  const recv = target.kind === 'member' ? target.object : undefined
  const recvName = recv?.kind === 'ident' ? recv.name : recv?.kind === 'member' ? recv.property : ''
  if (RECORD_RECEIVER_RE.test(recvName)) return []
  // `has_any_role?(:a, :b)` is a disjunction; `has_role?` / `has_all_roles?` require every listed role.
  const has = HAS_ROLE_RE.exec(pred)
  if (has) {
    const names = literalNames(args) ?? []
    return has[1] === 'any_' ? anyOf(names, rolesOf) : uniq(names.flatMap(rolesOf))
  }
  return [...rolesOf(pred.slice(0, -1))]
}
/** Boolean structure of a condition: IR expressions joined by not / and / or (deny walks compose these). */
type Cond =
  | { readonly kind: 'expr'; readonly e: Expr }
  | { readonly kind: 'not'; readonly c: Cond }
  | { readonly kind: 'and' | 'or'; readonly l: Cond; readonly r: Cond }
const ex = (e: Expr): Cond => ({ kind: 'expr', e })
type Atom = (e: Expr) => string[]
/**
 * Privileged roles every truth assignment satisfying `c` (negated when `neg`) requires: a proper not / and / or
 * evaluation (De Morgan through negations) where only a POSITIVE privileged atom proves a role. An `or` proves roles
 * only when both sides do; an `and` proves the roles of whichever sides do. Undefined = an allowing assignment needs no
 * privileged role.
 */
function needRoles(c: Cond, neg: boolean, atom: Atom): string[] | undefined {
  if (c.kind === 'not') return needRoles(c.c, !neg, atom)
  if (c.kind === 'expr') {
    const e = c.e
    if (e.kind === 'unary' && (e.op === '!' || e.op === 'not'))
      return needRoles(ex(e.operand), !neg, atom)
    const j = e.kind === 'binary' ? junction(e.op) : null
    if (e.kind === 'binary' && j)
      return needRoles({ kind: j, l: ex(e.left), r: ex(e.right) }, neg, atom)
    const roles = neg ? [] : atom(e)
    return roles.length ? roles : undefined
  }
  const [l, r] = [needRoles(c.l, neg, atom), needRoles(c.r, neg, atom)]
  if ((c.kind === 'or') !== neg) return l && r ? uniq([...l, ...r]) : undefined
  return l || r ? uniq([...(l ?? []), ...(r ?? [])]) : undefined
}
/**
 * Roles a boolean condition strictly requires (policy helper predicates are followed in `chain`; `visited` holds the
 * helper names already on the call stack, so mutually recursive helpers terminate as "no proof"). Otherwise none.
 */
type RoleCtx = { rolesOf: RubyRolesOf; chain: Chain; visited: ReadonlySet<string> }
function conditionRoles(cond: Expr, src: string, rc: RoleCtx): string[] {
  const atom = (e: Expr): string[] => {
    const bare = e.kind === 'call' && e.args.length ? null : callName(e, src)
    if (bare?.endsWith('?') && rc.visited.has(bare)) return [] // cycle: a helper never proves its own requirement
    const helper = bare?.endsWith('?') ? findDef(rc.chain, bare) : undefined
    if (!helper) return predicateRoles(e, rc.rolesOf, src)
    return queryRoles(helper.def, { ...rc, visited: new Set([...rc.visited, bare!]) })
  }
  return needRoles(ex(cond), false, atom) ?? []
}
const isReturnTrue = (s: Stmt): boolean =>
  s.kind === 'return' && s.value?.kind === 'bool' && s.value.value
/** Roles a policy query method strictly requires (`return true if <cond>` statements + a final expression). */
function queryRoles(def: RubyDef, rc: RoleCtx): string[] {
  const body = def.body ?? []
  const conds = body.map((s, k): Expr | null => {
    if (s.kind === 'if' && !s.otherwise.length && s.then.length === 1 && isReturnTrue(s.then[0]!))
      return s.test
    if (k !== body.length - 1) return null
    if (s.kind === 'return') return s.value
    const e = s.kind === 'expr' || s.kind === 'opaque' ? stmtExpr(s) : null // opaque: a bare `helper?`
    return e && callName(e, def.src) !== 'raise' ? e : null
  })
  if (!conds.length || conds.some(c => c === null)) return []
  const perCond = conds.map(c => conditionRoles(c!, def.src, rc))
  return perCond.every(r => r.length) ? uniq(perCond.flat()) : []
}
/**
 * Roles a (non-Pundit) filter body enforces, walking its top-level statements backwards while `allow` is the condition
 * under which the remainder lets the request through: an `if` / `unless` (modifier or block) holding only a halt
 * conjoins its allow condition; one holding only a non-halting `return` admits its condition past every later deny; any
 * other statement containing a non-halting `return` drops them. The guard text carries the real guard statements. A
 * halting deny no role reduces (`unprovenHaltingDeny`) is still `checked`: an unproven guard, never cleanly unguarded.
 */
function denyFilterRoles(def: RubyDef, rolesOf: RubyRolesOf): Check {
  const body = def.body ?? []
  const g = grammarOf(def.src)
  const plainReturn = (s: Stmt): boolean => s.kind === 'return' && !g.halts(s)
  let allow: Cond | undefined
  const source: string[] = []
  for (let k = body.length - 1; k >= 0; k -= 1) {
    const s = body[k]!
    const only = s.kind === 'if' && !s.otherwise.length && s.then.length === 1 ? s.then[0]! : null
    if (s.kind === 'if' && only && g.halts(only)) {
      const pass: Cond = { kind: 'not', c: ex(s.test) }
      allow = allow === undefined ? pass : { kind: 'and', l: pass, r: allow }
      source.unshift(srcOf(def.src, s.span))
    } else if (s.kind === 'if' && only && plainReturn(only)) {
      if (allow !== undefined) allow = { kind: 'or', l: ex(s.test), r: allow }
    } else if (flatStmts([s]).some(plainReturn)) {
      allow = undefined
    }
  }
  const roles = allow
    ? (needRoles(allow, false, e => predicateRoles(e, rolesOf, def.src)) ?? [])
    : []
  const checked = roles.length > 0 || unprovenHaltingDeny(body, g)
  return { roles, checked, text: `${def.name}: ${source.join('; ')}` }
}
interface Check {
  readonly roles: string[]
  readonly checked: boolean
  readonly text: string
}
interface EvalCtx {
  readonly idx: RubyIndex
  readonly rolesOf: RubyRolesOf
  readonly action: string
  readonly ctrlModel: string
}
/** An expression with the text of the file it came from (a `super(Model)` argument crosses files). */
interface SrcExpr {
  readonly e: Expr
  readonly src: string
}
/** Pundit model of an `authorize` argument (constant, `@ivar`, `:symbol`, defaulted parameter), else undefined. */
function modelOf(x: SrcExpr, ctx: EvalCtx, def?: RubyDef, arg?: SrcExpr): string | undefined {
  const { e } = x
  const path = constPath(e, x.src)
  if (path) return lastPart(path)
  if (e.kind === 'symbol') return camelize(e.name) // `:report` headless-policy symbol
  if (e.kind === 'ident' && e.name.startsWith('@') && !e.name.startsWith('@@'))
    return camelize(e.name.slice(1)) // `@team` record
  if (e.kind === 'ident' && def?.params.includes(e.name))
    return arg ? modelOf(arg, ctx) : ctx.ctrlModel
  return exprTree(e).some(n => n.kind === 'ident' && n.name === 'controller_name')
    ? ctx.ctrlModel
    : undefined
}
/** A Pundit `authorize <record>[, :query?]` call (at least one positional argument). */
const isAuthorize = (e: Expr): e is Extract<Expr, { kind: 'call' }> =>
  e.kind === 'call' &&
  e.callee.kind === 'ident' &&
  e.callee.name === 'authorize' &&
  e.args.length > 0 &&
  e.args[0]!.name === null &&
  !e.args[0]!.spread
const bodyText = (def: RubyDef): string =>
  (def.body ?? []).map(s => srcOf(def.src, s.span)).join('; ')
/** Pundit verdict for `<Model>Policy#<query>`: roles strictly required, `checked` whenever a policy call is present. */
function policyCheck(model: string | undefined, query: string, ctx: EvalCtx): Check {
  const text = `authorize ${model ?? '?'} -> ${model ?? '?'}Policy#${query}?`
  const pols = model ? ctx.idx.resolve(`${model}Policy`, []) : []
  if (uniq(pols.map(p => p.name)).length !== 1) return { roles: [], checked: true, text }
  const chain = ctx.idx.chain(pols[0]!)
  const hit = findDef(chain, `${query}?`)
  if (!hit) return { roles: [], checked: true, text }
  const rc: RoleCtx = { rolesOf: ctx.rolesOf, chain, visited: new Set([hit.def.name]) }
  const roles = queryRoles(hit.def, rc)
  return { roles, checked: true, text: `${text}: ${bodyText(hit.def)}` }
}
/**
 * `super` delegation of a body: the first `super(...)` / `super` node (its first argument, if any), or a bare `super`
 * the lowering drops (read from the method text); null when the body never calls `super`.
 */
function superHop(def: RubyDef, body: readonly Stmt[]): { readonly arg?: SrcExpr } | null {
  const sup = flatExprs(body).find(
    e =>
      (e.kind === 'opaque' && e.grammarType === 'super') ||
      (e.kind === 'call' && e.callee.kind === 'opaque' && e.callee.grammarType === 'super'),
  )
  const first = sup?.kind === 'call' ? sup.args[0] : undefined
  if (sup) return first && first.name === null ? { arg: { e: first.value, src: def.src } } : {}
  return methodWords(srcOf(def.src, def.span)).includes('super') ? {} : null
}
/**
 * Verdict of one method body run before / as the action (Pundit `authorize`, `super` delegation, role deny). Roles
 * come only from the parsed body; a `super` hop always resolves strictly further up `chain`, so it terminates. A body that
 * enforces nothing itself but calls an in-chain helper that checks is an unproven guard (marker only, never roles); so
 * is a definition the IR keeps opaque.
 */
function bodyCheck(
  chain: Chain,
  hit: DefHit,
  ctx: EvalCtx,
  arg?: SrcExpr,
  seen = new Set<string>(),
): Check {
  const { def } = hit
  if (def.body === null) return { roles: [], checked: true, text: `${def.name}: unread definition` }
  const auth = flatExprs(def.body).find(isAuthorize)
  if (auth) {
    const a1 = auth.args[1]
    const q = a1 && a1.name === null ? a1.value : undefined
    const query = q?.kind === 'symbol' ? stripSuffix(q.name, '?') : ctx.action
    return policyCheck(modelOf({ e: auth.args[0]!.value, src: def.src }, ctx, def, arg), query, ctx)
  }
  const sup = superHop(def, def.body)
  if (sup) {
    const next = findDef(chain, def.name, hit.at + 1)
    if (next) return bodyCheck(chain, next, ctx, sup.arg ?? arg, seen)
  }
  const deny = denyFilterRoles(def, ctx.rolesOf)
  seen.add(def.name)
  for (const name of deny.checked ? [] : leadingCalls(def.body, grammarOf(def.src))) {
    const callee = seen.has(name) ? undefined : findDef(chain, name)
    const c = callee && bodyCheck(chain, callee, ctx, undefined, seen)
    if (c?.checked) return { roles: [], checked: true, text: `${def.name} -> ${c.text}` }
  }
  return deny
}
/** Effective `before_action` filters of `action` (ancestors first, `skip_before_action` applied). */
function effectiveFilters(chain: Chain, action: string): Array<{ name: string; f: RubyFilter }> {
  const applies = (f: RubyFilter): boolean =>
    (!f.only || f.only.includes(action)) && !(f.except ?? []).includes(action)
  let active: Array<{ name: string; f: RubyFilter }> = []
  for (const c of [...chain].reverse()) {
    for (const f of c.filters) {
      if (!applies(f)) continue
      if (f.skip) active = active.filter(a => !f.names.includes(a.name))
      else active.push(...f.names.map(name => ({ name, f })))
    }
  }
  return active
}
/** Role checks enforced on one routed controller action. */
function actionChecks(chain: Chain, def: RubyDef, idx: RubyIndex, rolesOf: RubyRolesOf): Check[] {
  const ctrl = stripSuffix(lastPart(chain[0]!.name), 'Controller')
  const ctrlModel = camelize(singularize(underscore(ctrl)))
  const ctx: EvalCtx = { idx, rolesOf, action: def.name, ctrlModel }
  const out: Check[] = []
  for (const { name, f } of effectiveFilters(chain, def.name)) {
    const hit = findDef(chain, name)
    // An unindexed filter body (gem / engine helper) proves no role: names alone are never evidence.
    const c = hit ? bodyCheck(chain, hit, ctx) : { roles: [], checked: false, text: f.text }
    // A conditional filter (`if:` / `unless:`) never proves a role requirement, but still marks a check.
    out.push(
      f.conditional ? { roles: [], checked: c.checked || c.roles.length > 0, text: f.text } : c,
    )
  }
  if (def.body === null || flatExprs(def.body).some(isAuthorize))
    out.push(bodyCheck(chain, { def, at: chain.length }, ctx))
  const lost = idx.unreadable(chain)
  if (lost) out.push({ roles: [], checked: true, text: `${lost.name}: unreadable class syntax` })
  return out
}

// ---- binding onto extractor handler units ---------------------------------------------------------------------
interface RubyGuardShape {
  readonly kind: string
  roles: string[]
  readonly line: number
  readonly text: string
}
/** Structural mirror of the extractor's handler unit (only the fields route binding reads / writes). */
export interface RubyUnitShape {
  readonly name: string
  readonly lang: string
  readonly file: string
  readonly start: number
  handlerLike: boolean
  routeHint?: string
  guards: RubyGuardShape[]
}
const controllerKey = (cls: string): string =>
  stripSuffix(underscore(cls.split('::').join('/')), '_controller')
/**
 * Bind Rails route-table entries onto Ruby controller action units: the routed `METHOD /full/path` becomes the
 * unit's route hint. An action mounted on several routes (`PATCH` + `PUT`, nested + shallow) keeps the first route on
 * the unit and gets one appended clone per further route, so every bound route carries the same guards; inherited
 * `before_action` role filters and Pundit policy roles become guards. A routed action whose Pundit query is NOT strictly
 * privileged (or whose guard is otherwise unproven) gets an empty-role `policy_authorize` guard so it is never mistaken
 * for an unguarded sibling. Returns the units bound this way.
 */
export function applyRailsRouteTable<U extends RubyUnitShape>(
  units: U[],
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
  rolesOf: RubyRolesOf,
): Set<U> {
  const bound = new Set<U>()
  const table = collectRailsRouteTable(files, syntaxOf)
  if (!table.length) return bound
  const byKey = new Map<string, RailsRouteBinding[]>()
  for (const b of table) {
    const k = `${b.controller}#${b.action}`
    byKey.set(k, [...(byKey.get(k) ?? []), b])
  }
  const idx = new RubyIndex(
    files.filter(f => f.ext === '.rb' && !isRailsRoutesFile(f)),
    syntaxOf,
  )
  const extra: U[] = []
  for (const u of units) {
    if (u.lang !== 'ruby') continue
    const cls = idx.classAt(u.file, u.start)
    if (!cls || !cls.name.endsWith('Controller')) continue
    const def = cls.defs.get(u.name) ?? [...cls.defs.values()].find(d => d.line === u.start)
    if (!def || def.isPrivate) continue
    const routes = byKey.get(`${controllerKey(cls.name)}#${def.name}`)
    if (!routes) continue
    u.routeHint = `${routes[0]!.method} ${routes[0]!.path}`
    u.handlerLike = true
    bound.add(u)
    const chain = idx.chain(cls)
    // This module is the single authority for routed Rails filters: drop the extractor's per-line guards on filter
    // declarations (it sees no inheritance / skip / condition) and re-derive them from the effective filter chain.
    const declared = new Set(
      chain.filter(c => c.file === u.file).flatMap(c => c.filters.map(f => f.line)),
    )
    u.guards = u.guards.filter(g => !declared.has(g.line))
    const checks = actionChecks(chain, def, idx, rolesOf)
    const have = new Set(u.guards.flatMap(g => g.roles))
    let added = false
    for (const c of checks) {
      if (!c.roles.length || c.roles.every(r => have.has(r))) continue
      const kind = c.text.startsWith('authorize ') ? 'policy_authorize' : 'before_action'
      u.guards.push({ kind, roles: [...c.roles], line: def.line, text: c.text })
      c.roles.forEach(r => have.add(r))
      added = true
    }
    const marker = checks.find(c => c.checked)
    if (!added && marker && !u.guards.some(g => g.roles.length || g.kind === 'policy_authorize'))
      u.guards.push({ kind: 'policy_authorize', roles: [], line: def.line, text: marker.text })
    for (const r of routes.slice(1)) {
      const guards = u.guards.map(g => ({ ...g, roles: [...g.roles] }))
      extra.push({ ...u, routeHint: `${r.method} ${r.path}`, guards })
    }
  }
  units.push(...extra)
  extra.forEach(u => bound.add(u))
  return bound
}
