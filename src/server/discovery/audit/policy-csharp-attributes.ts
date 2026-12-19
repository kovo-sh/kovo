/**
 * C# / ASP.NET Core attribute grammar for the policy model extractor (framework grammar only, no target-app identifiers).
 *
 * Every `.cs` file is read from the polyglot syntax IR (`Decl.annotations` / `bases` / members, call arguments with
 * exact source spans) in ONE traversal per file: classes (nested ok) with their methods and attributes, the repo's
 * `AddPolicy(..)` registrations, and the live body text the line-local guard grammar reads (statement spans only, so
 * comments and attribute text never count, while string literals stay intact). Authorization resolves the way
 * ASP.NET Core does:
 *
 *   - `[Authorize(Roles = "A,B")]` is an allow set (every token privileged, else no role: 0-FP direction);
 *   - `[Authorize(Policy = X)]` / `[Authorize(X)]` binds the repo's own `AddPolicy(X, p => p.RequireRole(..))`; an
 *     unresolved or role-free policy is an opaque permission guard (never a role premise, never an unguarded lead);
 *   - bare `[Authorize]` / `AuthenticationSchemes` only is authentication, never a role restriction;
 *   - stacked `[Authorize]` attributes (class chain + action) all apply (conjunctive);
 *   - `[AllowAnonymous]` anywhere on the action or its class chain bypasses EVERY `[Authorize]` (strict 0-FP pin: an
 *     anonymous action is never role-restricted). Body-level checks (`User.IsInRole`) still count.
 *
 * Attributes inherit through in-repo base classes; an ambiguous base (two declarations) inherits nothing and marks its
 * actions ambiguous (fail closed). In-repo custom attributes deriving `AuthorizeAttribute` resolve their own
 * `Roles` / `Policy` assignments; in-repo authorization filters (`IAuthorizationFilter`) stay opaque permission guards.
 * `[Http*]` / `[Route]` templates (with `[controller]` / `[action]` tokens) become `METHOD /path` route hints. A file
 * the grammar cannot lower yields no units (fail closed).
 *
 * Residual Heuristic (Debt): the IR keeps no attribute target specifier, so a `[return: X]` / `[assembly: X]` target is
 * read from the source character before the attribute span (`[` opens a target-less group, `<id>:` names the group's
 * target, `,` continues the previous attribute's group). Retire once `Annotation` carries its target. Files are read
 * through the extraction's injected syntax reader (`PolicySyntaxOf`), never a call-scoped index.
 *
 * Residual framework symbols: the deny results (`Forbid` / `Challenge`) and authorization-filter interfaces are
 * ASP.NET Core API names with no structural stand-in that keeps 0-FP (a missed filter or deny becomes a lead).
 */
import { identifiersIn, type RepoSourceFile } from './data-access-obligations.ts'
import { lineGuardContext } from './policy-role-sets.ts'
import { joinPath } from './policy-surface-cohorts.ts'
import type { Guard, ParsedFile, PolicySyntaxOf, Unit } from './policy-model-types.ts'
import { bodyMutatesRole, type PolicyUnitParseHost } from './policy-unit-parse.ts'
import { walkDecl, walkStmts } from '../syntax/flow.ts'
import type {
  Annotation,
  Arg,
  Decl,
  Expr,
  ParsedSyntaxFile,
  Span,
  Stmt,
} from '../syntax/polyglot-ir.ts'

/** One attribute argument: its exact source text and its IR expression. */
interface CsArg {
  readonly text: string
  readonly expr: Expr
}
/** Named (`Roles = ..`) and positional arguments of an attribute (or a custom attribute's own assignments). */
interface CsArgs {
  readonly named: ReadonlyMap<string, CsArg>
  readonly positional: readonly CsArg[]
}
interface CsAttr {
  readonly name: string
  readonly args: CsArgs
  readonly line: number
  readonly text: string
}
interface CsMethod {
  readonly name: string
  readonly attrs: readonly CsAttr[]
  readonly deco: number
  readonly line: number
  readonly end: number
  readonly isPublic: boolean
  /** The body calls a deny result (`Forbid()` / `Challenge()`), read from the IR (opaque subtrees by identifier). */
  readonly denies: boolean
}
interface CsClass {
  readonly name: string
  readonly file: string
  readonly bases: readonly string[]
  readonly attrs: readonly CsAttr[]
  readonly methods: CsMethod[]
  /** `Roles` / `Policy` assignments and `: base(..)` arguments of the type's own members. */
  readonly ownArgs: CsArgs
}
interface CsFile {
  readonly file: RepoSourceFile
  readonly classes: readonly CsClass[]
  /** Live-code lines: method signatures and body statement spans only (comments / attributes blanked). */
  readonly lines: readonly string[]
  /** `AddPolicy(name, builder)` registrations: policy key and the `RequireRole(..)` argument texts of its builder. */
  readonly policies: ReadonlyArray<{ readonly key: string; readonly roleArgs: readonly string[] }>
}
/** Resolved authorization of an attribute set: anonymous bypass, or the guards it imposes. */
type CsAuthz =
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'guards'; readonly guards: readonly Guard[] }

const ATTRIBUTE_SUFFIX = 'Attribute'
const CONTROLLER_SUFFIX = 'Controller'
/** `[Http*]` routing attribute name -> HTTP method. */
const HTTP_VERB_ATTRS: ReadonlyMap<string, string> = new Map(
  ['Get', 'Post', 'Put', 'Patch', 'Delete', 'Head', 'Options'].map(v => [
    `Http${v}`,
    v.toUpperCase(),
  ]),
)
const AUTHZ_FILTER_IFACES = new Set(['IAuthorizationFilter', 'IAsyncAuthorizationFilter'])
/** ControllerBase results that deny the request (`Forbid()` / `Challenge()`). */
const DENY_CALLS = new Set(['Forbid', 'Challenge'])
const ACCESS_EXCEPTION = 'UnauthorizedAccessException'
/** C# attribute target keyword naming the decorated declaration itself (`[return: X]` / `[assembly: X]` never do). */
type CsDeclTarget = 'method' | 'type'
const EMPTY_ARGS: CsArgs = { named: new Map(), positional: [] }

/** Character classes of the C# lexical grammar (ASCII identifiers, JS `\s` whitespace). */
const isBlank = (c: string | undefined): boolean => c !== undefined && c !== '' && c.trim() === ''
const isIdentStart = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c === '_')
const isWordChar = (c: string | undefined): boolean =>
  isIdentStart(c) || (c !== undefined && c >= '0' && c <= '9')
const isIdent = (s: string): boolean => isIdentStart(s[0]) && [...s].every(isWordChar)
/** Advance `from` past characters `skip` accepts on the same line. */
const skipOnLine = (
  text: string,
  from: number,
  skip: (c: string | undefined) => boolean,
): number => {
  let k = from
  while (skip(text[k]) && text[k] !== '\n') k += 1
  return k
}

const simpleName = (qualified: string): string => {
  const last = qualified.trim().split('.').pop() ?? ''
  const cut = [last.indexOf('<'), last.indexOf('(')].filter(k => k >= 0)
  const bare = (cut.length ? last.slice(0, Math.min(...cut)) : last).trim()
  return bare.endsWith(ATTRIBUTE_SUFFIX) && bare.length > ATTRIBUTE_SUFFIX.length
    ? bare.slice(0, -ATTRIBUTE_SUFFIX.length)
    : bare
}

const textOf = (text: string, span: Span): string => text.slice(span.startOffset, span.endOffset)

/** Named (`X = v`) and positional arguments; a `name: v` named parameter reads as positional (constructor order). */
function argsOf(text: string, args: readonly Arg[]): CsArgs {
  const named = new Map<string, CsArg>(),
    positional: CsArg[] = []
  for (const a of args) {
    const v = a.value
    if (v.kind === 'binary' && v.op === '=' && v.left.kind === 'ident')
      named.set(v.left.name, { text: textOf(text, v.right.span), expr: v.right })
    else positional.push({ text: textOf(text, v.span), expr: v })
  }
  return { named, positional }
}

/** Attribute target of each annotation (`null`: none), read from the source just before its span (module doc). */
function annotationTargets(text: string, anns: readonly Annotation[]): (string | null)[] {
  let group: string | null = null
  return anns.map(a => {
    let k = a.span.startOffset - 1
    while (k >= 0 && isBlank(text[k])) k -= 1
    if (text[k] === ':' && text[k - 1] !== ':') {
      let s = k - 1
      while (s >= 0 && isBlank(text[s])) s -= 1
      const end = s + 1
      while (s >= 0 && isWordChar(text[s])) s -= 1
      group = text.slice(s + 1, end)
    } else if (text[k] !== ',') group = null
    return group
  })
}

/** Attributes that decorate the declaration itself: target-less, or naming the declaration's own target keyword. */
function attrsOf(text: string, anns: readonly Annotation[], own: CsDeclTarget): CsAttr[] {
  const targets = annotationTargets(text, anns)
  return anns.flatMap((a, k) => {
    const target = targets[k] ?? null
    const name = simpleName(a.name)
    if ((target !== null && target !== own) || !isIdent(name)) return []
    const at = a.span
    return [{ name, args: argsOf(text, a.args), line: at.startLine, text: `[${textOf(text, at)}]` }]
  })
}

/**
 * Every `Name = <expr>` member assignment (field / property initializer or assignment statement) and `: base(..)`
 * arguments in a type's own members; only {@link authorizeInputs} reads them.
 */
function ownArgsOf(text: string, members: readonly Decl[]): CsArgs {
  const named = new Map<string, CsArg>(),
    positional: CsArg[] = []
  for (const m of members) {
    if (m.kind === 'variable' && m.value !== null)
      named.set(m.name, { text: textOf(text, m.value.span), expr: m.value })
    if (m.kind !== 'function' || m.body === null) continue
    for (const s of m.body) {
      if (s.kind === 'assign')
        for (const t of s.targets) {
          const name = t.kind === 'ident' ? t.name : t.kind === 'member' ? t.property : null
          if (name !== null) named.set(name, { text: textOf(text, s.value.span), expr: s.value })
        }
      const call = s.kind === 'expr' && s.expr.kind === 'call' ? s.expr : null
      if (call?.callee.kind === 'ident' && call.callee.name === 'base')
        positional.push(...argsOf(text, call.args).positional)
    }
  }
  return { named, positional }
}

const calleeName = (e: Expr): string | null =>
  e.kind === 'ident' ? e.name : e.kind === 'member' ? e.property : null
const argListText = (text: string, args: readonly Arg[]): string =>
  args.length === 0 ? '' : text.slice(args[0]!.span.startOffset, args.at(-1)!.span.endOffset)

/** Policy key of a name expression: string literal contents, else the expression text (`Policies.Admin`, `nameof(X)`). */
const policyKey = (a: CsArg): string =>
  a.expr.kind === 'string' ? a.expr.value : [...a.text].filter(c => !isBlank(c)).join('')

/** Source ranges of a statement list the line-local guard grammar reads (compound headers, never their bodies). */
function stmtRanges(
  text: string,
  stmts: readonly Stmt[],
  out: Array<readonly [number, number]>,
): void {
  const header = (s: Stmt, head: Expr | null): void => {
    if (head === null) return
    const end = skipOnLine(text, head.span.endOffset, c => isBlank(c) || c === ')')
    out.push([s.span.startOffset, end])
  }
  for (const s of stmts) {
    if (s.kind === 'if') {
      header(s, s.test)
      stmtRanges(text, [...s.then, ...s.otherwise], out)
    } else if (s.kind === 'loop') {
      header(s, s.head)
      stmtRanges(text, s.body, out)
    } else if (s.kind === 'try')
      stmtRanges(text, [...s.body, ...s.handlers.flat(), ...s.finalizer], out)
    else out.push([s.span.startOffset, s.span.endOffset])
  }
}

/** Live text of a file: only `ranges` survive, minus `blanks`; line count and every live offset are unchanged. */
function liveText(
  text: string,
  ranges: ReadonlyArray<readonly [number, number]>,
  blanks: ReadonlyArray<readonly [number, number]>,
): string {
  const keep = new Uint8Array(text.length)
  for (const [from, to] of ranges) keep.fill(1, from, to)
  for (const [from, to] of blanks) keep.fill(0, from, to)
  let out = ''
  for (let k = 0; k < text.length; k += 1) out += keep[k] || text[k] === '\n' ? text[k] : ' '
  return out
}

type CsFunction = Extract<Decl, { kind: 'function' }>

/**
 * Whether a body calls `Forbid(..)` / `Challenge(..)` anywhere (nested lambdas and local functions included). A subtree
 * the lowering left opaque, or a local whose initializer it dropped, counts when its source names either result (fail closed: a deny signal never adds a lead).
 */
function bodyDenies(text: string, body: readonly Stmt[]): boolean {
  let hit = false
  const opaqueNames = (span: Span): boolean =>
    identifiersIn(textOf(text, span)).some(id => DENY_CALLS.has(id))
  const scanOpaque = (stmts: readonly Stmt[]): void => {
    for (const s of stmts) {
      if (s.kind === 'opaque') hit ||= opaqueNames(s.span)
      else if (s.kind === 'if') scanOpaque([...s.then, ...s.otherwise])
      else if (s.kind === 'loop') scanOpaque(s.body)
      else if (s.kind === 'try') scanOpaque([...s.body, ...s.handlers.flat(), ...s.finalizer])
    }
  }
  const visitor = {
    expr: (e: Expr): void => {
      if (e.kind === 'call') hit ||= DENY_CALLS.has(calleeName(e.callee) ?? '')
      else if (e.kind === 'opaque') hit ||= opaqueNames(e.span)
      else if (e.kind === 'func') scanOpaque(e.body)
    },
    decl: (d: Decl): void => {
      if (d.kind === 'function' && d.body !== null) scanOpaque(d.body)
      // The C# lowering keeps no local initializer (`var r = () => Forbid();` has `value: null`): read it as opaque.
      else if (d.kind === 'variable' && d.value === null) hit ||= opaqueNames(d.span)
    },
  }
  walkStmts(body, visitor)
  scanOpaque(body)
  return hit
}

/** One traversal of a parsed file: classes, methods, policy registrations and live body lines. */
function scanFile(f: RepoSourceFile, sf: ParsedSyntaxFile): CsFile {
  const { text } = f
  const classes: CsClass[] = [],
    ranges: Array<readonly [number, number]> = [],
    blanks: Array<readonly [number, number]> = []
  const lineStart = (offset: number): number => text.lastIndexOf('\n', offset - 1) + 1
  const methodOf = (m: CsFunction): CsMethod => {
    const attrs = attrsOf(text, m.annotations, 'method')
    const sigEnd = m.params.at(-1)?.span.endOffset ?? m.nameSpan.endOffset
    ranges.push([lineStart(m.nameSpan.startOffset), sigEnd])
    const close = skipOnLine(text, sigEnd, c => isBlank(c) || c === '(' || c === ')')
    ranges.push([sigEnd, close])
    stmtRanges(text, m.body ?? [], ranges)
    const line = m.nameSpan.startLine
    return {
      name: m.name,
      attrs,
      deco: m.annotations.length
        ? Math.min(line, ...m.annotations.map(a => a.span.startLine))
        : line,
      line,
      end: m.span.endLine,
      isPublic: m.modifiers.includes('public'),
      denies: bodyDenies(text, m.body ?? []),
    }
  }
  /** Called by `walkDecl` for every declaration, nested and function-local types included. */
  const visitType = (d: Decl): void => {
    if (d.kind !== 'type') return
    for (const a of d.annotations) blanks.push([a.span.startOffset, a.span.endOffset])
    // An enum declares no methods and its `: int` base is an underlying type, never a supertype.
    if (d.form !== 'enum') {
      const methods: CsMethod[] = []
      classes.push({
        name: d.name,
        file: f.rel,
        bases: d.bases.map(b => simpleName(textOf(text, b.span))).filter(Boolean),
        attrs: attrsOf(text, d.annotations, 'type'),
        methods,
        ownArgs: ownArgsOf(text, d.members),
      })
      for (const m of d.members) {
        if (m.kind !== 'function' || m.body === null || !isIdent(m.name)) continue
        for (const a of m.annotations) blanks.push([a.span.startOffset, a.span.endOffset])
        methods.push(methodOf(m))
      }
    }
  }
  const policies: Array<{ key: string; roleArgs: string[] }> = []
  const visitExpr = (e: Expr): void => {
    if (e.kind !== 'call' || calleeName(e.callee) !== 'AddPolicy') return
    const [nameArg, ...rest] = e.args
    if (nameArg === undefined) return
    const roleArgs: string[] = []
    const collect = {
      expr: (x: Expr): void => {
        if (x.kind === 'call' && calleeName(x.callee) === 'RequireRole')
          roleArgs.push(argListText(text, x.args))
      },
      decl: (): void => undefined,
    }
    walkStmts(
      rest.map((a): Stmt => ({ kind: 'expr', expr: a.value, span: a.span })),
      collect,
    )
    const [key] = argsOf(text, [nameArg]).positional
    if (key !== undefined) policies.push({ key: policyKey(key), roleArgs })
  }
  const visitor = { expr: visitExpr, decl: visitType }
  for (const d of sf.decls) walkDecl(d, visitor)
  walkStmts(sf.topLevel, visitor)
  return { file: f, classes, lines: liveText(text, ranges, blanks).split('\n'), policies }
}

/** `AddPolicy(name, builder)` -> the privileged roles its `RequireRole(..)` calls demand; `null` = role-free or conflicting. */
function collectPolicyRoles(
  files: readonly CsFile[],
  allowSet: (s: string) => string[],
): Map<string, string[] | null> {
  const out = new Map<string, string[] | null>()
  for (const { key, roleArgs } of files.flatMap(f => f.policies)) {
    const roles = roleArgs.flatMap(allowSet)
    const prev = out.get(key)
    const next = roles.length ? [...new Set(roles)] : null
    out.set(
      key,
      prev === undefined ? next : prev && next && prev.join() === next.join() ? prev : null,
    )
  }
  return out
}

interface CsIndex {
  readonly classesByName: ReadonlyMap<string, readonly CsClass[]>
  readonly policies: ReadonlyMap<string, string[] | null>
  readonly allowSet: (s: string) => string[]
}

/** In-repo declarations of a type name (`X` or its `XAttribute` spelling). */
const declsOf = (idx: CsIndex, name: string): readonly CsClass[] =>
  idx.classesByName.get(name) ?? idx.classesByName.get(`${name}${ATTRIBUTE_SUFFIX}`) ?? []

/** Whether the class (or an in-repo base) derives from `target` / implements an authorization filter interface. */
function derives(
  idx: CsIndex,
  cls: CsClass,
  test: (base: string) => boolean,
  seen = new Set<CsClass>(),
): boolean {
  if (seen.has(cls)) return false
  seen.add(cls)
  return cls.bases.some(b => test(b) || declsOf(idx, b).some(c => derives(idx, c, test, seen)))
}

/** Opaque restriction we cannot read as a privileged role set: a permission guard (never a premise, never unguarded). */
const opaqueGuard = (a: CsAttr, action: string): Guard => ({
  kind: 'permission_decorator',
  roles: [],
  line: a.line,
  text: a.text,
  action,
})

/** The `AuthorizeAttribute` inputs of an argument set: `Roles`, and `Policy` (named or first constructor argument). */
interface AuthorizeInputs {
  readonly roles: CsArg | undefined
  readonly policy: CsArg | undefined
}
const authorizeInputs = (args: CsArgs): AuthorizeInputs => ({
  roles: args.named.get('Roles'),
  policy: args.named.get('Policy') ?? args.positional[0],
})
const hasInputs = (i: AuthorizeInputs): boolean => i.roles !== undefined || i.policy !== undefined

/**
 * Guards of one `[Authorize(..)]`-shaped attribute (roles allow set + policy binding); authn-only yields none. A `Roles`
 * list that is not an all-privileged allow set (`"User,Admin"`, an unresolved constant) still restricts: opaque guard.
 */
function authorizeGuards(idx: CsIndex, a: CsAttr, inputs: AuthorizeInputs): Guard[] {
  const out: Guard[] = []
  const { roles: rolesExpr, policy: policyExpr } = inputs
  if (rolesExpr !== undefined) {
    const roles = idx.allowSet(rolesExpr.text)
    out.push(
      roles.length
        ? { kind: 'role_decorator', roles, line: a.line, text: a.text }
        : opaqueGuard(a, `roles:${rolesExpr.text}`),
    )
  }
  if (policyExpr !== undefined && policyExpr.text.trim()) {
    const key = policyKey(policyExpr),
      roles = idx.policies.get(key)
    out.push(
      roles
        ? {
            kind: 'role_decorator',
            roles: [...roles],
            line: a.line,
            text: a.text,
            action: `policy:${key}`,
          }
        : opaqueGuard(a, `policy:${key}`),
    )
  }
  return out
}

/** `typeof(X)` operand of a `[TypeFilter]` / `[ServiceFilter]` attribute. */
function filterTypeOf(a: CsAttr): string | undefined {
  if (a.name !== 'TypeFilter' && a.name !== 'ServiceFilter') return undefined
  for (const arg of [...a.args.positional, ...a.args.named.values()]) {
    const e = arg.expr
    const operand = e.kind === 'unary' && e.op === 'typeof' ? calleeName(e.operand) : null
    if (operand !== null) return simpleName(operand)
  }
  return undefined
}

/** Authorization of an attribute set: any `[AllowAnonymous]` bypasses every `[Authorize]` (ASP.NET Core semantics). */
function resolveAttrs(idx: CsIndex, attrs: readonly CsAttr[]): CsAuthz {
  if (attrs.some(a => a.name === 'AllowAnonymous')) return { kind: 'anonymous' }
  const guards: Guard[] = []
  for (const a of attrs) {
    if (a.name === 'Authorize') {
      guards.push(...authorizeGuards(idx, a, authorizeInputs(a.args)))
      continue
    }
    const filterType = filterTypeOf(a)
    const decl = declsOf(idx, filterType ?? a.name)
    const authzFilter = decl.some(c => derives(idx, c, b => AUTHZ_FILTER_IFACES.has(b)))
    if (
      decl.length > 1 &&
      (authzFilter || decl.some(c => derives(idx, c, b => b === 'Authorize')))
    ) {
      guards.push(opaqueGuard(a, `attribute:${a.name}`)) // two in-repo declarations: never guess which one applies
      continue
    }
    const cls = decl[0]
    if (!cls) continue // framework / unknown attributes carry no authorization
    const authorizeSubclass = !filterType && derives(idx, cls, b => b === 'Authorize'),
      own = authorizeInputs(authorizeSubclass ? cls.ownArgs : EMPTY_ARGS)
    const gs = authorizeSubclass
      ? authorizeGuards(idx, a, hasInputs(own) ? own : authorizeInputs(a.args))
      : []
    // A subclass whose `Roles` / `Policy` we cannot read, or any in-repo authorization filter, stays opaque.
    guards.push(
      ...(gs.length
        ? gs
        : hasInputs(own) || authzFilter
          ? [opaqueGuard(a, `attribute:${cls.name}`)]
          : []),
    )
  }
  return { kind: 'guards', guards }
}

/** Attributes of a class and its in-repo base chain (`undefined` when a base name is ambiguous: fail closed). */
function classChainAttrs(
  idx: CsIndex,
  cls: CsClass,
  seen = new Set<CsClass>(),
): CsAttr[] | undefined {
  if (seen.has(cls)) return []
  seen.add(cls)
  const out = [...cls.attrs]
  for (const b of cls.bases) {
    const decls = idx.classesByName.get(b) ?? []
    if (decls.length > 1) return undefined
    if (decls.length === 1) {
      const inherited = classChainAttrs(idx, decls[0]!, seen)
      if (!inherited) return undefined
      out.push(...inherited.filter(a => a.name !== 'Route' || !out.some(o => o.name === 'Route')))
    }
  }
  return out
}

/** First string-literal template argument of a routing attribute. */
const routeTemplate = (a: CsAttr): string | undefined => {
  const arg = a.args.named.get('Template') ?? a.args.positional[0]
  return arg?.expr.kind === 'string' ? arg.expr.value : undefined
}

/** Case-insensitive replacement of every `token` occurrence (route template `[controller]` / `[action]`). */
function replaceToken(s: string, token: string, value: string): string {
  const lower = s.toLowerCase(),
    needle = token.toLowerCase()
  let out = '',
    from = 0
  for (let k = lower.indexOf(needle); k >= 0; k = lower.indexOf(needle, from)) {
    out += s.slice(from, k) + value
    from = k + needle.length
  }
  return out + s.slice(from)
}

/** Route template parameters `{id}`, `{id:int?}`, `{*rest}`, `{**slug}` -> `:name`; other braces stay verbatim. */
function routeParams(path: string): string {
  let out = '',
    k = 0
  while (k < path.length) {
    const close = path[k] === '{' ? path.indexOf('}', k + 1) : -1
    if (close < 0) {
      out += path[k]
      k += 1
      continue
    }
    let s = k + 1
    while (path[s] === '*' && s < k + 3) s += 1
    let e = s
    while (isWordChar(path[e])) e += 1
    if (isIdentStart(path[s])) {
      out += `:${path.slice(s, e)}`
      k = close + 1
    } else {
      out += path[k]
      k += 1
    }
  }
  return out
}

/** `METHOD /path` of an action from its `[Http*]` / `[Route]` attributes and the class route prefix. */
function routeHintOf(cls: CsClass, classAttrs: readonly CsAttr[], m: CsMethod): string | undefined {
  const verbAttr = m.attrs.find(a => HTTP_VERB_ATTRS.has(a.name)),
    routeAttr = m.attrs.find(a => a.name === 'Route')
  if (!verbAttr && !routeAttr) return undefined
  const verb = verbAttr ? (HTTP_VERB_ATTRS.get(verbAttr.name) ?? 'ANY') : 'ANY'
  const tmpl =
    (verbAttr && routeTemplate(verbAttr)) ?? (routeAttr && routeTemplate(routeAttr)) ?? ''
  const prefixAttr = classAttrs.find(a => a.name === 'Route'),
    prefix = prefixAttr ? (routeTemplate(prefixAttr) ?? '') : ''
  const rooted = tmpl.startsWith('~/') ? tmpl.slice(1) : tmpl
  const raw = rooted.startsWith('/') ? rooted : joinPath(prefix, tmpl)
  const controller = cls.name.endsWith(CONTROLLER_SUFFIX)
    ? cls.name.slice(0, -CONTROLLER_SUFFIX.length)
    : cls.name
  const path = routeParams(
    replaceToken(replaceToken(raw, '[controller]', controller), '[action]', m.name),
  )
  return `${verb} ${joinPath(path)}`
}

/**
 * Parse every `.cs` file of the index into policy units. Attribute guards (class chain + action) are folded into each
 * unit here, so `classGuards` stays empty and `[AllowAnonymous]` cleanly removes them; body lines keep the shared
 * line-local guard grammar (`User.IsInRole(..)`, role comparisons).
 */
export function parseCsharpFiles(
  host: PolicyUnitParseHost,
  allowSet: (argsText: string) => string[],
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
): ParsedFile[] {
  const csFiles = files.flatMap(f => {
    const sf = f.ext === '.cs' ? syntaxOf(f) : null
    return sf === null ? [] : [scanFile(f, sf)] // unparsed files drop (fail closed)
  })
  const classesByName = new Map<string, CsClass[]>()
  for (const c of csFiles.flatMap(x => x.classes))
    classesByName.set(c.name, [...(classesByName.get(c.name) ?? []), c])
  const idx: CsIndex = { classesByName, policies: collectPolicyRoles(csFiles, allowSet), allowSet }
  return csFiles.map(({ file, classes, lines }) => {
    const units: Unit[] = []
    for (const cls of classes) {
      const chain = classChainAttrs(idx, cls)
      const policyClass = host.POLICY_CLASS_RE.test(cls.name)
      for (const m of cls.methods) {
        if (m.name === cls.name) continue // constructor
        const own = resolveAttrs(idx, m.attrs),
          inherited = chain ? resolveAttrs(idx, chain) : undefined
        const anonymous = own.kind === 'anonymous' || inherited?.kind === 'anonymous'
        const attrGuards = anonymous
          ? []
          : [
              ...(inherited?.kind === 'guards' ? inherited.guards : []),
              ...(own.kind === 'guards' ? own.guards : []),
            ]
        const bodyGuards = lines
          .slice(m.line - 1, m.end)
          .flatMap((l, k) =>
            host.detectGuards(l, 'csharp', m.line + k, ...lineGuardContext(lines, m.line - 1 + k)),
          )
        const bodyLines = lines.slice(m.line, m.end)
        const span = lines.slice(m.deco - 1, m.end).join('\n'),
          body = bodyLines.join('\n')
        const routeHint = routeHintOf(cls, chain ?? cls.attrs, m)
        const isPrivate = !m.isPublic || m.attrs.some(a => a.name === 'NonAction')
        units.push({
          name: m.name,
          file: file.rel,
          lang: 'csharp',
          start: m.line,
          end: m.end,
          deco: m.deco,
          cls: cls.name,
          resource: host.normRes(cls.name),
          isPrivate,
          policyClass,
          handlerLike: !policyClass && (!!routeHint || host.HANDLER_CLASS_RE.test(cls.name)),
          isServerAction: false,
          mutatesRole: bodyMutatesRole(host, bodyLines),
          denySignal:
            host.opaqueDeny(body, 'csharp') || m.denies || body.includes(ACCESS_EXCEPTION),
          tokens: new Set(identifiersIn(span)),
          guards: [...attrGuards, ...bodyGuards],
          ...(routeHint ? { routeHint } : {}),
          ...(chain ? {} : { ambiguous: true }),
        })
      }
    }
    return { file: file.rel, lang: 'csharp' as const, units, classGuards: [] }
  })
}
