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
 * target, `,` continues the previous attribute's group). Retire once `Annotation` carries its target. Each call opens
 * its own polyglot index (disposed on return) until `parseCsharpFiles` receives the run-scoped syntax reader (ticket
 * C61-W2-PHP-CS-CONTEXT-SYNTAX).
 */
import { identifiersIn, type RepoSourceFile } from './data-access-obligations.ts'
import { lineGuardContext } from './policy-role-sets.ts'
import { joinPath } from './policy-surface-cohorts.ts'
import type { Guard, ParsedFile, Unit } from './policy-model-types.ts'
import { bodyMutatesRole, type PolicyUnitParseHost } from './policy-unit-parse.ts'
import { walkDecl, walkStmts } from '../syntax/flow.ts'
import { createPolyglotSyntaxIndex } from '../syntax/index.ts'
import { createPolyglotLowerFn } from '../syntax/polyglot-client.ts'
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
const HTTP_VERB_ATTR_RE = /^Http(Get|Post|Put|Patch|Delete|Head|Options)$/
const AUTHZ_FILTER_IFACE_RE = /^I(?:Async)?AuthorizationFilter$/
const CS_DENY_RE = /\b(?:Forbid|Challenge)\s*\(/
const ACCESS_EXCEPTION = 'UnauthorizedAccessException'
const ROUTE_PARAM_RE = /\{\*{0,2}([A-Za-z_]\w*)[^}]*\}/g
const IDENT_RE = /^[A-Za-z_]\w*$/
/** Attribute targets that decorate the declaration itself (`[return: X]` / `[assembly: X]` never do). */
const DECLARATION_TARGETS = new Set(['method', 'type'])
const ASSIGNABLE_ARGS = new Set(['Roles', 'Policy'])
const TYPE_FORMS = new Set(['class', 'struct', 'interface', 'record'])
const EMPTY_ARGS: CsArgs = { named: new Map(), positional: [] }

const simpleName = (qualified: string): string => {
  const last = qualified.trim().split('.').pop() ?? ''
  const bare = last.replace(/[<(][\s\S]*$/, '').trim()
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
    while (k >= 0 && /\s/.test(text[k]!)) k -= 1
    if (text[k] === ':' && text[k - 1] !== ':') {
      let s = k - 1
      while (s >= 0 && /\s/.test(text[s]!)) s -= 1
      const end = s + 1
      while (s >= 0 && /\w/.test(text[s]!)) s -= 1
      group = text.slice(s + 1, end)
    } else if (text[k] !== ',') group = null
    return group
  })
}

/** Attributes of a declaration that decorate it (target-less, `method:` or `type:`). */
function attrsOf(text: string, anns: readonly Annotation[]): CsAttr[] {
  const targets = annotationTargets(text, anns)
  return anns.flatMap((a, k) => {
    const target = targets[k] ?? null
    const name = simpleName(a.name)
    if ((target !== null && !DECLARATION_TARGETS.has(target)) || !IDENT_RE.test(name)) return []
    const at = a.span
    return [{ name, args: argsOf(text, a.args), line: at.startLine, text: `[${textOf(text, at)}]` }]
  })
}

/** `Roles = <expr>` / `Policy = <expr>` assignments and `: base(..)` arguments in a type's own members. */
function ownArgsOf(text: string, members: readonly Decl[]): CsArgs {
  const named = new Map<string, CsArg>(),
    positional: CsArg[] = []
  for (const m of members) {
    if (m.kind === 'variable' && ASSIGNABLE_ARGS.has(m.name) && m.value !== null)
      named.set(m.name, { text: textOf(text, m.value.span), expr: m.value })
    if (m.kind !== 'function' || m.body === null) continue
    for (const s of m.body) {
      if (s.kind === 'assign')
        for (const t of s.targets) {
          const name = t.kind === 'ident' ? t.name : t.kind === 'member' ? t.property : ''
          if (ASSIGNABLE_ARGS.has(name))
            named.set(name, { text: textOf(text, s.value.span), expr: s.value })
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
  a.expr.kind === 'string' ? a.expr.value : a.text.replace(/\s+/g, '')

/** Source ranges of a statement list the line-local guard grammar reads (compound headers, never their bodies). */
function stmtRanges(
  text: string,
  stmts: readonly Stmt[],
  out: Array<readonly [number, number]>,
): void {
  const header = (s: Stmt, head: Expr | null): void => {
    if (head === null) return
    let end = head.span.endOffset
    while (/[\s)]/.test(text[end] ?? '') && text[end] !== '\n') end += 1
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

/** One traversal of a parsed file: classes, methods, policy registrations and live body lines. */
function scanFile(f: RepoSourceFile, sf: ParsedSyntaxFile): CsFile {
  const { text } = f
  const classes: CsClass[] = [],
    ranges: Array<readonly [number, number]> = [],
    blanks: Array<readonly [number, number]> = []
  const lineStart = (offset: number): number => text.lastIndexOf('\n', offset - 1) + 1
  const methodOf = (m: CsFunction): CsMethod => {
    const attrs = attrsOf(text, m.annotations)
    const sigEnd = m.params.at(-1)?.span.endOffset ?? m.nameSpan.endOffset
    ranges.push([lineStart(m.nameSpan.startOffset), sigEnd])
    let close = sigEnd
    while (/[\s()]/.test(text[close] ?? '') && text[close] !== '\n') close += 1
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
    }
  }
  /** Called by `walkDecl` for every declaration, nested and function-local types included. */
  const visitType = (d: Decl): void => {
    if (d.kind !== 'type') return
    for (const a of d.annotations) blanks.push([a.span.startOffset, a.span.endOffset])
    if (TYPE_FORMS.has(d.form)) {
      const methods: CsMethod[] = []
      classes.push({
        name: d.name,
        file: f.rel,
        bases: d.bases.map(b => simpleName(textOf(text, b.span))).filter(Boolean),
        attrs: attrsOf(text, d.annotations),
        methods,
        ownArgs: ownArgsOf(text, d.members),
      })
      for (const m of d.members) {
        if (m.kind !== 'function' || m.body === null || !IDENT_RE.test(m.name)) continue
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

const hasArgs = (args: CsArgs): boolean => args.named.size > 0 || args.positional.length > 0

/**
 * Guards of one `[Authorize(..)]`-shaped attribute (roles allow set + policy binding); authn-only yields none. A `Roles`
 * list that is not an all-privileged allow set (`"User,Admin"`, an unresolved constant) still restricts: opaque guard.
 */
function authorizeGuards(idx: CsIndex, a: CsAttr, args: CsArgs): Guard[] {
  const out: Guard[] = []
  const rolesExpr = args.named.get('Roles')
  if (rolesExpr !== undefined) {
    const roles = idx.allowSet(rolesExpr.text)
    out.push(
      roles.length
        ? { kind: 'role_decorator', roles, line: a.line, text: a.text }
        : opaqueGuard(a, `roles:${rolesExpr.text}`),
    )
  }
  const policyExpr = args.named.get('Policy') ?? args.positional[0]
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
    if (
      e.kind === 'unary' &&
      e.op === 'typeof' &&
      (e.operand.kind === 'ident' || e.operand.kind === 'member')
    )
      return simpleName(arg.text.replace(/^typeof\s*\(\s*/, '').replace(/\)\s*$/, ''))
  }
  return undefined
}

/** Authorization of an attribute set: any `[AllowAnonymous]` bypasses every `[Authorize]` (ASP.NET Core semantics). */
function resolveAttrs(idx: CsIndex, attrs: readonly CsAttr[]): CsAuthz {
  if (attrs.some(a => a.name === 'AllowAnonymous')) return { kind: 'anonymous' }
  const guards: Guard[] = []
  for (const a of attrs) {
    if (a.name === 'Authorize') {
      guards.push(...authorizeGuards(idx, a, a.args))
      continue
    }
    const filterType = filterTypeOf(a)
    const decl = declsOf(idx, filterType ?? a.name)
    const authzFilter = decl.some(c => derives(idx, c, b => AUTHZ_FILTER_IFACE_RE.test(b)))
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
      own = authorizeSubclass ? cls.ownArgs : EMPTY_ARGS
    const gs = authorizeSubclass ? authorizeGuards(idx, a, hasArgs(own) ? own : a.args) : []
    // A subclass whose `Roles` / `Policy` we cannot read, or any in-repo authorization filter, stays opaque.
    guards.push(
      ...(gs.length
        ? gs
        : hasArgs(own) || authzFilter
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

/** `METHOD /path` of an action from its `[Http*]` / `[Route]` attributes and the class route prefix. */
function routeHintOf(cls: CsClass, classAttrs: readonly CsAttr[], m: CsMethod): string | undefined {
  const verbAttr = m.attrs.find(a => HTTP_VERB_ATTR_RE.test(a.name)),
    routeAttr = m.attrs.find(a => a.name === 'Route')
  if (!verbAttr && !routeAttr) return undefined
  const verb = verbAttr ? HTTP_VERB_ATTR_RE.exec(verbAttr.name)![1]!.toUpperCase() : 'ANY'
  const tmpl =
    (verbAttr && routeTemplate(verbAttr)) ?? (routeAttr && routeTemplate(routeAttr)) ?? ''
  const prefixAttr = classAttrs.find(a => a.name === 'Route'),
    prefix = prefixAttr ? (routeTemplate(prefixAttr) ?? '') : ''
  const raw = /^~?\//.test(tmpl) ? tmpl.replace(/^~/, '') : joinPath(prefix, tmpl)
  const path = raw
    .replace(/\[controller\]/gi, cls.name.replace(/Controller$/, ''))
    .replace(/\[action\]/gi, m.name)
    .replace(ROUTE_PARAM_RE, ':$1')
  return `${verb} ${joinPath(path)}`
}

/** Parsed IR of every `.cs` file through one call-scoped polyglot index (disposed on return); unparsed files drop. */
function scanCsharpFiles(files: readonly RepoSourceFile[]): CsFile[] {
  const index = createPolyglotSyntaxIndex(
    createPolyglotLowerFn({ deadlineAtMs: Number.POSITIVE_INFINITY }),
  )
  try {
    return files.flatMap(f => {
      const sf = index.syntaxOf({ rel: f.rel, realpath: f.rel, text: f.text })
      return sf.kind === 'parsed' ? [scanFile(f, sf)] : []
    })
  } finally {
    index.dispose()
  }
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
): ParsedFile[] {
  const csFiles = scanCsharpFiles(files.filter(f => f.ext === '.cs'))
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
            host.opaqueDeny(body, 'csharp') ||
            CS_DENY_RE.test(body) ||
            body.includes(ACCESS_EXCEPTION),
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
