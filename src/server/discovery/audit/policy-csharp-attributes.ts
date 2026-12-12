/**
 * C# / ASP.NET Core attribute grammar for the policy model extractor (framework grammar only, no target-app identifiers).
 *
 * A structural scan (comments / string literals masked, brace and bracket balanced, Allman-safe) splits every `.cs` file
 * into classes and methods with their attribute groups, then resolves authorization the way ASP.NET Core does:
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
 * `[Http*]` / `[Route]` templates (with `[controller]` / `[action]` tokens) become `METHOD /path` route hints.
 */
import { identifiersIn, type RepoSourceFile } from './data-access-obligations.ts'
import { lineGuardContext } from './policy-role-sets.ts'
import { joinPath } from './policy-surface-cohorts.ts'
import type { Guard, ParsedFile, Unit } from './policy-model-types.ts'
import type { PolicyUnitParseHost } from './policy-unit-parse.ts'

interface CsAttr {
  readonly name: string
  readonly args: string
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
  readonly bodyText: string
}
interface CsFile {
  readonly file: RepoSourceFile
  readonly classes: readonly CsClass[]
  /** `[...]` attribute group offsets: read structurally only, never by the line-local guard grammar. */
  readonly attrSpans: ReadonlyArray<readonly [number, number]>
}
/** Resolved authorization of an attribute set: anonymous bypass, or the guards it imposes. */
type CsAuthz =
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'guards'; readonly guards: readonly Guard[] }

const ATTRIBUTE_SUFFIX = 'Attribute'
const HTTP_VERB_ATTR_RE = /^Http(Get|Post|Put|Patch|Delete|Head|Options)$/
const TYPE_DECL_RE = /\b(?:class|record|struct|interface)\s+([A-Za-z_]\w*)/
const ADD_POLICY_RE = /\bAddPolicy\s*\(/g
const REQUIRE_ROLE_RE = /\bRequireRole\s*\(/g
const NAMED_ARG_RE = /^([A-Za-z_]\w*)\s*=(?!=)\s*([\s\S]*)$/
const AUTHZ_FILTER_IFACE_RE = /^I(?:Async)?AuthorizationFilter$/
const CS_DENY_RE = /\b(?:Forbid|Challenge)\s*\(/
const ACCESS_EXCEPTION = 'UnauthorizedAccessException'
const ASSIGNED_ARG_RE = /\b([A-Z][a-z]+)\s*=(?!=)/g
const MEMBER_ROLE_WRITE_RE = /(?:\.|->)\w*role\s*=(?!=)/i
const ROUTE_PARAM_RE = /\{\*{0,2}([A-Za-z_]\w*)[^}]*\}/g

/** Length-preserving mask: comments always, string / char literals unless `keepStrings` (newlines survive). */
function maskCsharp(text: string, keepStrings: boolean): string {
  const out = text.split('')
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to; k += 1) if (out[k] !== '\n') out[k] = ' '
  }
  let i = 0
  while (i < text.length) {
    const c = text[i],
      n = text[i + 1]
    if (c === '/' && (n === '/' || n === '*')) {
      const e = n === '/' ? text.indexOf('\n', i) : text.indexOf('*/', i + 2)
      const end = e < 0 ? text.length : n === '/' ? e : e + 2
      blank(i, end)
      i = end
      continue
    }
    if (c === '"' || c === "'") {
      const end = literalEnd(text, i)
      if (!keepStrings) blank(i, end)
      i = end
      continue
    }
    i += 1
  }
  // Preprocessor directives (`#region`, `#if DEBUG`) are never part of a declaration header.
  return out
    .join('')
    .split('\n')
    .map(l => (/^\s*#/.test(l) ? ' '.repeat(l.length) : l))
    .join('\n')
}

/** Exclusive end offset of the string / char literal opening at `i` (raw `"""`, verbatim `@"`, regular, char). */
function literalEnd(text: string, i: number): number {
  if (text[i] === "'") {
    for (let k = i + 1; k < text.length; k += 1) {
      if (text[k] === '\\') k += 1
      else if (text[k] === "'" || text[k] === '\n') return k + 1
    }
    return text.length
  }
  let q = 0
  while (text[i + q] === '"') q += 1
  if (q >= 3) {
    const close = text.indexOf('"'.repeat(q), i + q)
    return close < 0 ? text.length : close + q
  }
  if (q === 2) return i + 2 // empty literal `""`
  const verbatim = text[i - 1] === '@' || (text[i - 1] === '$' && text[i - 2] === '@')
  for (let k = i + 1; k < text.length; k += 1) {
    if (verbatim) {
      if (text[k] === '"' && text[k + 1] === '"') k += 1
      else if (text[k] === '"') return k + 1
    } else if (text[k] === '\\') k += 1
    else if (text[k] === '"' || text[k] === '\n') return k + 1
  }
  return text.length
}

/** Offset of the bracket closing the one opened at `open` (masked text), else the text end. */
function matchClose(masked: string, open: number): number {
  const o = masked[open],
    c = o === '(' ? ')' : o === '[' ? ']' : '}'
  let depth = 0
  for (let k = open; k < masked.length; k += 1) {
    if (masked[k] === o) depth += 1
    else if (masked[k] === c && (depth -= 1) === 0) return k
  }
  return masked.length - 1
}

/** Top-level comma split of `text` (bracket depth read on the aligned `masked` copy). */
function topLevelSplit(text: string, masked: string): string[] {
  const out: string[] = []
  let depth = 0,
    from = 0
  for (let k = 0; k < masked.length; k += 1) {
    const ch = masked[k]
    if (ch === '(' || ch === '[' || ch === '{' || ch === '<') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}' || ch === '>') depth -= 1
    else if (ch === ',' && depth === 0) {
      out.push(text.slice(from, k))
      from = k + 1
    }
  }
  out.push(text.slice(from))
  return out.map(s => s.trim()).filter(Boolean)
}

const simpleName = (qualified: string): string => {
  const last = qualified.trim().split('.').pop() ?? ''
  const bare = last.replace(/[<(][\s\S]*$/, '').trim()
  return bare.endsWith(ATTRIBUTE_SUFFIX) && bare.length > ATTRIBUTE_SUFFIX.length
    ? bare.slice(0, -ATTRIBUTE_SUFFIX.length)
    : bare
}

/** Attributes of one `[...]` group (`[return: X]` / `[assembly: X]` targets never decorate a declaration). */
function parseAttrGroup(
  text: string,
  masked: string,
  from: number,
  lineAt: (o: number) => number,
): CsAttr[] {
  const target = /^\s*([A-Za-z_]\w*)\s*:(?!:)/.exec(masked)
  if (target && target[1] !== 'method' && target[1] !== 'type') return []
  const skip = target ? target[0].length : 0
  const out: CsAttr[] = []
  let at = skip
  for (const part of topLevelSplit(text.slice(skip), masked.slice(skip))) {
    const pos = text.indexOf(part, at)
    at = pos + part.length
    const paren = part.indexOf('(')
    const name = simpleName(paren < 0 ? part : part.slice(0, paren))
    if (!/^[A-Za-z_]\w*$/.test(name)) continue
    const args =
      paren < 0
        ? ''
        : part.slice(paren + 1, part.lastIndexOf(')') > paren ? part.lastIndexOf(')') : undefined)
    out.push({ name, args, line: lineAt(from + Math.max(0, pos)), text: `[${part}]` })
  }
  return out
}

/** Base type list of a type declaration header (`class A : B<T>, IC where T : D`), simple names only. */
function baseTypes(header: string): string[] {
  const decl = TYPE_DECL_RE.exec(header)
  if (!decl) return []
  let rest = header.slice(decl.index + decl[0].length)
  if (rest.trimStart().startsWith('<'))
    rest = rest.slice(matchClose(rest.replace(/</g, '(').replace(/>/g, ')'), rest.indexOf('<')) + 1)
  if (rest.trimStart().startsWith('(')) rest = rest.slice(matchClose(rest, rest.indexOf('(')) + 1) // record primary ctor
  const colon = /^\s*:/.exec(rest)
  if (!colon) return []
  const list = rest.slice(colon[0].length).split(/\bwhere\b/)[0] ?? ''
  return topLevelSplit(list, list).map(simpleName).filter(Boolean)
}

/** Structural scan of one masked file: type declarations (nested ok) with their methods and attribute groups. */
function scanFile(f: RepoSourceFile): CsFile {
  const masked = maskCsharp(f.text, false)
  const starts = [0]
  for (let k = 0; k < f.text.length; k += 1) if (f.text[k] === '\n') starts.push(k + 1)
  const lineAt = (o: number): number => {
    let lo = 0,
      hi = starts.length - 1
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (starts[mid]! <= o) lo = mid
      else hi = mid - 1
    }
    return lo + 1
  }
  const classes: CsClass[] = [],
    stack: Array<CsClass | null> = [],
    attrSpans: Array<readonly [number, number]> = []
  const isMethodHeader = (header: string, open: number): boolean =>
    open > 0 && !/=(?!>)/.test(header.slice(0, open)) && !/\boperator\b/.test(header)
  let pending: CsAttr[] = [],
    declStart = -1,
    paren = 0
  const reset = (): void => {
    pending = []
    declStart = -1
    paren = 0
  }
  for (let i = 0; i < masked.length; i += 1) {
    const ch = masked[i]!
    if (/\s/.test(ch)) continue
    if (ch === '[' && declStart < 0) {
      const close = matchClose(masked, i)
      attrSpans.push([i, close + 1])
      pending.push(
        ...parseAttrGroup(f.text.slice(i + 1, close), masked.slice(i + 1, close), i + 1, lineAt),
      )
      i = close
      continue
    }
    if (declStart < 0) declStart = i
    if (ch === '(') paren += 1
    else if (ch === ')') paren -= 1
    else if (ch === ';' && paren === 0) {
      const header = masked.slice(declStart, i),
        cls = stack.at(-1)
      const arrow = header.indexOf('=>'),
        open = header.indexOf('(')
      if (cls && arrow > open && isMethodHeader(header, open)) {
        cls.methods.push(methodOf(header, declStart, i, pending, lineAt))
      }
      reset()
    } else if (ch === '}' && paren === 0) {
      stack.pop()
      reset()
    } else if (ch === '{' && paren === 0) {
      const header = masked.slice(declStart, i),
        cls = stack.at(-1),
        decl = TYPE_DECL_RE.exec(header),
        open = header.indexOf('(')
      if (decl && (open < 0 || decl.index < open)) {
        const close = matchClose(masked, i)
        const c: CsClass = {
          name: decl[1]!,
          file: f.rel,
          bases: baseTypes(header),
          attrs: pending,
          methods: [],
          bodyText: f.text.slice(i, close + 1),
        }
        classes.push(c)
        stack.push(c)
        reset()
        continue
      }
      if (/\bnamespace\b/.test(header)) {
        stack.push(null)
        reset()
        continue
      }
      const close = matchClose(masked, i)
      if (cls && isMethodHeader(header, open))
        cls.methods.push(methodOf(header, declStart, close, pending, lineAt))
      i = close // method / property / enum bodies are skipped whole
      reset()
    }
  }
  return { file: f, classes, attrSpans }
}

function methodOf(
  header: string,
  declStart: number,
  endOffset: number,
  attrs: readonly CsAttr[],
  lineAt: (o: number) => number,
): CsMethod {
  const open = header.indexOf('('),
    ids = identifiersIn(header.slice(0, open).replace(/<[^<>]*>/g, ' '))
  const name = ids.at(-1) ?? '(anonymous)',
    nameAt = header.lastIndexOf(name, open)
  const line = lineAt(declStart + Math.max(0, nameAt))
  return {
    name,
    attrs,
    deco: attrs.length ? Math.min(line, ...attrs.map(a => a.line)) : line,
    line,
    end: lineAt(endOffset),
    isPublic: /\bpublic\b/.test(header.slice(0, open)),
  }
}

/** Value expression of a named attribute / policy argument (`Roles = "A,B"`), positional arguments otherwise. */
function attrArgs(args: string): {
  readonly named: ReadonlyMap<string, string>
  readonly positional: readonly string[]
} {
  const named = new Map<string, string>(),
    positional: string[] = []
  for (const a of topLevelSplit(args, maskCsharp(args, false))) {
    const m = NAMED_ARG_RE.exec(a)
    if (m) named.set(m[1]!, m[2]!.trim())
    else positional.push(a.replace(/^[A-Za-z_]\w*\s*:(?!:)\s*/, ''))
  }
  return { named, positional }
}

/** Policy key of a name expression: string literal contents, else the expression text (`Policies.Admin`, `nameof(X)`). */
const policyKey = (expr: string): string =>
  /^@?"([^"]*)"$/.exec(expr.trim())?.[1] ?? expr.replace(/\s+/g, '')

/** `AddPolicy(name, builder)` -> the privileged roles its `RequireRole(..)` calls demand; `null` = role-free or conflicting. */
function collectPolicyRoles(
  files: readonly RepoSourceFile[],
  allowSet: (s: string) => string[],
): Map<string, string[] | null> {
  const out = new Map<string, string[] | null>()
  for (const f of files) {
    if (!f.text.includes('AddPolicy')) continue
    const masked = maskCsharp(f.text, false)
    for (const m of masked.matchAll(ADD_POLICY_RE)) {
      const open = m.index + m[0].length - 1,
        close = matchClose(masked, open)
      const [nameExpr, ...rest] = topLevelSplit(
        f.text.slice(open + 1, close),
        masked.slice(open + 1, close),
      )
      if (!nameExpr) continue
      const body = rest.join(','),
        bodyMasked = maskCsharp(body, false),
        roles: string[] = []
      for (const r of bodyMasked.matchAll(REQUIRE_ROLE_RE)) {
        const o = r.index + r[0].length - 1
        roles.push(...allowSet(body.slice(o + 1, matchClose(bodyMasked, o))))
      }
      const key = policyKey(nameExpr),
        prev = out.get(key)
      const next = roles.length ? [...new Set(roles)] : null
      out.set(
        key,
        prev === undefined ? next : prev && next && prev.join() === next.join() ? prev : null,
      )
    }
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

/** `Roles = <expr>` / `Policy = <expr>` assignments in a custom `AuthorizeAttribute` subclass (ctor or initializer). */
function customAuthorizeArgs(cls: CsClass): string {
  const masked = maskCsharp(cls.bodyText, false),
    parts: string[] = []
  for (const m of masked.matchAll(ASSIGNED_ARG_RE)) {
    if (m[1] !== 'Roles' && m[1] !== 'Policy') continue
    const from = m.index + m[0].length,
      semi = masked.indexOf(';', from)
    parts.push(`${m[1]} = ${cls.bodyText.slice(from, semi < 0 ? undefined : semi).trim()}`)
  }
  const base = /:\s*base\s*\(/.exec(masked)
  if (base)
    parts.push(
      cls.bodyText.slice(
        base.index + base[0].length,
        matchClose(masked, base.index + base[0].length - 1),
      ),
    )
  return parts.join(', ')
}

/** Opaque restriction we cannot read as a privileged role set: a permission guard (never a premise, never unguarded). */
const opaqueGuard = (a: CsAttr, action: string): Guard => ({
  kind: 'permission_decorator',
  roles: [],
  line: a.line,
  text: a.text,
  action,
})

/**
 * Guards of one `[Authorize(..)]`-shaped attribute (roles allow set + policy binding); authn-only yields none. A `Roles`
 * list that is not an all-privileged allow set (`"User,Admin"`, an unresolved constant) still restricts: opaque guard.
 */
function authorizeGuards(idx: CsIndex, a: CsAttr, args: string): Guard[] {
  const { named, positional } = attrArgs(args)
  const out: Guard[] = []
  const rolesExpr = named.get('Roles')
  if (rolesExpr !== undefined) {
    const roles = idx.allowSet(rolesExpr)
    out.push(
      roles.length
        ? { kind: 'role_decorator', roles, line: a.line, text: a.text }
        : opaqueGuard(a, `roles:${rolesExpr}`),
    )
  }
  const policyExpr = named.get('Policy') ?? positional[0]
  if (policyExpr !== undefined && policyExpr.trim()) {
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

/** Authorization of an attribute set: any `[AllowAnonymous]` bypasses every `[Authorize]` (ASP.NET Core semantics). */
function resolveAttrs(idx: CsIndex, attrs: readonly CsAttr[]): CsAuthz {
  if (attrs.some(a => a.name === 'AllowAnonymous')) return { kind: 'anonymous' }
  const guards: Guard[] = []
  for (const a of attrs) {
    if (a.name === 'Authorize') {
      guards.push(...authorizeGuards(idx, a, a.args))
      continue
    }
    const filterType = /^(?:Type|Service)Filter$/.test(a.name)
      ? /typeof\s*\(\s*([\w.]+)/.exec(a.args)?.[1]
      : undefined
    const decl = declsOf(idx, filterType ? simpleName(filterType) : a.name)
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
      own = authorizeSubclass ? customAuthorizeArgs(cls) : ''
    const gs = authorizeSubclass ? authorizeGuards(idx, a, own || a.args) : []
    // A subclass whose `Roles` / `Policy` we cannot read, or any in-repo authorization filter, stays opaque.
    guards.push(
      ...(gs.length ? gs : own || authzFilter ? [opaqueGuard(a, `attribute:${cls.name}`)] : []),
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
  const { named, positional } = attrArgs(a.args)
  const expr = named.get('Template') ?? positional[0]
  return expr === undefined ? undefined : /^@?"([^"]*)"$/.exec(expr.trim())?.[1]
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
  const csFiles = files.filter(f => f.ext === '.cs').map(scanFile)
  const classesByName = new Map<string, CsClass[]>()
  for (const c of csFiles.flatMap(x => x.classes))
    classesByName.set(c.name, [...(classesByName.get(c.name) ?? []), c])
  const idx: CsIndex = {
    classesByName,
    policies: collectPolicyRoles(
      files.filter(f => f.ext === '.cs'),
      allowSet,
    ),
    allowSet,
  }
  return csFiles.map(({ file, classes, attrSpans }) => {
    const live = maskCsharp(file.text, true).split('')
    for (const [from, to] of attrSpans)
      for (let k = from; k < to; k += 1) if (live[k] !== '\n') live[k] = ' '
    const lines = live.join('').split('\n')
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
        const span = lines.slice(m.deco - 1, m.end).join('\n'),
          body = lines.slice(m.line, m.end).join('\n')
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
          mutatesRole: MEMBER_ROLE_WRITE_RE.test(body) && host.WRITE_VERB_RE.test(body),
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
