/**
 * Java (Spring method security / JAX-RS / `Right`-enum access rights) and Ruby on Rails role-predicate guard grammar for the policy
 * model extractor. Pure line-level rules: the host extractor (`policy-model-extractor.ts`) owns units, class guards and
 * premise assembly; this module only decides which privileged roles one guard expression REQUIRES.
 *
 *   - Spring `@PreAuthorize` SpEL is evaluated as an or / and expression: a role is claimed only when EVERY disjunct
 *     requires a privileged role (`hasAnyRole('ADMIN','USER')`, `hasRole('ADMIN') or #id == principal.id`,
 *     `permitAll()`, `isAuthenticated()` yield none).
 *   - `@Secured` / `@RolesAllowed` lists are disjunctions: one member-level entry (`ROLE_USER`, `"member"`) yields none.
 *   - A method-level security annotation replaces the class-level one (Spring / JSR-250 semantics), see
 *     {@link javaMethodOverridesClassSecurity}.
 *   - `Right` enum: `checkAccess(Right.ADMIN|PROGRAM, ..)` throws on denial; `hasAccess` / `hasAdminRights` / `hasProgrammingRights`
 *     count only when negated in a denying `if`.
 *   - Rails: role predicates (`administrator?`, `super_admin?`, `role?(:admin)`; names resolved by the host vocabulary) count only in a deny context (`head|render|raise
 *     ... unless pred`, `unless pred` block whose first statement denies, `if !pred` deny) or as a bare predicate statement
 *     (Pundit policy method body). Authentication-only checks (`authenticate_user!`, `@Authenticated`, `isLoggedIn`) never
 *     match any rule here (0-FP direction).
 *   - Java in-body permission checks ({@link javaPermissionCallHits}): a top-level statement call passing one permission
 *     literal (or a `CONST` / `Type.CONST` String constant declared once in-repo) to an in-repo checker that throws when the principal lacks it. Shared by the policy-model producer and
 *     the guard-anchor verifier, so a premise binds only through the check that produced it.
 */
import { deniesOnMatch } from './policy-callee-guards.ts'
import {
  permissionToken,
  type CapabilityGuardHit,
  type CapabilitySourceIndex,
} from './cam-guard-role-operands.ts'
import {
  blockLines,
  CONNECTIVE_RE,
  indentOf,
  LITERAL_GRANT_RE,
  live,
  stripStrings,
  wordsOf,
} from './cam-guard-polyglot-grammar.ts'

/** Role vocabulary helpers supplied by the host extractor (single source of truth for `ROLE_RANK` / `PRIVILEGED_ROLES`). */
export interface JavaRailsRoleTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly rolesInName: (name: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
  readonly rankRoles: (roles: readonly string[]) => string[]
}
export interface JavaRailsGuardPart {
  readonly roles?: string[]
  readonly action?: string
}
export type JavaRailsGuardKind = 'role_decorator' | 'role_call' | 'role_flag'
export type JavaRailsGuardRule = readonly [
  RegExp,
  JavaRailsGuardKind,
  ReadonlySet<'java' | 'ruby'>,
  (m: RegExpExecArray, before: string, post: string) => JavaRailsGuardPart | undefined,
]

/** Extra prefilter words (`Right.PROGRAM` programming right) the host's generic guard-word prefilter does not cover. */
export const JAVA_RAILS_PREFILTER_RE = /Right\.PROGRAM|ProgrammingRights/

const JAVA = new Set<'java'>(['java'])
const RUBY = new Set<'ruby'>(['ruby'])

/** Split at depth-0 occurrences of `sep` (outside parentheses and quotes). */
function splitTop(expr: string, sep: RegExp): string[] {
  const out: string[] = []
  let depth = 0,
    quote = '',
    start = 0
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i]!
    if (quote) {
      if (ch === quote) quote = ''
      continue
    }
    if (ch === "'" || ch === '"') quote = ch
    else if (ch === '(') depth += 1
    else if (ch === ')') depth -= 1
    else if (depth === 0) {
      const m = sep.exec(expr.slice(i))
      if (m && m.index === 0) {
        out.push(expr.slice(start, i))
        i += m[0].length - 1
        start = i + 1
      }
    }
  }
  out.push(expr.slice(start))
  return out.map(s => s.trim()).filter(Boolean)
}

/** Privileged roles required by a role list where ANY entry grants access; one non-privileged entry yields none. */
function anyOfRoles(items: readonly string[], t: JavaRailsRoleTools): string[] {
  const per = items.map(item => t.privRoles(t.rolesInArgs(item)))
  return per.length > 0 && per.every(r => r.length > 0) ? t.rankRoles(per.flat()) : []
}

const SPEL_ROLE_ATOM_RE = /^has(?:Any)?(?:Role|Authority)\s*\(([^()]*)\)$/

/** Privileged roles a SpEL `@PreAuthorize` expression requires on every allowing path (empty when any path is open). */
// Residual Heuristic (Debt): SpEL is an embedded expression language inside a Java string literal, so the polyglot IR
// carries it as one opaque `string`; sunset once a SpEL grammar lowers annotation expressions into IR `Expr` trees.
export function springExpressionRoles(expr: string, t: JavaRailsRoleTools): string[] {
  const disjuncts = splitTop(expr, /^(?:\s+or\s+|\|\|)/i)
  const roles: string[] = []
  for (const d of disjuncts) {
    const required = splitTop(d, /^(?:\s+and\s+|&&)/i).flatMap(c => {
      const atom = c.trim()
      if (/^(?:!|not\s)/i.test(atom)) return []
      if (atom.startsWith('(') && atom.endsWith(')'))
        return springExpressionRoles(atom.slice(1, -1), t)
      const m = SPEL_ROLE_ATOM_RE.exec(atom)
      return m ? anyOfRoles(splitTop(m[1] ?? '', /^,/), t) : []
    })
    if (required.length === 0) return []
    roles.push(...required)
  }
  return t.rankRoles(roles)
}

/** `@Secured({..})` / `@RolesAllowed({..})` entry list (string literals or constant refs). */
const annotationListItems = (inner: string): string[] =>
  splitTop(inner.replace(/^\s*(?:value\s*=\s*)?\{?|\}?\s*$/g, ''), /^,/)

const RIGHT_ENUM_ROLE: Readonly<Record<string, string>> = { ADMIN: 'admin', PROGRAM: 'superadmin' }
const RB_DENY_HEAD_RE =
  /(?:^|[;\s])(?:head|render|raise|redirect_to|throw|fail|return\s+(?:false|head|render|redirect_to)\b|halt)\b[^;]*$/
const RB_DENY_STMT_RE =
  /^\s*(?:head|render|raise|redirect_to|throw|fail|return\s+(?:false|head|render|redirect_to)\b|halt)\b/

const NEGATED_QUALIFIER_RE = /^(?:not|non|un)$/

/**
 * Privileged roles named by a Ruby predicate method: one exact role noun (host vocabulary, incl. aliases such as
 * `administrator`) optionally preceded by ONE scope qualifier (`super_admin?`, `account_owner?`). Compound / negated /
 * derived names (`admin_or_agent?`, `non_admin?`, `admin_mode?`, `adminable?`) name no role.
 */
function rubyRolePredicateRoles(name: string, t: JavaRailsRoleTools): string[] {
  const segs = name.split('_')
  if (segs.length > 2 || NEGATED_QUALIFIER_RE.test(segs.length === 2 ? segs[0]! : '')) return []
  if (t.rolesInArgs(segs[segs.length - 1]!).length === 0) return []
  return t.privRoles(t.rolesInName(name))
}

/**
 * True when a Ruby predicate match sits in a deny context: postfix `deny unless pred`, an `unless pred` block whose first
 * statement denies, a negated `if !pred` / `if not pred` deny, or a bare predicate statement (policy-method body value).
 */
function rubyPredicateDenies(m: RegExpExecArray, before: string, post: string): boolean {
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1)
  const after = m.input.slice(m.index + m[0].length)
  const postfix = /^(.*)\bunless\b[^;]*$/.exec(lineBefore)
  if (postfix && postfix[1]!.trim()) return RB_DENY_HEAD_RE.test(postfix[1]!)
  if (/^\s*unless\b/.test(lineBefore))
    return RB_DENY_STMT_RE.test(post.split('\n').find(l => l.trim()) ?? '')
  if (/\bif\s+(?:!|not\s+)[\w@.&]*$/.test(lineBefore))
    return deniesOnMatch(lineBefore, `${m[0]}${after}`, post)
  return /^\s*[\w@.&]*$/.test(lineBefore) && /^\s*(?:&&[^|]*)?$/.test(after)
}

/** Java + Ruby guard rules, appended to the host `GUARD_RULES` (they replace its generic Spring annotation rules). */
export function javaRailsGuardRules(t: JavaRailsRoleTools): readonly JavaRailsGuardRule[] {
  const priv = (roles: string[]): JavaRailsGuardPart | undefined =>
    roles.length ? { roles } : undefined
  return [
    [
      /@PreAuthorize\(\s*(?:value\s*=\s*)?"([^"]*)"/g,
      'role_decorator',
      JAVA,
      m => priv(springExpressionRoles(m[1] ?? '', t)),
    ],
    [
      /@(?:Secured|RolesAllowed)\s*\(([^)]*)\)/g,
      'role_decorator',
      JAVA,
      m => priv(anyOfRoles(annotationListItems(m[1] ?? ''), t)),
    ],
    [
      /\b(?:checkAccess|checkRight)\s*\(\s*(?:Right\.)?(ADMIN|PROGRAM)\b/g,
      'role_call',
      JAVA,
      m => ({ roles: [RIGHT_ENUM_ROLE[m[1]!]!], action: `right:${m[1]!.toLowerCase()}` }),
    ],
    [
      /!\s*[\w.()]*?\b(?:hasAccess\s*\(\s*(?:Right\.)?(ADMIN|PROGRAM)\b|has(?:Wiki)?(Admin|Programming)Rights\s*\()/g,
      'role_call',
      JAVA,
      (m, before, post) => {
        const lineBefore = before.slice(before.lastIndexOf('\n') + 1)
        if (!deniesOnMatch(lineBefore, m.input.slice(m.index), post)) return undefined
        const right = m[1] ?? (m[2] === 'Admin' ? 'ADMIN' : 'PROGRAM')
        return { roles: [RIGHT_ENUM_ROLE[right]!], action: `right:${right.toLowerCase()}` }
      },
    ],
    [
      /\.([a-z]\w*)\?/g,
      'role_flag',
      RUBY,
      (m, before, post) =>
        rubyPredicateDenies(m, before, post)
          ? priv(rubyRolePredicateRoles(m[1] ?? '', t))
          : undefined,
    ],
    [
      /\.role\?\s*\(?\s*[:'"](\w+)['"]?\s*\)?/g,
      'role_flag',
      RUBY,
      (m, before, post) =>
        rubyPredicateDenies(m, before, post)
          ? priv(t.privRoles(t.rolesInArgs(m[1] ?? '')))
          : undefined,
    ],
  ]
}

/** Spring method security (`@PreAuthorize` / `@PostAuthorize` / `@Secured`). */
const SPRING_METHOD_SECURITY_RE = /^\s*@(?:(?:Pre|Post)Authorize|Secured)\b/
/** JSR-250 / Vaadin method security (`@RolesAllowed` / `@PermitAll` / `@DenyAll` / `@AnonymousAllowed`). */
const JSR250_METHOD_SECURITY_RE = /^\s*@(?:(?:Roles|Anonymous)Allowed|(?:Permit|Deny)All)\b/

/**
 * Spring / JSR-250: a method-level security annotation REPLACES the class-level one (`@PermitAll` on a method of a
 * `@RolesAllowed("admin")` class is open), so class-level annotation guards must not be unioned onto that method.
 */
export function javaMethodOverridesClassSecurity(
  lines: readonly string[] | undefined,
  deco: number,
  start: number,
): boolean {
  return (
    !!lines &&
    lines
      .slice(Math.max(0, deco - 1), start)
      .some(l => SPRING_METHOD_SECURITY_RE.test(l) || JSR250_METHOD_SECURITY_RE.test(l))
  )
}

// ---- Java in-body permission checks (`context.authenticatedUser().validateHasPermissionTo("CREATE_X")`) ----------

/**
 * A Java method declaration header: modifier / type-parameter / return-type tokens, then the name (group 1, group 2
 * the parameter list) and an optional `throws` clause; any token sequence matches, so no modifier vocabulary is read.
 */
const JAVA_METHOD_HEAD_RE =
  /^\s*((?:[\w.$<>[\],?]+\s+)+)([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*(?:throws\s+[\w.$,\s]+?)?\s*\{?\s*$/
/** The opening line of a (possibly multi-line, annotated-parameter) method declaration: group 2 the name. */
const JAVA_DECL_OPEN_RE = /^\s*((?:[\w.$<>[\],?]+\s+)+)([A-Za-z_$][\w$]*)\s*\((?!.*;\s*$)/
/** Statement keywords a header-shaped line can carry (`else if (x) {`, `return new T() {`): grammar, never a declaration. */
const JAVA_STATEMENT_WORDS: ReadonlySet<string> = new Set([
  'if',
  'else',
  'for',
  'while',
  'switch',
  'catch',
  'return',
  'new',
  'throw',
])
/** `[name, params]` of a declaration-shaped line whose tokens are no statement keyword, else null. */
function javaDecl(re: RegExp, s: string): readonly [string, string] | null {
  const m = re.exec(s)
  if (!m || [...wordsOf(m[1]!), m[2]!].some(w => JAVA_STATEMENT_WORDS.has(w))) return null
  return [m[2]!, m[3] ?? '']
}
const JAVA_STRING_PARAM_RE = /^(?:final\s+)?(?:java\.lang\.)?String\s+([A-Za-z_$][\w$]*)$/
/** A bare statement call on a receiver chain passing ONE literal / constant / `Type.CONST`: callee, argument. */
const JAVA_CALL_STMT_RE =
  /^(?:[A-Za-z_$][\w$]*(?:\s*\(\s*\))?\s*\.\s*)*([A-Za-z_$][\w$]*)\s*\(\s*("(?:[^"\\]|\\.)*"|[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*\)\s*;$/
/** Java type-declaration keywords (grammar): the word after one names the declared type. */
// @syntactic-regex: Java language type-declaration keywords (grammar, never app vocabulary)
const JAVA_TYPE_KEYWORDS: ReadonlySet<string> = new Set(['class', 'interface', 'enum', 'record'])
/**
 * True when `line` declares the type `type`: a whitespace-delimited keyword token followed by a token naming `type`
 * (`class Type<T> {`), strings ignored; a class literal (`Type.class`) is never a keyword token.
 */
const declaresJavaType = (line: string, type: string): boolean => {
  const ts = stripStrings(line).replaceAll('\t', ' ').split(' ').filter(Boolean)
  return ts.some((t, i) => JAVA_TYPE_KEYWORDS.has(t) && wordsOf(ts[i + 1] ?? '')[0] === type)
}
const JAVA_STRING_CONST_RE = /\bfinal\s+String\s+([A-Za-z_$][\w$]*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*;/
const JAVA_IF_RE = /^if\s*\((.*?)\)\s*(\{|throw\b.*)?$/
const JAVA_PRED_CALL_RE =
  /^(!\s*)?(?:[A-Za-z_$][\w$]*(?:\s*\(\s*\))?\s*\.\s*)*([A-Za-z_$][\w$]*)\s*\(([^()]*)\)$/
const JAVA_NEGATED_RETURN_RE =
  /^return\s+!\s*(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*;$/

interface JavaMethod {
  readonly name: string
  readonly line: number
  readonly lines: readonly string[]
  readonly params: readonly string[]
}
const splitArgs = (list: string): string[] =>
  list.trim() ? list.split(',').map(a => a.trim()) : []
/** Every in-repo Java method declaration of `name` (interface / abstract bodiless declarations excluded). */
function javaMethods(index: CapabilitySourceIndex, name: string): JavaMethod[] {
  return index.declarationsOf(name).flatMap(d => {
    const lines = d.file.endsWith('.java') ? index.linesOf(d.file) : null
    const head = lines ? javaDecl(JAVA_METHOD_HEAD_RE, lines[d.line - 1] ?? '') : null
    return lines && head?.[0] === name
      ? [{ name, line: d.line, lines, params: splitArgs(head[1]) }]
      : []
  })
}
const code = (m: JavaMethod, k: number): string => stripStrings(m.lines[k - 1] ?? '').trim()

/**
 * `held` when every declaration of predicate `name` reads its parameter `at` (no unconditional grant before that
 * read), `lacks` when every one returns the negation of a held predicate of it, else null (external / mixed).
 */
function predicateSense(
  index: CapabilitySourceIndex,
  name: string,
  at: number,
  seen: Set<string>,
): 'held' | 'lacks' | null {
  if (seen.has(name)) return null
  const ds = javaMethods(index, name)
  const senses = ds.map(d => {
    const q = /([A-Za-z_$][\w$]*)$/.exec(d.params[at] ?? '')?.[1]
    const body = blockLines(d.lines, d.line)
    const neg = body.length === 1 ? JAVA_NEGATED_RETURN_RE.exec(code(d, body[0]!)) : null
    const args = splitArgs(neg?.[2] ?? '')
    if (!q) return null
    if (neg) {
      const j = args.indexOf(q)
      if (j < 0 || args.lastIndexOf(q) !== j) return null
      const inner = predicateSense(index, neg[1]!, j, new Set([...seen, name]))
      return inner === 'held' ? 'lacks' : inner === 'lacks' ? 'held' : null
    }
    const read = body.findIndex(k => wordsOf(code(d, k)).includes(q))
    const top = indentOf(d.lines[(body[0] ?? 1) - 1] ?? '')
    const granted = body
      .slice(0, Math.max(0, read))
      .some(k => indentOf(d.lines[k - 1]!) === top && LITERAL_GRANT_RE.test(code(d, k)))
    return read >= 0 && !granted ? 'held' : null
  })
  return senses.length > 0 && senses.every(x => x === senses[0]) ? senses[0]! : null
}

/**
 * True when every in-repo declaration of `name` takes one `String` parameter and throws when the principal lacks it:
 * its first use of the parameter is a top-level `if (!held(.., p, ..))` / `if (lacks(.., p, ..))` (no connective)
 * whose branch throws and never returns, with no earlier return; or a top-level forward `other(p);` to such a checker.
 */
function throwsUnlessPermitted(
  index: CapabilitySourceIndex,
  name: string,
  seen: Set<string>,
): boolean {
  if (seen.has(name)) return false
  const ds = javaMethods(index, name)
  return (
    ds.length > 0 &&
    ds.every(d => {
      const p = d.params.length === 1 ? JAVA_STRING_PARAM_RE.exec(d.params[0]!)?.[1] : undefined
      const body = blockLines(d.lines, d.line)
      const first = p ? body.find(k => wordsOf(code(d, k)).includes(p)) : undefined
      if (
        !p ||
        first === undefined ||
        indentOf(d.lines[first - 1]!) !== indentOf(d.lines[body[0]! - 1]!)
      )
        return false
      if (body.some(k => k < first && /\breturn\b/.test(code(d, k)))) return false
      const fwd = JAVA_CALL_STMT_RE.exec(code(d, first))
      if (fwd && fwd[2] === p)
        return throwsUnlessPermitted(index, fwd[1]!, new Set([...seen, name]))
      const head = JAVA_IF_RE.exec(code(d, first))
      const call =
        head && !CONNECTIVE_RE.test(head[1]!) ? JAVA_PRED_CALL_RE.exec(head[1]!.trim()) : null
      const args = splitArgs(call?.[3] ?? '')
      const at = args.indexOf(p)
      if (!call || at < 0 || args.lastIndexOf(p) !== at) return false
      const sense = predicateSense(index, call[2]!, at, new Set())
      if (sense !== (call[1] ? 'held' : 'lacks')) return false
      const next = body.find(k => k > first)
      const branch = head![2]?.startsWith('throw')
        ? [first]
        : head![2] === '{'
          ? blockLines(d.lines, first)
          : next === undefined
            ? []
            : [next]
      const arm = branch.map(k => code(d, k))
      return arm.some(s => /\bthrow\b/.test(s)) && !arm.some(s => /\breturn\b/.test(s))
    })
  )
}

/** `[name, value]` of every `final String NAME = "value";` declaration on `lines` (numbers `ks`, 1-based). */
const stringConsts = (lines: readonly string[], ks: readonly number[]): [string, string][] =>
  ks.flatMap(k => {
    const c = JAVA_STRING_CONST_RE.exec(lines[k - 1] ?? '')
    return c ? [[c[1]!, c[2]!] as [string, string]] : []
  })

interface JavaTypeBody {
  readonly lines: readonly string[]
  readonly body: readonly number[]
}
/** The body lines of the ONE in-repo Java declaration of type `type` (none or several: `null`). */
function javaTypeBody(index: CapabilitySourceIndex, type: string): JavaTypeBody | null {
  const sites = index.declarationsOf(type).flatMap((d): JavaTypeBody[] => {
    const lines = d.file.endsWith('.java') ? index.linesOf(d.file) : null
    return lines && declaresJavaType(lines[d.line - 1] ?? '', type)
      ? [{ lines, body: blockLines(lines, d.line) }]
      : []
  })
  return sites.length === 1 ? sites[0]! : null
}

/**
 * The opaque literal a permission-call argument names: a string literal; a bare `CONST` (or `this.CONST`) with exactly
 * one `final String CONST = "..";` in the calling file; or `Type.CONST` whose `Type` has exactly one in-repo Java declaration
 * whose own body (nested types included, so a same-named nested constant is ambiguous) holds exactly one such constant.
 * Anything else (static import, inherited / interface-implicit constant, computed value) is `undefined`.
 */
function permissionLiteral(
  index: CapabilitySourceIndex,
  lines: readonly string[],
  arg: string,
): string | undefined {
  if (arg.startsWith('"')) return arg.slice(1, -1)
  const dot = arg.indexOf('.')
  // `this.CONST` names the enclosing class's own field: the same single-declaration rule as a bare same-file `CONST`.
  const scope =
    dot < 0 || arg.slice(0, dot).trim() === 'this'
      ? { lines, body: lines.map((_, i) => i + 1) }
      : javaTypeBody(index, arg.slice(0, dot).trim())
  const name = arg.slice(dot + 1).trim()
  const hits = scope ? stringConsts(scope.lines, scope.body).filter(([n]) => n === name) : []
  return hits.length === 1 ? hits[0]![1] : undefined
}

/**
 * Java in-body permission-check guards on lines `from..to` of one file: a statement call
 * (`context.authenticatedUser().validateHasPermissionTo("CREATE_X");`, or a constant argument resolved by
 * {@link permissionLiteral}: same-file `CONST`, in-repo `Type.CONST`) sitting directly in a method body with no earlier return, whose callee {@link throwsUnlessPermitted}. The
 * literal is the opaque permission token; a conditional / nested call, a concatenated or computed argument, an
 * external or non-throwing callee yields nothing.
 */
export function javaPermissionCallHits(
  index: CapabilitySourceIndex,
  file: { readonly rel: string; readonly lines: readonly string[] },
  from: number,
  to: number,
): CapabilityGuardHit[] {
  return permissionCallSites(index, file, from, to).map(s => s.hit)
}

/**
 * The verifier's anchor form of {@link javaPermissionCallHits}: the permission call on `anchor` itself, else (an anchor
 * on a method declaration head) the calls of that method's own body whose enclosing declaration is that head.
 */
export function javaPermissionCallHitsAt(
  index: CapabilitySourceIndex,
  file: { readonly rel: string; readonly lines: readonly string[] },
  anchor: number,
): CapabilityGuardHit[] {
  const own = javaPermissionCallHits(index, file, anchor, anchor)
  const body = own.length > 0 ? [] : blockLines(file.lines, anchor)
  // A site's `decl` is a parsed Java declaration head, so `decl === anchor` holds only for a head anchor.
  if (body.length === 0) return own
  return permissionCallSites(index, file, body[0]!, body.at(-1)!)
    .filter(s => s.decl === anchor)
    .map(s => s.hit)
}

function permissionCallSites(
  index: CapabilitySourceIndex,
  file: { readonly rel: string; readonly lines: readonly string[] },
  from: number,
  to: number,
): { readonly hit: CapabilityGuardHit; readonly decl: number }[] {
  const { lines } = file
  if (!file.rel.endsWith('.java')) return []
  const hits: { readonly hit: CapabilityGuardHit; readonly decl: number }[] = []
  for (let k = Math.max(1, from); k <= Math.min(to, lines.length); k += 1) {
    const m = JAVA_CALL_STMT_RE.exec((lines[k - 1] ?? '').trim().replace(/\s*\/\/[^"]*$/, ''))
    if (!m) continue
    const literal = permissionLiteral(index, lines, m[2]!)
    const role = literal === undefined ? undefined : permissionToken(literal)
    let decl = k - 1
    while (
      decl >= 1 &&
      !(live(lines[decl - 1]) && indentOf(lines[decl - 1]!) < indentOf(lines[k - 1]!))
    )
      decl -= 1
    const head = decl >= 1 ? javaDecl(JAVA_DECL_OPEN_RE, lines[decl - 1]!) : null
    if (!role || !head) continue
    if (lines.slice(decl, k - 1).some(l => /\breturn\b/.test(stripStrings(l)))) continue
    if (!throwsUnlessPermitted(index, m[1]!, new Set())) continue
    const pattern = (lines[k - 1] ?? '').trim().slice(0, 120)
    hits.push({ hit: { roles: [role], line: k, pattern, symbol: head[0], crossFile: true }, decl })
  }
  return hits
}
