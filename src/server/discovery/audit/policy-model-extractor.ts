/**
 * v10 Phase 3a: polyglot whole-app Policy Model & Role-Restriction Premise Extractor.
 *
 * A zero-LLM, deterministic defensive-QA pass that reads the app's own authorization code (TS/JS, Python, Ruby,
 * Go, PHP, Java, C#) and produces:
 *
 *   - `rules`             one `can(role, action, objectType, scope)` row per recognized guard (decorators, role calls,
 *                         role comparisons / flags, policy & ability checks, `before_action`, route middleware);
 *   - `rolePremises`      explicit role-restriction premises (`whitebox_guard_premise` per role-guarded handler and
 *                         `sibling_handler_premise` per lead). `intra_tenant_rbac_bfla` uses these premises; it never infers
 *                         owner-only from a cross-tenant denial;
 *   - `missingGuardLeads` sibling RBAC divergence: handlers on the SAME resource / controller enforce a privileged
 *                         role while a privileged sibling enforces none. A clean twin, where every privileged handler
 *                         carries the guard, yields zero leads.
 *
 * The patterns are language / framework grammar only, with no target-app identifiers. When a handler shows any authz
 * or deny signal we cannot interpret, it is never a lead (conservative, 0-FP direction). The source walk is the
 * bounded, secret-free, server-first `buildPolicySourceIndex`. Truncation is reported, never silent.
 */
import { resolvePolicyModelScanBudget, type PolicyModelScanOverrides } from '../../run-safety-budgets.ts'
import { enclosingSymbolAt, identifiersIn, type RepoSourceIndex } from './data-access-obligations.ts'
import { buildPolicySourceIndex, withUnifiedPolicyWalk } from './policy-source-walk.ts' // server-first 50k walk: backend guards first
import { buildPolicyGuardIndex, collectCalleeGuards, dropVacuousGuards, expandCalleeHelperFiles, isOptOutGuard, nestGuardShape } from './policy-callee-guards.ts'
import { deniesOnMatch, nonRestrictiveRoleCheck, roleKeyGuardPart, stripOptOutGuards, unanchoredRouteHint } from './policy-callee-guards.ts'
import { acceptsTargetInput, namesUnprovenGuard, ownSchemaPremiseMatcher } from './policy-decorator-spans.ts'
import { cleanlyUnguardedOperation } from './policy-unresolved-callers.ts' // unresolved imported callee: never cleanly unguarded
import { canonicalRoleOperationKey } from './policy-schema-premises.ts' // C25: canonical OperationKey for every premise
import { BOOLEAN_FLAG_READ_RE, booleanFlagGuardPart, extractSchemaRolePremises, readOpenApiSpecFiles, serverActionNameBinder, serverActionOperationHint, type NextServerActionBinding, type SchemaRoleTools } from './policy-schema-premises.ts'
export { bindServerActionsToPolicyLeads, type NextServerActionBinding } from './policy-schema-premises.ts'
import { builderGuardHits, collectBuilderGuardRoles } from './policy-builder-guards.ts' // `role_procedure`: structural `.use()` builders
import { residualDenyText, type RoleLadder } from './privilege-tier-lattice.ts' // C21 privilege-tier lattice
import { collectTrpcRouterKeys } from './trpc-router-keys.ts' // split-file tRPC router keys
import { collectCallArgRoleGuards } from './policy-call-arg-guards.ts' // multi-line role-set call arguments (Next.js / tRPC)
import { callArgAllowSet } from './policy-role-sets.ts' // role allow sets: every token privileged, else no role
import { applyGoRouteTable, goRouteSiblingReads } from './policy-go-routes.ts' // Go route-group table -> METHOD /full/path
import { applyRailsRouteTable } from './policy-ruby-routes.ts' // Rails routes.rb + filters + Pundit -> METHOD /full/path
import { JAVA_RAILS_PREFILTER_RE, javaMethodOverridesClassSecurity, javaRailsGuardRules } from './policy-java-rails-extractors.ts'
import { createPolicyRoleIndex, declaresPolicyClass, isPolicyClassName, isSelfScopePolicyMethod } from './policy-class-scope.ts' // class-scoped policy keys + self_scope
import { collectRoutes, resKey, ROUTE_FILE_RE, trpcRouterDirInfo } from './policy-surface-cohorts.ts'
import { extractSurfaceCohortLeads, type GuardStrengthTier, type RouteEntry, type SurfaceCohortUnit } from './policy-surface-cohorts.ts'
export type { GuardStrengthTier } from './policy-surface-cohorts.ts'
import type { ExtractedRolePremise, GuardLevelLead, MissingRoleGuardLead, PolicyGuardKind, PolicyLanguage, PolicyModel } from './policy-model-types.ts'
import type { Guard, ParsedFile, PolicyRule, PolicyScope, ResourcePolicySummary, Unit } from './policy-model-types.ts'
export type { ExtractedRolePremise, GuardLevelLead, MissingRoleGuardLead, PolicyGuardKind, PolicyLanguage } from './policy-model-types.ts'
export type { PolicyModel, PolicyRule, PolicyScope, ResourcePolicySummary } from './policy-model-types.ts'
import { applyJaxRsRoutes, parseFile, type PolicyUnitParseHost } from './policy-unit-parse.ts' // handler units, route hints, class guards
import { policySyntaxReader } from './policy-unit-parse.ts' // per-extraction view of the run-scoped polyglot IR index
import type { PolicySyntaxCoverage, PolicySyntaxSource } from './policy-model-types.ts'
export type { PolicySyntaxCoverage, PolicySyntaxSource } from './policy-model-types.ts'
import { alwaysExits, walkDecl, walkStmts } from '../syntax/flow.ts'
import type { Decl, Expr, ParsedSyntaxFile, Stmt } from '../syntax/polyglot-ir.ts'
import { policySyntaxDeadlineAtMs, policySyntaxOf, withPolicySyntaxPhase } from './policy-syntax-phase.ts' // bounded IR phases
import { fnv, guardStrengthTierOf, hasAuthnMarker } from './policy-guard-tiers.ts' // guard-strength tiers + lead ids
import { parseCsharpFiles } from './policy-csharp-attributes.ts' // ASP.NET `[Authorize]` / `[AllowAnonymous]` attribute grammar
import { rustIrGuards } from './policy-rust-guards.ts' // Rust early-exit predicate / role `match` guards from the IR
// ---- role vocabulary ------------------------------------------------------------------------------------------

/** Canonical role ladder (most privileged first); `roleHierarchy` is the observed subset in this order. */
export const ROLE_RANK: readonly string[] = [
  'superadmin', 'owner', 'admin', 'manager', 'maintainer', 'moderator', 'staff', 'billing', 'editor', 'member', 'viewer', 'guest',
]
/** Canonical tier ladder for the C21 lattice: ranks at or above `admin` are `tenant_admin_or_owner`. */
export const ROLE_LADDER: RoleLadder = { roles: ROLE_RANK, adminRank: ROLE_RANK.indexOf('admin') }
const PRIVILEGED_ROLES: ReadonlySet<string> = new Set(['superadmin', 'owner', 'admin', 'manager', 'maintainer', 'moderator', 'staff'])
const ROLE_ALIASES: Readonly<Record<string, string>> = { superuser: 'superadmin', administrator: 'admin', sysadmin: 'superadmin' }
const NAME_ROLE_WORDS: readonly string[] = ['superadmin', 'superuser', 'owner', 'admin', 'staff', 'manager', 'maintainer', 'moderator']
const roleOf = (token: string): string | undefined => {
  let t = token.toLowerCase().replace(/[^a-z0-9]/g, '')
  if (t.startsWith('role') && t.length > 4) t = t.slice(4)
  t = ROLE_ALIASES[t] ?? t
  return ROLE_RANK.includes(t) ? t : undefined
}
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
export const rankRoles = (roles: readonly string[]): string[] =>
  uniq(roles).sort((a, b) => (ROLE_RANK.indexOf(a) + 1 || 99) - (ROLE_RANK.indexOf(b) + 1 || 99) || a.localeCompare(b))
/** Roles named explicitly in an argument / literal list (`'ADMIN'`, `Role.OWNER`, `:owner`, `ROLE_ADMIN`). */
const rolesInArgs = (text: string): string[] => rankRoles(identifiersIn(text).map(roleOf).filter((r): r is string => !!r))
/** Roles implied by a guard identifier name (`requireOrgAdmin`, `is_superuser`, `IsOrgOwner`); never a procedure builder. */
const rolesInName = (name: string): string[] => {
  const lower = name.toLowerCase().replace(/[^a-z]/g, '')
  if (lower.includes('ownership')) return []
  const hits = NAME_ROLE_WORDS.filter(w => lower.includes(w)).map(w => ROLE_ALIASES[w] ?? w)
  return rankRoles(hits.includes('superadmin') ? hits.filter(h => h !== 'admin') : hits)
}
export const privRoles = (roles: readonly string[]): string[] => roles.filter(r => PRIVILEGED_ROLES.has(r))
/** Advisory-model roles a PHP principal predicate member names (`isAdministrator` -> `admin`); never host-verified. */
const phpPredicateRoles = (member: string): string[] => privRoles(rolesInName(member))
/** Boolean privilege flag (`admin`, `isAdmin`, `is_staff`, `is_superuser`) -> its tier; `isOwner` flags bind a resource, never a tier. */
const flagRoles = (flag: string): string[] =>
  privRoles(rolesInArgs(flag.replace(/^(?:is|has)_?(?=[A-Za-z])/i, ''))).filter(r => r !== 'owner')
const SCHEMA_TOOLS: SchemaRoleTools = { rolesInArgs, rolesInName, privRoles, rankRoles }
let parseVerdicts: ReturnType<typeof buildPolicyGuardIndex> | undefined // body verdicts of the extraction in progress (set before `parseFile`)
// ---- guard grammar ---------------------------------------------------------------------------------------------

type GuardPart = Partial<Pick<Guard, 'roles' | 'action' | 'objectType' | 'refs'>>
type GuardRule = readonly [RegExp, PolicyGuardKind, ReadonlySet<PolicyLanguage> | null,
  (m: RegExpExecArray, before: string, post: string) => GuardPart | undefined]
const L = (...langs: PolicyLanguage[]): ReadonlySet<PolicyLanguage> => new Set(langs)
const callArgs = (s: string): string[] => callArgAllowSet(s, SCHEMA_TOOLS), args = (s?: string): GuardPart => ({ roles: callArgs(s ?? '') })
const named = (s: string | undefined): GuardPart => ({ roles: rolesInName(s ?? '') })
/** True when a `role:` key sits inside a query filter (`where: { role: ... }`) rather than a write payload. */
const inWhereCtx = (before: string): boolean => before.lastIndexOf('where') > Math.max(before.lastIndexOf('data'), before.lastIndexOf('values'))
/** `if (x.role === 'owner') throw` DENIES the named role (owners may not do X): never a requirement on the caller. */
function deniesNamedRole(m: RegExpExecArray, before: string, post: string): boolean {
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1), after = m.input.slice(m.index + m[0].length)
  if (/!==|!=|\bnot\s+in\b/.test(m[0]) || /(?:!|\bnot\s|\bunless\b)[^&|]*$/.test(lineBefore)) return false
  return /\b(?:if|elif|elsif)\b/.test(lineBefore) && deniesOnMatch(lineBefore, `${m[0]}${after}`, post)
}
const cmp = (m: RegExpExecArray, b: string, post: string): GuardPart | undefined => (deniesNamedRole(m, b, post) ? undefined : args(m[1]))
/** `role` as a whole attribute name or its snake / camel suffix word (`access_role`, `orgRole`), never a substring (`payroll`). */
const ROLE_ATTR_RE = /^(?:[gG]et)?(?:\w*_|\w*[a-z\d](?=Role))?(?:[rR]ole|ROLE)/
/** Runs `fn` only when the member attribute the comparison reads (`first`: its left-hand read, else its right-hand one) names a role. */
const roleRead = (fn: GuardRule[3], first: boolean): GuardRule[3] => (m, b, post) => {
  const attrs = [...m[0].matchAll(/(?:\.|->|\[['":])(\w+)/g)].map(a => a[1]!)
  return ROLE_ATTR_RE.test((first ? attrs[0] : attrs.at(-1)) ?? '') ? fn(m, b, post) : undefined
}
/** Boolean role PREDICATES (`hasRole`, `has_role?`) share the soft grammar: a data-scoping branch is not a guard; asserting calls always are. */
const predicate = (m: RegExpExecArray, b: string, post: string): GuardPart | undefined =>
  (nonRestrictiveRoleCheck(b, m[0], m.input.slice(m.index + m[0].length), post) ? undefined : args(m[1]))
const AUTHN_ONLY = /^(?:IsAuthenticated|AllowAny|IsAuthenticatedOrReadOnly|permissions\.IsAuthenticated|permissions\.AllowAny)$/
const GUARD_RULES: readonly GuardRule[] = [
  [/@Roles\s*\(([^)]*)\)/g, 'role_decorator', L('typescript'), m => args(m[1])],
  [/@UseGuards\s*\(((?:[^()]|\([^()]*\))*)\)/g, 'permission_decorator', L('typescript'), m => {
    const inner = stripOptOutGuards(m[1] ?? ''), shape = nestGuardShape(inner, parseVerdicts)
    const explicit = rankRoles([...rolesInArgs(inner), ...rolesInName(inner)])
    if (!shape.restricts) return undefined // dynamic `*PermissionGuard` never defaults to admin; bare guard classes resolve `canActivate`
    return { roles: explicit.length ? explicit : shape.adminDefault ? ['admin'] : [], action: inner.trim().slice(0, 80) || 'guard', ...(shape.refs.length ? { refs: [...shape.refs] } : {}) }
  }],
  [/\b\w*Permissions?Guard\s*\(([^)]*)\)/g, 'permission_decorator', L('typescript'), (m, b) => {
    if (/@UseGuards\s*\([^)\n]*$/.test(b) || isOptOutGuard(m[0])) return undefined
    const inner = m[1] ?? '', explicit = rankRoles([...rolesInArgs(inner), ...rolesInName(inner)]), admin = nestGuardShape(m[0]).adminDefault
    return { roles: explicit.length ? explicit : admin ? ['admin'] : [], action: inner.trim().slice(0, 80) || 'permission' }
  }],
  [/\b(\w*(?:SuperAdmin|Admin|Owner|Staff)\w*Guard)\b/g, 'role_decorator', L('typescript'), (m, b) =>
    (/@UseGuards\s*\(/.test(b) && !/@UseGuards\s*\([^)\n]*$/.test(b) && !/\bclass\s+$/.test(b) && !isOptOutGuard(m[1]!) ? named(m[1]) : undefined)],
  [/@(?:RequirePermissions?|Permissions|CheckPolicies|CheckAbility)\s*\(\s*['"]?([\w:.-]*)/g, 'permission_decorator', L('typescript'),
    m => ({ action: m[1] || 'permission' })],
  [/\b(?:[rR]equire|[aA]ssert|[cC]heck|[eE]nsure)(?:Any)?Roles?\s*\(([^)]*)\)/g, 'role_call', null, (m, b) => (/@(?:Pre|Post)Authorize\b[^\n]*$/.test(b) ? undefined : args(m[1]))],
  [/\b[hH]as(?:Any)?Roles?\s*\(([^)]*)\)/g, 'role_call', null, (m, b, post) => (/@(?:Pre|Post)Authorize\b[^\n]*$/.test(b) ? undefined : predicate(m, b, post))],
  [/\b(?:has_role\?|has_any_role\?)\s*\(?([^)\n]*)/g, 'role_call', L('ruby', 'python'), predicate],
  [/\.IsInRole\s*\(([^)]*)\)/g, 'role_call', L('csharp'), predicate], // ASP.NET `User.IsInRole("Admin")`
  [/\b(?:require_role|ensure_role|check_role)\s*\(?([^)\n]*)/g, 'role_call', L('ruby', 'python'), m => args(m[1])],
  [/\b(?:require|assert|ensure|must|check|verify|only)\w{0,16}?(?:admin|owner|superuser|staff|manager|maintainer)\w*[!?]?/gi,
    'role_call', null, m => named(m[0])],
  [/\b(?:admin|owner|staff)_?only\b/gi, 'role_call', null, m => named(m[0])],
  [/\b(?:is|can)_?(?:org|team|workspace|organi[sz]ation|project|account|super|site|tenant|instance)?_?(?:admin|owner|superuser|superadmin|staff)\b/gi,
    'role_flag', null, m => named(m[0])],
  [/\.(admin|owner|superuser|superadmin|staff|manager)\?/g, 'role_flag', L('ruby'), m => named(m[1])],
  [BOOLEAN_FLAG_READ_RE, 'role_flag', null, (m, b, post) => booleanFlagGuardPart(m, b, post, flagRoles)], // `if (!x.admin) throw`
  // A bare `role` binding is as often the REQUESTED role (input validation) as the caller's: never a guard.
  // Member reads only (`membership.role`, `self.access_role`): see `roleRead` for the attribute-name grammar.
  [/(?:\.|->|\[['":])\w*(?:[rR]ole|ROLE)\w*['"]?\]?(?:\(\))?(?:\.\w+)?\s*(?:===|!==|==|!=|\.equals\()\s*([\w.:'"-]+)/g,
    'role_comparison', null, roleRead(cmp, true)],
  [/(['"][\w-]+['"]|\b[A-Z]\w*(?:\.|::)\w+)\s*(?:===|!==|==|!=)\s*[\w$?.>-]*(?:\.|->|\[['":])\w*(?:[rR]ole|ROLE)\b/g,
    'role_comparison', null, roleRead(cmp, false)],
  [/\[([^\]]*)\]\s*\.(?:includes|include\?)\(\s*[\w$?.>-]*(?:\.|->)\w*(?:[rR]ole|ROLE)\w*\s*\)/g,
    'role_comparison', null, roleRead(cmp, false)],
  [/(?:\.|\[['"])\w*(?:[rR]ole|ROLE)\w*['"]?\]?\s+(?:not\s+)?in\s+[[({]([^\])}]*)/g, 'role_comparison', L('python'), roleRead(cmp, true)],
  [/\b(roles?)\s*:\s*(?:\{\s*in\s*:\s*\[([^\]]*)\]|\[([^\]]*)\]|([\w.'"]+)(?:\[\s*['"]([\w-]+)['"]\s*\])?)/g, 'role_comparison', L('typescript'), (m, b) => roleKeyGuardPart(m, b, callArgs)],
  [/\b(?:ability|abilities|caslAbility|currentAbility)\.(?:can|cannot)\s*\(\s*['"](\w+)['"]\s*,\s*['"]?(\w+)/g, 'ability_check', L('typescript'),
    m => ({ action: m[1], objectType: m[2] })],
  [/\bauthorize!\s*\(?\s*:(\w+)\s*,\s*@?(\w+)/g, 'ability_check', L('ruby'), m => ({ action: m[1], objectType: m[2] })],
  [/\bauthorize[\s(]+@?(\w+)(?:\s*,\s*:(\w+)\??)?/g, 'policy_authorize', L('ruby'), m => ({ objectType: m[1], ...(m[2] ? { action: m[2] } : {}) })],
  [/\$this->authorize\(\s*['"]([\w-]+)['"](?:\s*,\s*(?:\$(?:\w+->)*(\w+)|\[?\s*(\w+)::class))?/g, 'policy_authorize', L('php'), m => ({ action: m[1], ...(m[2] ?? m[3] ? { objectType: m[2] ?? m[3] } : {}) })],
  [/\bGate::(?:authorize|allows|denies|check|inspect|any)\(\s*\[?\s*['"]([\w-]+)['"]/g, 'policy_authorize', L('php'), m => ({ action: m[1] })],
  [/->(?:can|cannot)\(\s*['"]([\w-]+)['"]/g, 'policy_authorize', L('php'), m => ({ action: m[1] })],
  [/middleware\(\s*\[?\s*['"](can|role|permission|ability|abilities):([^'"]+)['"]/g, 'middleware', L('php'),
    m => (m[1] === 'role' ? args(m[2]) : { action: (m[2] ?? '').split(',')[0] })],
  [/@permission_required\(\s*['"]?([\w.:-]*)/g, 'permission_decorator', L('python'), m => ({ action: m[1] || 'permission' })],
  [/@user_passes_test\(([^)\n]*)/g, 'role_call', L('python'), m => named(m[1])],
  [/@(?:staff_member_required|superuser_required|admin_required)\b/g, 'role_decorator', L('python'), m => named(m[0])],
  [/\bpermission_classes\s*=\s*[[(]([^\])]*)/g, 'permission_class', L('python'), m => {
    const refs = (m[1] ?? '').split(',').map(s => s.trim()).filter(s => s && !AUTHN_ONLY.test(s))
    return refs.length ? { roles: rankRoles(refs.flatMap(rolesInName)), refs: refs.map(r => r.split('.').pop()!), action: refs.join('|') } : undefined
  }],
  [/\b(?:Depends|Security)\(\s*(\w+)\s*(?:\(([^)]*)\))?/g, 'dependency', L('python'),
    m => ({ roles: rankRoles([...rolesInArgs(m[2] ?? ''), ...rolesInName(m[1] ?? '')]), refs: [m[1] ?? ''] })],
  ...javaRailsGuardRules({ rolesInArgs, rolesInName, privRoles, rankRoles }), // Spring SpEL / JSR-250 / XWiki rights / Rails predicates
]
const GUARD_PREFILTER_A = /role|admin|owner|permission|authori|abilit|staff|superuser|procedure|secured|gate::|middleware|depends|useguards/i
const GUARD_PREFILTER_B = /security\(|passes_test|only|manager|maintainer|moderator|\bcan\b|->can/i
const hasGuardWords = (t: string): boolean => GUARD_PREFILTER_A.test(t) || GUARD_PREFILTER_B.test(t) || JAVA_RAILS_PREFILTER_RE.test(t)
function detectGuards(text: string, lang: PolicyLanguage, line: number, pre = '', post: () => string = () => ''): Guard[] {
  if (!hasGuardWords(text)) return []
  const out: Guard[] = []
  for (const [re, kind, langs, fn] of GUARD_RULES) {
    if (langs && !langs.has(lang)) continue
    re.lastIndex = 0
    for (let m = re.exec(text); m; m = re.exec(text)) {
      const g = fn(m, pre + text.slice(0, m.index), post()), soft = kind === 'role_comparison' || kind === 'role_flag'
      if (g && !(soft && nonRestrictiveRoleCheck(pre + text.slice(0, m.index), m[0], text.slice(m.index + m[0].length), post())) && ((g.roles?.length ?? 0) > 0 || g.action || g.objectType || (g.refs?.length ?? 0) > 0)) {
        out.push({ kind, roles: g.roles ?? [], line, text: text.trim().slice(0, 160), ...(g.action ? { action: g.action } : {}),
          ...(g.objectType ? { objectType: g.objectType } : {}), ...(g.refs ? { refs: g.refs } : {}) })
      }
    }
  }
  return out
}
/** String literals, trailing `#` / `//` comments and boolean connectives of one statement (grammar, never vocabulary). */
const COND_TOKEN_RE = /'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|#.*$|\/\/.*$|\|\||&&|\b(?:or|and)\b/g
const CONTINUED_END_RE = /(?:\|\||&&|\b(?:or|and|not)|[([{,\\])\s*$/
const CONTINUING_HEAD_RE = /^\s*(?:\|\||&&|(?:or|and)\b|[)\]}])/
/** `text` split at its boolean connectives (string literals kept whole), up to a trailing comment. */
function boolOperands(text: string): string[] {
  const out: string[] = []
  let from = 0
  for (const t of text.matchAll(COND_TOKEN_RE)) {
    if (t[0][0] === '#' || t[0].startsWith('//')) return [...out, text.slice(from, t.index)]
    if (t[0][0] === "'" || t[0][0] === '"') continue
    out.push(text.slice(from, t.index))
    from = t.index + t[0].length
  }
  return [...out, text.slice(from)]
}
const roleComparisonRoles = (operand: string, lang: PolicyLanguage): string[] =>
  GUARD_RULES.flatMap(([re, kind, langs, fn]) => {
    if (kind !== 'role_comparison' || (langs && !langs.has(lang))) return []
    re.lastIndex = 0
    return [...operand.matchAll(re)].flatMap(m => fn(m, '', '')?.roles ?? [])
  })
/**
 * 0-FP host-verify gate of a polyglot guard anchor (`cam-guard-anchor-verifier.ts`): the condition of the statement at
 * `line` (continuation lines joined; a modifier `x if cond` / `unless cond` reads its condition) is BYPASSABLE when it
 * joins >= 2 boolean operands and some operand is not itself a `role_comparison` read of a role attribute. An entity /
 * ownership operand (`obj.owner == user or u.access_role == R.ADMIN`, `is_owner(o, u) or ...`) admits a caller of any
 * role. Polarity is not analyzed: a conjunctive role + entity requirement fails closed too (never verified).
 */
export function roleConditionBypassable(file: string, lines: readonly string[], line: number): boolean {
  const code = (l: string | undefined): string => boolOperands(l ?? '').join(' && ')
  let a = line, z = line
  while (a > 1 && (CONTINUED_END_RE.test(code(lines[a - 2])) || CONTINUING_HEAD_RE.test(lines[a - 1] ?? ''))) a -= 1
  while (z < lines.length && (CONTINUED_END_RE.test(code(lines[z - 1])) || CONTINUING_HEAD_RE.test(lines[z] ?? ''))) z += 1
  const stmt = lines.slice(a - 1, z).join(' ')
  const head = [...stmt.matchAll(/(?:^|\s)(?:if|elif|elsif|unless)\s/g)].at(-1)
  const operands = boolOperands(head ? stmt.slice(head.index + head[0].length) : stmt)
  if (operands.length < 2) return false
  const lang = LANG_BY_EXT[/\.\w+$/.exec(file)?.[0].toLowerCase() ?? '']
  return !lang || operands.some(op => roleComparisonRoles(op, lang).length === 0)
}
// ---- file structure: classes, handler units, routes ----------------------------------------------------------

const LANG_BY_EXT: Readonly<Record<string, PolicyLanguage>> = {
  '.ts': 'typescript', '.tsx': 'typescript', '.mts': 'typescript', '.cts': 'typescript', '.js': 'typescript', '.jsx': 'typescript', '.mjs': 'typescript',
  '.cjs': 'typescript', '.py': 'python', '.rb': 'ruby', '.go': 'go', '.php': 'php', '.java': 'java', '.cs': 'csharp', '.rs': 'rust',
}
const CLASS_RE = /^\s*(?:export\s+)?(?:default\s+)?(?:(?:public|private|protected|final|abstract|static|sealed|open|data)\s+)*class\s+([A-Za-z_]\w*)(.*)$/
const HANDLER_CLASS_RE = /(?:Controller|Handlers?|Resource|ViewSet|APIView|Views?|Resolver|Router|Api|API|Endpoints?)$/
const HANDLER_DIR_RE = /(?:^|\/)(?:controllers?|handlers?|routers?|routes?|views?|resolvers?|api|endpoints?|actions?|procedures?|trpc)(?:\/|[._-]|$)|(?:^|\/)[\w-]+-(?:router|resolver|controller)(?:\/|$)/i
const HANDLER_FILE_RE = /(?:controller|handler|router|resolver|views|endpoint)s?\.\w+$/i
const isHandlerPath = (rel: string): boolean => HANDLER_DIR_RE.test(rel) || HANDLER_FILE_RE.test(rel)
const POLICY_CLASS_RE = /(?:Policy|Ability|Permission)$|^Is[A-Z]/
const RES_SUFFIX_RE = /(?:Controller|Handlers?|Resource|ViewSet|APIView|Views?|Resolver|Router|Api|API|Endpoints?|Service|Procedures?|Policy)$/
const PRIV_VERB_RE = /delete|destroy|remove|purge|revoke|ban|suspend|promote|demote|transfer|invite|grant|archive|impersonat/i
const PRIV_OBJECT_RE = /role|billing|subscription|setting|permission|member|owner|admin|danger|plan/i
/**
 * Self-service flows (accept an invite, leave a team, edit own profile) are never privileged sibling candidates. Matched
 * on whole name words (`ownershipTransfer` is not `own`), and credential words never mark self-service: a privileged
 * credential reset (`adminResetUserPassword`) carries its own privileged evidence.
 */
const SELF_SERVICE_WORD_RE = /^(?:accept|decline|leave|join|self|profile|login|logout|register|signup|verify|confirm|me|own)$/
const isSelfService = (name: string): boolean => nameWords(name).some(w => SELF_SERVICE_WORD_RE.test(w))
/**
 * Clearly privileged tenant-level actions (grammar only, no app identifiers): tenant teardown (`deleteOrg`,
 * `destroy_workspace`, `OrganizationsController#destroy`), role / permission change, ownership transfer, and
 * billing / plan / API-key / webhook / SSO mutation. These may become a lead with a single owner/admin-guarded
 * sibling mutation (medium confidence). Any other object in the name (`removeTeamMember`) disqualifies the teardown rule.
 */
const TENANT_OBJ_RE = /^(?:orgs?|organi[sz]ations?|workspaces?|teams?|tenants?|compan(?:y|ies))$/
const TEARDOWN_VERB_RE = /^(?:delete|destroy|remove|purge|wipe|close|terminate|deactivate|disable)$/
const FILLER_WORDS: ReadonlySet<string> = new Set(['my', 'current', 'this', 'the', 'by', 'id', 'action', 'handler', 'route', 'procedure', 'entire', 'whole'])
const ROLE_CHANGE_VERB_RE = /^(?:change|update|set|assign|grant|revoke|edit|modify|promote|demote)$/
const ROLE_OBJ_RE = /^(?:roles?|permissions?|privileges?|admins?|owners?)$/
const SENSITIVE_CONFIG_OBJ_RE = /^(?:billing|plans?|subscriptions?|apikeys?|webhooks?|sso|saml|oidc|scim)$/
const CONFIG_MUTATION_VERB_RE =
  /^(?:create|add|update|set|change|edit|modify|delete|remove|destroy|rotate|revoke|regenerate|reset|cancel|upgrade|downgrade|enable|disable|configure)$/
const nameWords = (name: string): string[] =>
  name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/\bapi[\s_-]*keys?\b/gi, 'apikey').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
function tenantPrivilegedAction(name: string, resource: string): boolean {
  const words = nameWords(name), verbs = words.filter(w => TEARDOWN_VERB_RE.test(w))
  const objects = words.filter(w => !TEARDOWN_VERB_RE.test(w) && !FILLER_WORDS.has(w))
  if (verbs.length && (objects.length ? objects.every(w => TENANT_OBJ_RE.test(w)) : TENANT_OBJ_RE.test(resource))) return true
  if (words.includes('transfer') && words.some(w => /^owner(?:ship)?s?$/.test(w) || TENANT_OBJ_RE.test(w))) return true
  if (words.some(w => /^(?:promote|demote)$/.test(w)) || (words.some(w => ROLE_CHANGE_VERB_RE.test(w)) && words.some(w => ROLE_OBJ_RE.test(w)))) return true
  return words.some(w => CONFIG_MUTATION_VERB_RE.test(w)) && words.some(w => SENSITIVE_CONFIG_OBJ_RE.test(w))
}
const KEEP_WITHOUT_ROLES: ReadonlySet<PolicyGuardKind> = new Set(
  ['permission_decorator', 'permission_class', 'policy_authorize', 'ability_check', 'middleware'],
)
const WRITE_VERB_RE = /\b(?:update|create|save|upsert|insert|set|assign|promote|demote|change|patch|put)\w*[!?]?\s*\(|\.(?:update|save|create)\w*[!?]?\b/i
/** Authz / deny signal grammar. Only an OPAQUE one (uninterpretable, or >= admin tier) suppresses a lead; see {@link opaqueDeny}. */
const DENY_SIGNAL_RE =
  /(?<!un)authori[sz]e|permission|forbidden|access_?denied|accessdenied|permission_?denied|statusforbidden|\b403\b|policy|ability|\bcan\?|abort\(/i
/** A deny signal survives once AST-classified weak (authn / member-tier) gates are excised; non-TS stays conservative. */
const opaqueDeny = (body: string, lang: PolicyLanguage): boolean =>
  DENY_SIGNAL_RE.test(body) && (lang !== 'typescript' || DENY_SIGNAL_RE.test(residualDenyText(body, ROLE_LADDER)))
const TS_MULTILINE_METHOD_RE = /^\s*(?:(?:public|private|protected|static|readonly|override|async)\s+)*([A-Za-z_$]\w*)\s*(?:<[^>{};]*>)?\s*\([^)]*$/
const CONTROL_KW_RE = /^(?:if|for|while|switch|catch|return|super|constructor)$/
const normRes = (cls: string): string => resKey(cls.replace(RES_SUFFIX_RE, '')) || resKey(cls)
/** Pinned guard grammar + resource / deny normalizers handed to the unit parser (`policy-unit-parse.ts`). */
const UNIT_HOST: PolicyUnitParseHost = Object.freeze({ detectGuards, normRes, opaqueDeny, inWhereCtx, rolesInName,
  TS_MULTILINE_METHOD_RE, CONTROL_KW_RE, isHandlerPath, CLASS_RE, POLICY_CLASS_RE, HANDLER_CLASS_RE, WRITE_VERB_RE })

// ---- IR guard facts (PHP principal guards, Python inline arms) ---------------------------------------------------

type IfStmt = Extract<Stmt, { kind: 'if' }>
/**
 * Every `if` of a parsed file: nested blocks and function / method bodies; closure bodies only with `intoClosures` (a
 * closure's `if` guards the closure, never the handler enclosing it). `Set`: decls may also sit in `topLevel`.
 */
function ifStatements(sf: ParsedSyntaxFile, intoClosures: boolean): IfStmt[] {
  const out = new Set<IfStmt>()
  const decl = (d: Decl): void => {
    if (d.kind === 'function' && d.body) block(d.body)
    else if (d.kind === 'type') d.members.forEach(decl)
  }
  const block = (ss: readonly Stmt[]): void => ss.forEach(s => {
    if (s.kind === 'if') { out.add(s); block(s.then); block(s.otherwise) } else if (s.kind === 'loop') block(s.body)
    else if (s.kind === 'try') [s.body, ...s.handlers, s.finalizer].forEach(block)
    else if (s.kind === 'decl') decl(s.decl)
  })
  block(sf.topLevel)
  sf.decls.forEach(decl)
  if (!intoClosures) return [...out]
  const visit = { expr: (e: Expr) => (e.kind === 'func' ? block(e.body) : undefined),
    decl: (d: Decl) => (d.kind === 'function' && d.body ? block(d.body) : undefined) }
  walkStmts(sf.topLevel, visit)
  for (const d of sf.decls) walkDecl(d, visit)
  return [...out]
}
const isPhpVar = (e: Expr): boolean => e.kind === 'ident' && e.name.startsWith('$')
/** PHP value-test builtins (`!isset($x)`, `!empty($x)`, `!is_array($x)`): they test a value, never a principal. */
const PHP_VALUE_TESTS: ReadonlySet<string> = new Set(['isset', 'empty'])
/** Literal argument: scalar, bare / class constant (`ROLE_X`, `Role::ADMIN`), or a negated number. */
const phpLiteralArg = (e: Expr): boolean => ['string', 'number', 'bool', 'null'].includes(e.kind) || (e.kind === 'ident' && !isPhpVar(e))
  || (e.kind === 'member' && e.object.kind === 'ident' && !isPhpVar(e.object)) || (e.kind === 'unary' && e.operand.kind === 'number')
/**
 * The member a negated principal predicate reads (`!$cur->isAdministrator()`, `!$cur->admin`, `!$_SESSION['k']`,
 * `!accessible('k')`), when its arguments are all literal: an argument read from a value checks one entity, never a role.
 */
function phpPredicateMember(test: Expr): string | undefined {
  if (test.kind !== 'unary' || test.op !== '!') return undefined
  const e = test.operand
  if (e.kind === 'member' && isPhpVar(e.object)) return e.property
  if (e.kind === 'index' && isPhpVar(e.object) && e.index.kind === 'string') return /^\w+$/.test(e.index.value) ? e.index.value : undefined
  if (e.kind !== 'call' || !e.args.every(a => phpLiteralArg(a.value))) return undefined
  if (e.callee.kind === 'member' && isPhpVar(e.callee.object)) return e.callee.property
  const fn = e.callee.kind === 'ident' && !isPhpVar(e.callee) ? e.callee.name : ''
  return fn && !PHP_VALUE_TESTS.has(fn.toLowerCase()) && !fn.toLowerCase().startsWith('is_') ? fn : undefined
}
/** A consequent statement that leaves or hands off: `exit` (a value-less `throw`), `throw`, a non-`true` `return`, a call, bare `die`. */
const phpLeaves = (s: Stmt): boolean => s.kind === 'throw' || (s.kind === 'return' && !(s.value?.kind === 'bool' && s.value.value))
  || (s.kind === 'expr' && (s.expr.kind === 'call' ? !isPhpVar(s.expr.callee)
    : s.expr.kind === 'ident' && /^(?:die|exit)$/i.test(s.expr.name)))
interface IrGuardSite { readonly line: number; readonly col: number; readonly member: string }
/** Structural PHP principal guards `if (!<predicate>) { <exit / call> }` by header line (advisory model; host-verified elsewhere). */
function phpPrincipalGuards(sf: ParsedSyntaxFile): Map<number, IrGuardSite[]> {
  const out = new Map<number, IrGuardSite[]>()
  for (const s of ifStatements(sf, false)) {
    const member = phpPredicateMember(s.test)
    if (!member || !s.then.some(phpLeaves)) continue
    out.set(s.span.startLine, [...(out.get(s.span.startLine) ?? []), { line: s.span.startLine, col: s.span.startCol, member }])
  }
  return out
}
/** PHP guards whose `if` keyword heads its live line at `line` (an `elseif` arm or a masked dead line reads none). */
const phpGuardsAt = (sites: ReadonlyMap<number, readonly IrGuardSite[]>, text: string, line: number): Guard[] =>
  (sites.get(line) ?? []).filter(g => text.startsWith('if', g.col - 1)).map(g =>
    ({ kind: 'role_call', roles: phpPredicateRoles(g.member), line, text: text.trim().slice(0, 160), action: g.member }))
/**
 * Python `if <cond>: <stmt>` headers whose inline arm neither exits (`return` / `raise`) nor denies (shared deny grammar):
 * the condition is no guard (`if role != 'admin': log(...)` falls through), so its column span is blanked per line.
 */
function pyNonDenyingInlineTests(sf: ParsedSyntaxFile, text: string): Map<number, Array<readonly [number, number]>> {
  const out = new Map<number, Array<readonly [number, number]>>()
  for (const s of ifStatements(sf, true)) {
    const arm = s.then[0], t = s.test.span
    if (!arm || arm.span.startLine !== t.endLine || alwaysExits(s.then, () => false)) continue
    if (deniesOnMatch('', '', text.slice(arm.span.startOffset, arm.span.endOffset))) continue
    for (let k = t.startLine; k <= t.endLine; k += 1)
      out.set(k, [...(out.get(k) ?? []), [k === t.startLine ? t.startCol - 1 : 0, k === t.endLine ? t.endCol - 1 : Infinity]])
  }
  return out
}
const blankSpans = (text: string, spans: readonly (readonly [number, number])[] = []): string =>
  spans.reduce((t, [a, z]) => t.slice(0, a) + ' '.repeat(Math.max(0, Math.min(z, t.length) - a)) + t.slice(Math.min(z, t.length)), text)
/** 1-based lines inside `Opaque` statements / declarations of a parsed file (no IR structure to read there). */
function opaqueLines(sf: ParsedSyntaxFile): Set<number> {
  const out = new Set<number>(), mark = (a: number, z: number): void => { for (let k = a; k <= z; k += 1) out.add(k) }
  const block = (ss: readonly Stmt[]): void => ss.forEach(s => {
    if (s.kind === 'opaque') mark(s.span.startLine, s.span.endLine)
    else if (s.kind === 'if') { block(s.then); block(s.otherwise) } else if (s.kind === 'loop') block(s.body)
    else if (s.kind === 'try') [s.body, ...s.handlers, s.finalizer].forEach(block)
  })
  const visit = { expr: (e: Expr) => (e.kind === 'func' ? block(e.body) : undefined), decl: (d: Decl) =>
    (d.kind === 'opaque' ? mark(d.span.startLine, d.span.endLine) : d.kind === 'function' && d.body ? block(d.body) : undefined) }
  block(sf.topLevel)
  walkStmts(sf.topLevel, visit)
  for (const d of sf.decls) walkDecl(d, visit)
  return out
}
/** Python inline `if <cond>: <arm>` header (greedy: the arm follows the line's last `:`). */
const PY_INLINE_IF_RE = /^\s*(?:el)?if\b.*:\s*([^\s#].*)$/
/** A line with no IR (unparsed file, `Opaque` node) holding an inline `if` whose arm neither exits nor denies: fail closed. */
const pyUnprovenInlineIf = (t: string): boolean => {
  const arm = PY_INLINE_IF_RE.exec(t)?.[1]
  return arm !== undefined && !/^(?:return|raise)\b/.test(arm) && !deniesOnMatch('', '', arm)
}
/** File-scoped unit host: the line grammar plus the file's IR guard facts (PHP / Rust guards; Python without IR fails closed per line). */
function unitHostFor(text: string, lang: PolicyLanguage, sf: ParsedSyntaxFile | null): PolicyUnitParseHost {
  if (sf?.lang === 'php') {
    const sites = phpPrincipalGuards(sf)
    return sites.size === 0 ? UNIT_HOST : { ...UNIT_HOST,
      detectGuards: (t, lang, line, pre, post) => [...detectGuards(t, lang, line, pre, post), ...phpGuardsAt(sites, t, line)] }
  }
  const rust = sf?.lang === 'rust' ? rustIrGuards(text, ifStatements(sf, false), { rolesInName, rolesInArgs, privRoles }) : null
  if (rust) return { ...UNIT_HOST, detectGuards: (t, l, line, pre, post) => [...detectGuards(t, l, line, pre, post), ...rust(t, line)] }
  if (lang !== 'python') return UNIT_HOST
  const blanks = sf ? pyNonDenyingInlineTests(sf, text) : new Map<number, Array<readonly [number, number]>>()
  const opaque = sf ? opaqueLines(sf) : null, noIr = (line: number): boolean => opaque === null || opaque.has(line)
  return opaque !== null && blanks.size === 0 && opaque.size === 0 ? UNIT_HOST : { ...UNIT_HOST, detectGuards: (t, l, line, pre, post) =>
    detectGuards(noIr(line) && pyUnprovenInlineIf(t) ? '' : blankSpans(t, blanks.get(line)), l, line, pre, post) }
}

// ---- assembly ---------------------------------------------------------------------------------------------------

/**
 * Authentication-only markers (session / login / JWT checks that carry no role or permission). Guard detection drops
 * them on purpose (they are not role guards for the sibling-divergence premises); they only lift a `none` tier to
 * `authn_only` for the recall-lead tiering below.
 */
const AUTHN_MARKER_RE = /\bIsAuthenticated\b|\blogin_required\b|\bLoginRequiredMixin\b|\bauthenticate_user!|\brequire_login\b|\brequireAuth\b|\bensureAuthenticated\b|\bisAuthenticated\b|\bprotectedProcedure\b|\bJwtAuthGuard\b|\bAuthGuard\b|\bget_current_user\b|\bcurrent_active_user\b|\bgetServerSession\b|\bwithAuth\b/

/** REST mutation verb route (never a multiplexed `#op` key). */
const REST_MUTATION_ROUTE_RE = /^(?:POST|PUT|PATCH|DELETE)\s+\/[^\s#]*$/i
/** Multiplexed mutation transports: GraphQL mutation field, tRPC POST procedure, Next.js Server Action id. */
const isMultiplexedMutationHint = (hint: string): boolean =>
  hint.includes('#gql:mutation:') || hint.startsWith('POST /api/trpc/') || hint.includes('#next-action:')
/**
 * A unit mutates by STRUCTURE only: an AST role-defining write, a `'use server'` action (POST-only RPC), a multiplexed
 * mutation key, or a REST mutation method on its route. Handler-name substrings never decide (`getPosts`, `getAssets`).
 */
const isMutation = (u: Pick<Unit, 'mutatesRole' | 'isServerAction' | 'routeHint'>): boolean =>
  u.mutatesRole || u.isServerAction || isMultiplexedMutationHint(u.routeHint ?? '') || REST_MUTATION_ROUTE_RE.test(u.routeHint ?? '')
/** Structural verb of a unit from its transport (REST method, `#gql:` kind) and role writes; unknown transport => `manage`. */
const verbOf = (u: Pick<Unit, 'mutatesRole' | 'isServerAction' | 'routeHint'>): string => {
  const method = /^([A-Za-z]+)\s/.exec(u.routeHint ?? '')?.[1]?.toUpperCase()
  if (u.mutatesRole) return 'update'
  if ((u.routeHint ?? '').includes('#gql:query:') || method === 'GET' || method === 'HEAD') return 'read'
  if (!isMutation(u)) return 'manage'
  if (method === 'DELETE') return 'delete'
  if (method === 'PUT' || method === 'PATCH') return 'update'
  return method === 'POST' && REST_MUTATION_ROUTE_RE.test(u.routeHint ?? '') ? 'create' : 'manage'
}
const scopeOf = (text: string, roles: readonly string[]): PolicyScope =>
  roles.includes('superadmin') || /superuser|super_?admin|is_staff|site_?admin|instance_?admin|sysadmin/i.test(text) ? 'global'
    : /org|team|workspace|tenant|member|project|account/i.test(text) ? 'tenant' : 'unknown'

const NO_SYNTAX_COVERAGE: PolicySyntaxCoverage = Object.freeze({ parsed: 0, lineGrammar: 0, 'unparsed.unsupported_language': 0,
  'unparsed.budget_exceeded': 0, 'unparsed.parse_fault': 0 })
/** `Facade::method` static call: the PHP IR spells it `member(ident(Facade), method)`; a namespace prefix is dropped. */
const isStaticCall = (e: Expr, owner: string, method: string): boolean => e.kind === 'member' && e.property === method
  && e.object.kind === 'ident' && (e.object.name.split('\\').at(-1) ?? '') === owner
/**
 * Laravel `Gate::define('ability', <callback>)` registrations -> `[ability, callback source]`. From the IR the callback is
 * the whole argument span (no length cap); the line grammar (no syntax index) reads up to the first `})`.
 */
function gateDefinitions(text: string, sf: ParsedSyntaxFile | null): Array<readonly [string, string]> {
  if (!sf) return [...text.matchAll(/Gate::define\(\s*['"]([\w-]+)['"]([\s\S]*?)\}\s*\)/g)].map(m => [m[1]!, m[2]!] as const)
  const out: Array<readonly [string, string]> = []
  const expr = (e: Expr): void => {
    const [name, ...rest] = e.kind === 'call' && isStaticCall(e.callee, 'Gate', 'define') ? e.args : []
    if (name?.value.kind !== 'string' || !rest.length) return
    out.push([name.value.value, text.slice(rest[0]!.span.startOffset, rest.at(-1)!.span.endOffset)])
  }
  for (const d of sf.decls) walkDecl(d, { expr, decl: () => undefined })
  walkStmts(sf.topLevel, { expr, decl: () => undefined })
  return out
}
interface PolicyModelInput {
  readonly repoRoot?: string; readonly index?: RepoSourceIndex; readonly env?: Readonly<Record<string, string | undefined>>
  /** Explicit caps (clamped to the hard ceilings in `run-safety-budgets.ts`); otherwise `KOVO_POLICY_*` env, then defaults. */
  readonly limits?: PolicyModelScanOverrides
  /** Optional Phase-0 Next.js Server Actions (`pageRoute` + `Next-Action` ID) to bind onto matching `'use server'` leads & premises. */
  readonly runtimeServerActions?: readonly NextServerActionBinding[]
  /** The run's shared polyglot IR index; absent = one bounded extraction-scoped phase (`withPolicySyntaxPhase`). */
  readonly syntax?: PolicySyntaxSource
}
/** Extract the whole-app policy model (rules, role premises, sibling RBAC divergence leads) from a repo root or a prebuilt index. */
export function extractPolicyModel(input: PolicyModelInput): PolicyModel {
  if (input.syntax) return extractPolicyModelWith(input, input.syntax)
  // No run deadline reaches this caller: the phase is bounded by the operator's run wall-clock budget. Index-only
  // callers have no repo root; realpaths are then only the phase index's per-extraction cache keys.
  return withPolicySyntaxPhase(input.repoRoot ?? '/', policySyntaxDeadlineAtMs(), s => extractPolicyModelWith(input, s))
}
function extractPolicyModelWith(input: PolicyModelInput, source: PolicySyntaxSource): PolicyModel {
  const env = input.env ?? process.env, overrides = input.limits ? { overrides: input.limits } : {}
  const lim = withUnifiedPolicyWalk(resolvePolicyModelScanBudget({ env, ...overrides }), env, input.limits?.maxFiles)
  const index = input.index ?? (input.repoRoot ? buildPolicySourceIndex(input.repoRoot, lim.walk) : undefined)
  if (!index) {
    return { rules: [], roleHierarchy: [], resourcePolicies: [], missingGuardLeads: [], rolePremises: [], guardLevelLeads: [],
      truncated: false, filesScanned: 0, syntaxCoverage: NO_SYNTAX_COVERAGE }
  }
  const syntax = policySyntaxReader(source, index.files, ext => LANG_BY_EXT[ext])
  const routeSyntaxOf = policySyntaxOf(source) // route tables / C# attributes: same index, untallied (Java included)
  const parsed: ParsedFile[] = [], routes = new Map<string, RouteEntry<Guard>[]>()
  let truncated = index.truncated
  const trpcKeys = collectTrpcRouterKeys(index.files)
  const guardIndex = buildPolicyGuardIndex(index.files, SCHEMA_TOOLS) // body + mixin verdicts + structural member flag grants
  parseVerdicts = guardIndex // body verdicts BEFORE parsing: `@UseGuards(Opaque)` restricts only by a proven body (C6-P1)
  for (const f of index.files) {
    const lang = LANG_BY_EXT[f.ext]
    if (!lang || lang === 'csharp') continue // C# units come from the structural attribute scan below
    const unitFile = hasGuardWords(f.text) || isHandlerPath(f.rel) || declaresPolicyClass(f.text)
    const sf = unitFile ? syntax.syntaxOf(f) : null, host = unitHostFor(f.text, lang, sf) // IR guard facts of a unit file
    if (ROUTE_FILE_RE.test(f.text)) collectRoutes(f, (t, n) => host.detectGuards(t, lang, n), normRes, routes)
    if (unitFile) parsed.push(parseFile(host, f, lang, sf, trpcKeys))
  }
  // every `.cs` file: class chain + action attributes folded per unit
  parsed.push(...parseCsharpFiles(UNIT_HOST, callArgs, index.files, routeSyntaxOf))
  const helperLang = (ext: string): PolicyLanguage | undefined => (LANG_BY_EXT[ext] === 'csharp' ? undefined : LANG_BY_EXT[ext])
  expandCalleeHelperFiles(index.files, parsed, privRoles,
    f => {
      const lang = helperLang(f.ext)
      return lang && parseFile(unitHostFor(f.text, lang, syntax.syntaxOf(f)), f, lang, syntax.syntaxOf(f), trpcKeys)
    })
  applyJaxRsRoutes(UNIT_HOST, parsed, index.files, routeSyntaxOf)
  const units = parsed.flatMap(p => p.units)
  const callArgTools = { rolesInArgs, privRoles, deniesAuthz: (t: string) => DENY_SIGNAL_RE.test(t) }
  for (const [u, gs] of collectCallArgRoleGuards(index.files, units, callArgTools)) {
    u.guards.push(...gs.map(g => ({ kind: 'role_call' as const, roles: [...g.roles], line: g.line, text: g.text })))
  }
  // Helper guards (`require_owner!`, `requireOrgAdmin()`, DRF `IsOrgOwner`) and policy abilities (Pundit / Laravel / Gate).
  // Policy methods are keyed by class only (`InboxPolicy#show?` -> `inbox.show`, never bare `show`); Gate abilities by name.
  const helperRoles = new Map<string, string[]>(), gateRoles = new Map<string, string[]>(), policyIdx = createPolicyRoleIndex(rankRoles)
  const addRoles = (m: Map<string, string[]>, k: string, roles: readonly string[]): void => {
    if (roles.length) m.set(k, rankRoles([...(m.get(k) ?? []), ...roles]))
  }
  const fileByRel = new Map(index.files.map(f => [f.rel, f.text])), fileLines = new Map<string, readonly string[]>()
  const linesOf = (rel: string): readonly string[] | undefined => {
    let ls = fileLines.get(rel)
    if (!ls) { const text = fileByRel.get(rel); if (text === undefined) return undefined; ls = text.split('\n'); fileLines.set(rel, ls) }
    return ls
  }
  const selfScoped = (u: Unit): boolean => isSelfScopePolicyMethod((linesOf(u.file) ?? []).slice(u.start - 1, u.end),
    k => u.guards.some(g => g.line === u.start + k && privRoles(g.roles).length > 0)) // membership / ownership grant: no role tier
  for (let pass = 0; pass < 2; pass += 1) {
    for (const u of units) {
      const helperHits = [...helperRoles].filter(([h]) => h !== u.name && u.tokens.has(h)).flatMap(([, r]) => r)
      const all = privRoles([...u.guards.flatMap(g => g.roles), ...helperHits])
      if (u.policyClass && u.cls) {
        const policyMethod = isPolicyClassName(u.cls), roles = all.length && policyMethod && selfScoped(u) ? [] : all
        addRoles(helperRoles, u.cls, roles.length ? roles : privRoles(rolesInName(u.cls)))
        if (policyMethod) policyIdx.record(u.cls, `${u.file}#${u.cls}`, u.name, roles)
      } else if (!u.handlerLike || /^(?:require|assert|ensure|check|authori[sz]e|must|verify|guard|only|is|has|can)|(?:required|only|guard)$/i.test(u.name)) {
        if (/require|assert|ensure|check|authori|must|verify|guard|only|admin|owner|staff|role/i.test(u.name)) addRoles(helperRoles, u.name, all)
        else if (u.name === 'canActivate' && u.cls && /Guard$/.test(u.cls)) addRoles(helperRoles, u.cls, all) // NestJS guard class body
      }
    }
  }
  for (const f of index.files) {
    if (f.ext !== '.php' || !f.text.includes('Gate::define')) continue
    for (const [ability, body] of gateDefinitions(f.text, syntax.syntaxOf(f))) {
      addRoles(gateRoles, ability.toLowerCase(), privRoles(body.split('\n').flatMap(l => detectGuards(l, 'php', 0)).flatMap(g => g.roles)))
    }
  }
  const resolve = (g: Guard, unit?: Unit): Guard => {
    const roles = [...g.roles, ...(g.refs ?? []).flatMap(r => helperRoles.get(r) ?? [])]
    if (g.kind === 'policy_authorize' || g.kind === 'middleware' || g.kind === 'ability_check') {
      const action = (g.action ?? unit?.name ?? '').toLowerCase().replace(/\?$/, '')
      const gate = unit?.lang === 'php' ? gateRoles.get(action) : undefined // Laravel `Gate::define` named abilities
      roles.push(...((g.objectType ? policyIdx.lookup(g.objectType, action) : undefined) ?? gate ?? [])) // unresolved: fail closed
    }
    return { ...g, roles: rankRoles(roles) }
  }
  const callee = collectCalleeGuards(units, fileByRel, privRoles, rankRoles, { repoRoot: input.repoRoot }) // OWN guards, pre-resolution
  const builders = collectBuilderGuardRoles(index.files, (t, n, pre, post) => privRoles(detectGuards(t, 'typescript', n, pre, post)
    .flatMap(g => g.roles)), n => helperRoles.get(n), rankRoles, callee.rolesOfCall)
  const bld = builderGuardHits(units, fileByRel, builders.roles, builders.factories, callArgs)
  if (callee.capped || builders.truncatedDefinitions > 0) truncated = true
  const actionFor = serverActionNameBinder(input.runtimeServerActions, units.filter(u => u.isServerAction)) // BH21-01: shared name -> null
  const nameOwners = new Map<string, Set<string>>()
  for (const u of units) if (u.handlerLike) nameOwners.set(u.name.toLowerCase(), (nameOwners.get(u.name.toLowerCase()) ?? new Set()).add(u.resource))
  for (const p of parsed) {
    for (const u of p.units) {
      const lname = u.name.toLowerCase(), helperHits = [...helperRoles].filter(([h]) => h !== u.name && !helperRoles.has(u.name) && u.tokens.has(h))
      const ownSecurity = u.lang === 'java' && javaMethodOverridesClassSecurity(linesOf(u.file), u.deco, u.start) // replaces class-level
      const classGs = ownSecurity ? [] : p.classGuards
        .filter(x => x.cls === u.cls && (!x.g.only || x.g.only.includes(lname)) && !(x.g.except ?? []).includes(lname)).map(x => x.g)
      const exact = routes.get(`${u.resource}#${lname}`) ?? [], byName = u.handlerLike ? routes.get(`#${lname}`) ?? [] : []
      if (byName.some(r => r.guards.length) && (nameOwners.get(lname)?.size ?? 0) > 1) u.ambiguous = true
      u.routeHint ??= (exact[0] ?? byName[0])?.hint; if (unanchoredRouteHint(u.routeHint)) delete u.routeHint // `GET /:a/:b` binds every route
      if (u.isServerAction && !u.routeHint) { // a name declared by >1 `'use server'` unit never binds by name alone (fail closed)
        const hit = actionFor(u.name, u.file)
        if (hit) { u.routeHint = serverActionOperationHint(hit); u.nextActionId = hit.actionId } else if (hit === null) u.ambiguous = true
      }
      u.guards = dropVacuousGuards([
        ...u.guards, ...classGs, ...[...exact, ...byName].flatMap(r => r.guards),
        ...helperHits.map(([h, roles]) => ({ kind: 'role_call' as const, roles, line: u.start, text: h, refs: [h] })),
        ...(bld.byUnit.get(u) ?? []).map(b => ({ kind: 'role_procedure' as const, roles: [...b.roles], line: b.line, text: b.text })),
        ...(callee.byUnit.get(u) ?? []).filter(c => !helperHits.some(([h]) => h === c.ref)).map(c => ({ kind: 'role_call' as const, roles: [...c.roles], line: u.start, text: c.text, refs: [c.ref] })),
      ], guardIndex).map(g => resolve(g, u))
        .filter(g => g.roles.length > 0 || KEEP_WITHOUT_ROLES.has(g.kind)
          || (g.kind === 'before_action' && /authori|permission|polic|access/i.test(g.action ?? '')))
        .filter((g, k, all) => all.findIndex(o => o.line === g.line && o.roles.join() === g.roles.join() && (o.action ?? '') === (g.action ?? '')) === k)
    }
  }
  const goBound = applyGoRouteTable(units, index.files, routeSyntaxOf,
    (ids, a) => privRoles(rankRoles([...ids.flatMap(rolesInName), ...rolesInArgs(a)])),
    w => { const r = roleOf(w); return r !== undefined && !PRIVILEGED_ROLES.has(r) })
  for (const u of applyRailsRouteTable(units, index.files, n => privRoles(rolesInName(n)))) goBound.add(u) // Rails route-bound units
  // Rules.
  const rules: PolicyRule[] = []
  for (const u of units) {
    for (const g of u.guards) {
      for (const role of g.roles.length ? g.roles : [g.kind === 'permission_decorator' || g.kind === 'permission_class' ? 'permission' : 'policy']) {
        if (rules.length >= lim.maxRules) { truncated = true; break }
        rules.push({ role, action: g.action ?? (u.policyClass ? u.name : verbOf(u)),
          objectType: g.objectType ?? (u.cls ? normRes(u.cls) : u.resource),
          scope: scopeOf(`${g.text} ${u.resource}`, g.roles), guardKind: u.policyClass && g.kind === 'role_comparison' ? 'policy_method' : g.kind,
          file: u.file, line: g.line, enclosingSymbol: u.name, language: u.lang, ...(u.routeHint ? { routeHint: u.routeHint } : {}) })
      }
    }
  }
  // Resources, premises, sibling RBAC divergence leads.
  const groups = new Map<string, Unit[]>()
  for (const u of units) {
    if (!u.handlerLike || u.isPrivate || helperRoles.has(u.name) || bld.receivers.has(u.name)) continue
    const groupScope = u.lang === 'typescript' && !u.cls ? trpcRouterDirInfo(u.file)?.dir ?? u.file : u.file
    groups.set(`${groupScope}|${u.resource}`, [...(groups.get(`${groupScope}|${u.resource}`) ?? []), u])
  }
  const resourcePolicies: ResourcePolicySummary[] = [], rolePremises: ExtractedRolePremise[] = [], missingGuardLeads: MissingRoleGuardLead[] = []
  const urPriv = (u: Unit): string[] => privRoles(rankRoles(u.guards.flatMap(g => g.roles))) // two guards on one line may share a role
  const isTenantPriv = (u: Unit): boolean => !isSelfService(u.name) && tenantPrivilegedAction(u.name, u.resource)
  // A structural read (GET / HEAD route, `#gql:query:`) is never a privileged action, whatever its handler is named.
  const isPriv = (u: Unit): boolean => u.mutatesRole || (verbOf(u) !== 'read' && (isTenantPriv(u)
    || (!isSelfService(u.name) && (PRIV_VERB_RE.test(u.name) || (PRIV_OBJECT_RE.test(u.name) && isMutation(u))))))
  const pushPremise = (raw: ExtractedRolePremise): ExtractedRolePremise => { // C25: canonical OperationKey at extraction time
    const p = { ...raw, operationHint: canonicalRoleOperationKey(raw.operationHint) }
    if (rolePremises.length < lim.maxPremises) rolePremises.push(p); else truncated = true
    return p
  }
  for (const hs of groups.values()) {
    const guarded = hs.filter(u => urPriv(u).length > 0), priv = hs.filter(isPriv), first = hs[0]!
    if (!hs.some(u => u.guards.length > 0)) continue
    if (resourcePolicies.length < lim.maxResources) {
      resourcePolicies.push({
        resource: first.resource, file: first.file, language: first.lang, handlers: hs.length, guardedHandlers: hs.filter(u => u.guards.length).length,
        roles: rankRoles(hs.flatMap(u => u.guards.flatMap(g => g.roles))),
        unguardedPrivileged: priv.filter(u => !u.guards.length && !u.ambiguous).map(u => u.name),
      })
    } else truncated = true
    for (const u of guarded) {
      const g = u.guards.find(x => privRoles(x.roles).length)!
      pushPremise({
        kind: 'whitebox_guard_premise', resource: u.resource, operationHint: u.routeHint ?? u.name, requiredRoles: urPriv(u), file: u.file, line: g.line,
        evidenceSummary: `${g.kind} on ${u.name} requires ${urPriv(u).join('|')}`,
      })
    }
    const goReads = goRouteSiblingReads(hs, guarded, goBound) // unguarded GET on a stem whose mutations are all role-guarded
    for (const c of new Set([...priv, ...goReads])) {
      if (c.guards.length || c.denySignal || c.ambiguous) continue
      const sibs = guarded.filter(u => u !== c), guardedPriv = sibs.filter(isPriv).length
      if (!sibs.length) continue
      const share = guardedPriv / Math.max(1, priv.length - 1)
      const reason = c.mutatesRole ? 'role_defining_mutation' as const : 'privileged_sibling_divergence' as const
      const confidence = goReads.has(c) && !priv.includes(c) ? 'medium' as const
        : c.mutatesRole || (sibs.length >= 3 && guardedPriv >= 2 && share >= 0.6) ? 'high' as const
        // 1-guarded-sibling rule: one owner/admin-guarded sibling mutation suffices for a clearly privileged tenant-level action.
        : (sibs.length >= 2 && guardedPriv >= 1) || (isTenantPriv(c) && sibs.some(isMutation)) ? 'medium' as const : undefined
      if (!confidence) continue
      const counts = new Map<string, number>()
      for (const s of sibs) for (const r of urPriv(s)) counts.set(r, (counts.get(r) ?? 0) + 1)
      const requiredRoles = rankRoles([...counts].filter(([, n]) => n * 2 >= sibs.length).map(([r]) => r))
      const names = sibs.slice(0, 6).map(s => s.name), operationHint = c.routeHint ?? `${verbOf(c)} ${c.resource} (${c.name})`
      const siblingPremise: ExtractedRolePremise = {
        kind: 'sibling_handler_premise', resource: c.resource, operationHint, requiredRoles, file: c.file, line: c.start,
        evidenceSummary: `${sibs.length} sibling handler(s) on ${c.resource} (${names.join(', ')}) enforce ${requiredRoles.join('|')}; `
          + `${c.name} enforces no role guard${c.mutatesRole ? ' and performs a role-defining mutation' : ''}`,
      }
      if (missingGuardLeads.length >= lim.maxLeads) { truncated = true; break }
      const rolePremise = pushPremise(siblingPremise)
      missingGuardLeads.push({ guardStrengthTier: 'none', id: `rbac_${fnv(`${c.file}:${c.start}:${c.name}`)}`, language: c.lang, resource: c.resource, file: c.file, line: c.start,
        enclosingSymbol: c.name, operationHint, requiredRoles, guardedSiblings: names, confidence, reason, ...(c.routeHint ? { routeHint: c.routeHint } : {}),
        ...(c.nextActionId ? { nextActionId: c.nextActionId } : {}), rolePremise,
      })
    }
  }
  // Schema annotations (SDL directives, OpenAPI role extensions / privileged scopes) bind their own operation keys.
  const specs = input.repoRoot ? readOpenApiSpecFiles(input.repoRoot, lim.walk) : { files: [], truncated: false }
  if (specs.truncated) truncated = true
  for (const p of extractSchemaRolePremises([...index.files, ...specs.files], SCHEMA_TOOLS, guardIndex)) pushPremise(p)
  // v11 recall leads: tier every handler; weakly guarded sensitive handlers (incl. privileged reads) become upstream leads.
  // Ranked BEFORE the finite cap: weak handlers in files that already carry a verified guard premise (sibling-bearing
  // resolvers / controllers, the highest-signal BFLA candidates) first, so walk order never truncates them away.
  const leadIds = new Set(missingGuardLeads.map(l => `${l.file}:${l.line}`))
  const premiseFiles = new Set(rolePremises.filter(p => p.kind !== 'sibling_handler_premise').map(p => p.file))
  const schemaGuarded = ownSchemaPremiseMatcher(rolePremises, privRoles), cutScan = () => { truncated = true }
  const rankedLeads: [GuardLevelLead[], GuardLevelLead[]] = [[], []], unguardedOps = new Set<string>()
  const cohortUnits: SurfaceCohortUnit[] = [], unitAt = new Map<string, Unit>() // cross-file cohort projection (advisory)
  const levelLead = (u: Unit, guardStrengthTier: GuardStrengthTier, sensitivity: GuardLevelLead['sensitivity']): GuardLevelLead => ({
    id: `guard_${fnv(`${u.file}:${u.start}:${u.name}`)}`, language: u.lang, resource: u.resource, file: u.file, line: u.start,
    enclosingSymbol: u.name, operationHint: u.routeHint ?? `${verbOf(u)} ${u.resource} (${u.name})`, verb: verbOf(u),
    guardStrengthTier, sensitivity, ...(u.routeHint ? { routeHint: u.routeHint } : {}),
    ...(u.nextActionId ? { nextActionId: u.nextActionId } : {}),
    ...(acceptsTargetInput(linesOf(u.file) ?? [], u.start, u.end, cutScan) ? { targetInput: true } : {}) })
  for (const hs of groups.values()) {
    for (const u of hs) {
      const guardTier = schemaGuarded(u) ? 'role_perm' : guardStrengthTierOf(privRoles, u.guards) // own declarative policy premise
      const tier: GuardStrengthTier = guardTier === 'none' && hasAuthnMarker(AUTHN_MARKER_RE, linesOf(u.file), u) ? 'authn_only' : guardTier
      const read = !isMutation(u) && verbOf(u) === 'read' // cohort projection:
      if (!u.ambiguous) cohortUnits.push({ ...u, line: u.start, read, tier: u.denySignal && tier === 'none' ? 'weak_perm' : tier,
        guardRoles: u.guards.map(g => g.roles).filter(r => r.length > 0) })
      unitAt.set(`${u.file}:${u.start}`, u)
      const hint = cleanlyUnguardedOperation(u, tier, callee, () => namesUnprovenGuard(linesOf(u.file) ?? [], u, guardIndex))
      if (hint) unguardedOps.add(canonicalRoleOperationKey(hint))
      if (tier === 'role_perm' || tier === 'owner_only' || u.ambiguous || u.denySignal || leadIds.has(`${u.file}:${u.start}`)) continue
      const privRead = verbOf(u) === 'read' && PRIV_OBJECT_RE.test(`${u.name} ${u.resource}`) && !isSelfService(u.name)
      const sensitivity = isPriv(u) ? 'privileged_action' as const : privRead ? 'privileged_read' as const
        : isMutation(u) ? 'mutation' as const : undefined
      if (!sensitivity) continue
      rankedLeads[premiseFiles.has(u.file) ? 0 : 1].push(levelLead(u, tier, sensitivity))
    }
  }
  const cohort = extractSurfaceCohortLeads(cohortUnits, { linesOf, maxLeads: lim.maxGuardLevelLeads })
  if (cohort.truncated) truncated = true
  // Advisory cohort leads drive the guard-level ranking (never `rolePremises` / `missingGuardLeads`): cohort-flagged
  // handlers rank first, and one the sensitivity grammar skipped joins (divergence: own tier; amplification: weak_perm).
  const atKey = (l: { readonly file: string; readonly line: number }): string => `${l.file}:${l.line}`
  const cohortAt = new Map(cohort.leads.map(l => [atKey(l), l] as const)), ranked = rankedLeads.flat()
  const covered = new Set([...ranked.map(atKey), ...leadIds])
  const joinable = [...cohortAt.values()].filter(l => !covered.has(atKey(l)) && unitAt.has(atKey(l)))
  const joined = joinable.map(l => levelLead(unitAt.get(atKey(l))!,
    l.kind === 'cohort_guard_divergence' ? l.guardStrengthTier : 'weak_perm', l.read ? 'privileged_read' : 'mutation'))
  rankedLeads[0] = [...joined, ...ranked.filter(l => cohortAt.has(atKey(l)))]
  rankedLeads[1] = ranked.filter(l => !cohortAt.has(atKey(l)))
  const allGuardLevelLeads = rankedLeads.flat(), guardLevelLeads = allGuardLevelLeads.slice(0, lim.maxGuardLevelLeads)
  const unguardedOperations = [...unguardedOps].slice(0, lim.maxGuardLevelLeads) // same finite cap as the tier leads
  if (guardLevelLeads.length < allGuardLevelLeads.length || unguardedOperations.length < unguardedOps.size) truncated = true
  // CanCanCan ability rows (`can :manage, Project if user.admin?`) are rules without a handler unit.
  for (const f of index.files) {
    if (f.ext !== '.rb' || !/^\s*can\s+:/m.test(f.text)) continue
    f.text.split('\n').forEach((l, i, ls) => {
      const m = /^\s*can\s+:(\w+)\s*,\s*([\w:]+)/.exec(l)
      if (!m || rules.length >= lim.maxRules) return
      const ctx = [l, ...ls.slice(Math.max(0, i - 3), i).filter(x => /\bif\b|\bwhen\b/.test(x))].join(' ')
      const roles = rankRoles([...detectGuards(ctx, 'ruby', i + 1).flatMap(g => g.roles), ...rolesInArgs(/has_role\?\s*\(?\s*:(\w+)/.exec(ctx)?.[1] ?? '')])
      for (const role of roles.length ? roles : ['user']) {
        rules.push({ role, action: m[1]!, objectType: m[2]!, scope: scopeOf(ctx, roles), guardKind: 'ability_check', file: f.rel, line: i + 1,
          enclosingSymbol: enclosingSymbolAt(ls, i + 1, 'rb').name, language: 'ruby' })
      }
    })
  }
  return {
    rules, roleHierarchy: rankRoles(rules.map(r => r.role).filter(r => ROLE_RANK.includes(r))), resourcePolicies, missingGuardLeads, rolePremises,
    guardLevelLeads, truncated, filesScanned: index.files.length, unguardedOperations, syntaxCoverage: syntax.coverage(),
  }
}
