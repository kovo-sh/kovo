/**
 * C49 Move 3: polyglot (Python / Ruby / Go / Java / PHP) guard-anchor hits over the run-cached WHOLE-REPO policy model
 * (`layer: discovery`), so a controller guard whose roles live in another file (Rails Pundit `authorize @webhook` ->
 * `WebhookPolicy#create?`, a DRF `permission_classes` class, a Go `r.With(RequireAdmin)` middleware) resolves instead
 * of the single-file model forgetting it. Every cross-file definition binds fail closed:
 *
 *   - Linkage is exact: a Pundit / ability guard links only the `(policy class stem, action)` method the extractor's own
 *     policy index keys it by; any other guard links only a definition its own line (or, for a guard bound on the
 *     handler declaration line, the handler body) names: the function / method symbol, or a capitalized class whose
 *     stem is the definition's resource. An unrelated sibling policy (`BillingPolicy#destroy?` under a messages
 *     controller) never links, and a definition that does not attest the claimed role binds nothing. A guard name that
 *     itself names the role (`IsTenantAdmin`, `RequireAdmin`) and is declared in another repo file confers nothing
 *     unless that declaration's body attests the role (an in-repo name is never taken on trust).
 *   - The definition body is verified structurally: each in-body guard line (a name on the declaration line never
 *     confers a role) must be a single-role check (no boolean connective other than a De Morgan-safe positive
 *     conjunction a returned / `unless` grant requires in full, no multi-element role literal set, no
 *     literal-`true` alternative grant) that either has a live deny exit (an `if` / `unless` branch or a modifier
 *     statement that returns / raises / aborts / answers 401 / 403) or is the predicate's own return value.
 *   - A guard anchored inside a policy class itself must be reached by a controller guard (another file) whose route
 *     hint is the probed operation (the controller chain); a free-floating policy method never binds an operation.
 */
import { isPrivilegedRole } from '../../core/auth/persona-rank.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { resolvePolicyModelScanBudget } from '../../run-safety-budgets.ts'
import {
  blockLines,
  CLASS_DECL_RE,
  COMMENT_RE,
  CONDITIONAL_HEAD_RE,
  CONNECTIVE_RE,
  DECL_HEADS,
  declLineOf,
  DENY_ONLY_RE,
  enclosingClass,
  EXIT_RE,
  indentOf,
  isDenyExit,
  isPositiveConjunctiveGrant,
  LITERAL_GRANT_RE,
  LITERAL_SET_RE,
  live,
  logicalLine,
  MODIFIER_RE,
  stripStrings,
  TS_EXT_RE,
  wordsOf,
} from './cam-guard-polyglot-grammar.ts'
import { opaqueRole } from './cam-guard-role-operands.ts'
import type { RepoSourceIndex } from './data-access-obligations.ts'
import { isPolicyClassName, policyClassStem } from './policy-class-scope.ts'
import { repoTsImportGraph } from './policy-callee-guards.ts'
import { extractPolicyModel, type PolicyModel, type PolicyRule } from './policy-model-extractor.ts'
import type { PolicySyntaxSource } from './policy-model-types.ts'
import { buildPolicySourceIndex, withUnifiedPolicyWalk } from './policy-source-walk.ts'
import { sameOperation } from './sibling-role-attestation.ts'
import type { ImportGraph } from '../route-ir/import-graph.ts'
import { ancestorDirs } from '../route-ir/workspace-package-resolver.ts'

/**
 * One repository's whole-repo policy context: the policy model and the bounded source index it was extracted from
 * (definition bodies are read from the SAME index, never re-walked). Built once per guard-anchor port, i.e. per run.
 */
export interface RepoPolicyContext {
  readonly model: PolicyModel
  /** Lines of one indexed source file (`null` when the bounded walk did not index it: fails closed). */
  readonly linesOf: (rel: string) => readonly string[] | null
  /** Non-TypeScript declarations (`def` / `func` / `class` ...) of `symbol`, memoized per symbol. */
  readonly declarationsOf: (
    symbol: string,
  ) => readonly { readonly file: string; readonly line: number }[]
  /**
   * The shared TS / JS `ImportGraph` over the SAME index (`repoTsImportGraph`, the policy callee guards' resolver; alias
   * configs of every walked TS directory), built lazily once per context. Manifests past the workspace byte budget
   * bind nothing (fail closed).
   */
  readonly importGraph: () => ImportGraph
  /** The owner's deadline-bound syntax source the model was extracted through (structural verifiers read the same IR). */
  readonly syntax: PolicySyntaxSource
}

/** Extract the whole-repo policy context of `repoRoot` under the operator's policy-walk budget, through `syntax`. */
export function repoPolicyContextOf(
  repoRoot: string,
  syntax: PolicySyntaxSource,
): RepoPolicyContext {
  const { env } = defaultRuntimeEnv()
  const walk = withUnifiedPolicyWalk(resolvePolicyModelScanBudget({ env }), env).walk
  const index = buildPolicySourceIndex(repoRoot, walk)
  return policyContextOver(extractPolicyModel({ repoRoot, index, env, syntax }), index, syntax)
}

function policyContextOver(
  model: PolicyModel,
  index: RepoSourceIndex,
  syntax: PolicySyntaxSource,
): RepoPolicyContext {
  const byRel = new Map(index.files.map(f => [f.rel, f]))
  const lines = new Map<string, readonly string[]>(),
    decls = new Map<string, { file: string; line: number }[]>()
  const linesOf = (rel: string): readonly string[] | null => {
    const f = byRel.get(rel)
    if (!f) return null
    let ls = lines.get(rel)
    if (!ls) lines.set(rel, (ls = f.text.split('\n')))
    return ls
  }
  const declarationsOf = (symbol: string): readonly { file: string; line: number }[] => {
    let out = decls.get(symbol)
    if (out) return out
    out = []
    for (const f of index.files) {
      if (TS_EXT_RE.test(f.ext) || !f.text.includes(symbol)) continue
      ;(linesOf(f.rel) ?? []).forEach((raw, i) => {
        const t = raw.trim(),
          words = wordsOf(t)
        if (COMMENT_RE.test(t) || !words.includes(symbol)) return
        if (CLASS_DECL_RE.exec(raw)?.[1] === symbol || DECL_HEADS.has(words[0] ?? ''))
          out!.push({ file: f.rel, line: i + 1 })
      })
    }
    decls.set(symbol, out)
    return out
  }
  let graph: ImportGraph | undefined
  const importGraph = (): ImportGraph => {
    if (graph) return graph
    const fileText = new Map(index.files.map(f => [f.rel, f.text] as const))
    const tsDirs = ancestorDirs(index.files.filter(f => TS_EXT_RE.test(f.ext)).map(f => f.rel))
    return (graph = repoTsImportGraph(new Set(), fileText, syntax.repoRoot, tsDirs).graph)
  }
  return { model, linesOf, declarationsOf, importGraph, syntax }
}

/** One polyglot role guard bound to the anchor; `crossFile` when its role is attested by another file's definition. */
export interface PolyglotGuardHit {
  readonly roles: readonly string[]
  readonly line: number
  readonly pattern: string
  readonly symbol: string
  readonly crossFile: boolean
  /** True when a routed controller chain (another file) already bound the hit to the probed operation. */
  readonly chained: boolean
}

export type PolyglotGuardHits =
  | { readonly kind: 'hits'; readonly hits: readonly PolyglotGuardHit[] }
  | { readonly kind: 'none'; readonly reason: 'no_role_guard_ast' | 'cross_file_policy_unverified' }

const POLICY_GUARD_KINDS: ReadonlySet<PolicyRule['guardKind']> = new Set([
  'policy_authorize',
  'ability_check',
])

const actionOf = (s: string): string => s.toLowerCase().replace(/[?!]$/, '')
const ROLE_ALIAS: Readonly<Record<string, string>> = {
  superuser: 'superadmin',
  administrator: 'admin',
  sysadmin: 'superadmin',
}
/** True when one source line names `role` as a whole identifier word or literal (`:require_admin!`, `'ROLE_ADMIN'`). */
const namesRole = (text: string, role: string): boolean =>
  text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .some(w => (ROLE_ALIAS[w] ?? w) === role)

/** One definition (file + symbol) whose rules attest roles: a policy method, permission class method, middleware. */
interface Definition {
  readonly file: string
  readonly symbol: string
  readonly rules: readonly PolicyRule[]
}

type DefinitionVerdict =
  | { readonly kind: 'verified'; readonly roles: readonly string[]; readonly line: number }
  | {
      readonly kind: 'rejected'
      readonly reason: 'unreadable' | 'name_only' | 'disjunctive' | 'no_deny_exit'
    }

/** The guard lines a definition body is verified against: extracted rules, or parameter-bound role checks. */
interface DefinitionGuards {
  readonly symbol: string
  readonly rules: readonly Pick<PolicyRule, 'line' | 'role' | 'language'>[]
}

/** True when a body conditional before `guard` exits without denying (`if x { next(); return }`): it bypasses it. */
function bypassedBefore(lines: readonly string[], body: readonly number[], guard: number): boolean {
  return body.some(ln => {
    if (ln >= guard || !CONDITIONAL_HEAD_RE.test(stripStrings((lines[ln - 1] ?? '').trim())))
      return false
    const branch = blockLines(lines, ln)
    const text = branch.map(k => stripStrings(lines[k - 1] ?? '')).join('\n')
    return !branch.includes(guard) && EXIT_RE.test(text) && !DENY_ONLY_RE.test(text)
  })
}

/**
 * An inline guard (a conditional / modifier statement inside the handler's block) gates only when it exits on a live
 * deny and no earlier body conditional exits without denying (`if role != 'admin': logger.info(...)` falls through).
 * Declaration-line, decorator and class-level guards are not inline statements and pass through unchanged.
 */
function inlineGuardDenies(lines: readonly string[], r: PolicyRule): boolean {
  const decl = declLineOf(lines, r.enclosingSymbol, r.line)
  const body = decl === null || decl >= r.line ? [] : blockLines(lines, decl)
  if (!body.includes(r.line)) return true
  const bare = stripStrings(logicalLine(lines, r.line, body.at(-1)!))
  const text = (k: number): string => stripStrings(lines[k - 1] ?? '')
  let denies: boolean
  if (CONDITIONAL_HEAD_RE.test(bare)) {
    const branch = blockLines(lines, r.line)
    let next = (branch.at(-1) ?? r.line) + 1
    while (next <= lines.length && !live(lines[next - 1])) next += 1
    // An `else` arm denies for the condition only on a deny-only exit under an un-negated condition (`if admin: ...
    // else: abort(403)`); a bare `return` there may be the success path of an inverted check.
    const arm =
      /^(?:\}\s*)?else\b(?!\s+if\b)/.test(text(next).trim()) && !/!|\bnot\b|\bunless\b/.test(bare)
    // A single-line arm (`if c: abort(403)`, `if c { return }`) keeps its statement on the header line.
    const tail = /(?::|\{)\s*(\S.*)$/.exec(bare.replace(CONDITIONAL_HEAD_RE, ''))?.[1] ?? ''
    denies =
      isDenyExit(tail) ||
      branch.some(k => isDenyExit(text(k))) ||
      (arm && blockLines(lines, next).some(k => DENY_ONLY_RE.test(text(k))))
  } else if (MODIFIER_RE.test(bare)) denies = isDenyExit(bare.split(MODIFIER_RE)[0] ?? '')
  else return true
  return denies && !bypassedBefore(lines, body, r.line)
}

/** Structural single-role deny verification of one definition's body (see the module doc). */
function verifyDefinition(
  def: DefinitionGuards,
  lines: readonly string[],
  admits: (role: string) => boolean = isPrivilegedRole,
): DefinitionVerdict {
  if (def.rules.length === 0) return { kind: 'rejected', reason: 'name_only' }
  const first = Math.min(...def.rules.map(r => r.line))
  const decl = declLineOf(lines, def.symbol, first)
  if (decl === null) return { kind: 'rejected', reason: 'name_only' }
  const body = blockLines(lines, decl)
  const last = body.at(-1) ?? decl
  const guards = def.rules.filter(r => r.line > decl && r.line <= last)
  const roles = [...new Set(guards.map(r => r.role).filter(admits))]
  if (roles.length === 0) return { kind: 'rejected', reason: 'name_only' }
  const guardLines = new Set(guards.map(r => r.line)),
    firstGuard = Math.min(...guardLines)
  const literalGrant = body.some(
    ln => !guardLines.has(ln) && LITERAL_GRANT_RE.test(stripStrings((lines[ln - 1] ?? '').trim())),
  )
  // An earlier branch that exits without denying (`if role == "agent" { next(...); return }`) bypasses the guard.
  if (literalGrant || bypassedBefore(lines, body, firstGuard))
    return { kind: 'rejected', reason: 'disjunctive' }
  for (const ln of guardLines) {
    const expr = logicalLine(lines, ln, last)
    const bare = stripStrings(expr)
    const positiveConj = isPositiveConjunctiveGrant(bare, def.rules[0]!.language)
    if ((CONNECTIVE_RE.test(bare) && !positiveConj) || LITERAL_SET_RE.test(expr))
      return { kind: 'rejected', reason: 'disjunctive' }
    if (CONDITIONAL_HEAD_RE.test(bare)) {
      const branch = blockLines(lines, ln).map(k => lines[k - 1] ?? '')
      if (!branch.some(s => isDenyExit(stripStrings(s))))
        return { kind: 'rejected', reason: 'no_deny_exit' }
    } else if (MODIFIER_RE.test(bare)) {
      if (!isDenyExit(bare.split(MODIFIER_RE)[0] ?? ''))
        return { kind: 'rejected', reason: 'no_deny_exit' }
    } else if (
      !/^return\b/.test(bare) &&
      body.filter(k => k > ln).some(k => !/^(?:end|\})/.test((lines[k - 1] ?? '').trim()))
    )
      return { kind: 'rejected', reason: 'no_deny_exit' } // neither a deny branch nor the predicate's returned value
  }
  return { kind: 'verified', roles, line: Math.min(...guardLines) }
}

/** Definitions of the model grouped by `(file, symbol)`, excluding one handler's own rules. */
function definitionsOf(
  model: PolicyModel,
  exclude: { file: string; symbol: string },
): Definition[] {
  const by = new Map<string, PolicyRule[]>()
  for (const r of model.rules) {
    if (
      r.language === 'typescript' ||
      (r.file === exclude.file && r.enclosingSymbol === exclude.symbol)
    )
      continue
    const k = `${r.file}\u0000${r.enclosingSymbol}`
    by.set(k, [...(by.get(k) ?? []), r])
  }
  return [...by.values()].map(rules => ({
    file: rules[0]!.file,
    symbol: rules[0]!.enclosingSymbol,
    rules,
  }))
}

/**
 * Definitions one guard rule links to: its Pundit / ability `(stem, action)` policy method, else any definition whose
 * symbol or capitalized class stem the guard's own line names (plus the handler body for a declaration-line guard).
 */
function linkedDefinitions(
  r: PolicyRule,
  lines: readonly string[],
  defs: readonly Definition[],
): Definition[] {
  if (POLICY_GUARD_KINDS.has(r.guardKind)) {
    const stem = policyClassStem(r.objectType),
      acts = new Set([actionOf(r.action), actionOf(r.enclosingSymbol)])
    return defs.filter(
      d =>
        d.rules.some(x => policyClassStem(x.objectType) === stem) && acts.has(actionOf(d.symbol)),
    )
  }
  const decl = declLineOf(lines, r.enclosingSymbol, r.line)
  const src = [r.line, ...(decl === r.line ? blockLines(lines, r.line) : [])]
  const idents = new Set(src.flatMap(k => wordsOf(stripStrings(lines[k - 1] ?? ''))))
  const classes = [...idents]
    .filter(w => /^[A-Z]/.test(w))
    .flatMap(w => [w.toLowerCase(), policyClassStem(w)])
  return defs.filter(d => idents.has(d.symbol) || d.rules.some(x => classes.includes(x.objectType)))
}

/**
 * Role-naming guard identifiers of a rule (`IsTenantAdmin`, `RequireAdmin` on the guard line) declared in ANOTHER repo
 * file whose declaration span carries no extracted rule: the body attests nothing, so each is a rule-less definition
 * that rejects (`name_only`) instead of letting the name confer the role.
 */
function undeclaredNameGuards(
  r: PolicyRule,
  lines: readonly string[],
  policy: RepoPolicyContext,
  relPath: string,
): Definition[] {
  const decl = declLineOf(lines, r.enclosingSymbol, r.line)
  const src = [r.line, ...(decl === r.line ? blockLines(lines, r.line) : [])]
  const idents = new Set(src.flatMap(k => wordsOf(stripStrings(lines[k - 1] ?? ''))))
  return [...idents]
    .filter(w => w !== r.enclosingSymbol && namesRole(w, r.role))
    .flatMap(w => policy.declarationsOf(w).map(d => ({ ...d, symbol: w })))
    .filter(d => {
      if (d.file === relPath) return false
      const ls = policy.linesOf(d.file) ?? []
      const end = blockLines(ls, d.line).at(-1) ?? d.line
      return !policy.model.rules.some(x => x.file === d.file && x.line >= d.line && x.line <= end)
    })
    .map(d => ({ file: d.file, symbol: d.symbol, rules: [] }))
}

/**
 * Function / method header: Go `func` (receiver-aware), Python / Ruby `def`, PHP `function` (group 1 name, group 2
 * single-line parameter list).
 */
const CALLABLE_HEAD_RE =
  /^\s*(?:(?:public|private|protected|static|async)\s+)*(?:def|func|function)\s*(?:\([^)]*\)\s*)?(?:self\.)?(\w+[?!]?)\s*\(([^)]*)\)/
/** A call with flat arguments (`!auth.Check(r, "admin")`, `not check(u, 'admin')`): negation, callee, arguments. */
const CALL_SITE_RE =
  /(!\s*|\bnot\s+)?(?:[A-Za-z_]\w*(?:\.|->|::))*([A-Za-z_]\w*[?!]?)\s*\(([^()]*)\)/g
const STRING_LITERAL_RE = /'[^']*'|"[^"]*"/g
const QUOTED_RE = /^(['"])([^'"]*)\1$/
/** One equality / inequality between two operands (identifier paths, optionally one flat call). */
const COMPARISON_RE =
  /((?:[\w$.]|->)+(?:\([^()]*\))?)\s*(===|!==|==|!=)\s*((?:[\w$.]|->)+(?:\([^()]*\))?)/g
/** Free identifiers of a line (never a member / property name: `u.role`, `$u->role`, `A::role`). */
const FREE_IDENT_RE = /(?<![\w$]|\.|->|::)\$?[A-Za-z_]\w*/g
/** A principal value operand: a member read or call (`u.role`, `$u->role`, `RoleOf(r)`), never a bare literal / local. */
const PRINCIPAL_OPERAND_RE = /[A-Za-z_]\w*\s*\(|(?:\.|->)[A-Za-z_]/
const LANGUAGE_BY_EXT: Readonly<Record<string, PolicyRule['language']>> = {
  py: 'python',
  rb: 'ruby',
  go: 'go',
  php: 'php',
}
const bareName = (s: string): string => s.replace(/[?!]$/, '')
const languageOf = (file: string): PolicyRule['language'] | undefined =>
  LANGUAGE_BY_EXT[/\.(\w+)$/.exec(file)?.[1] ?? '']
/** Canonical opaque role of a quoted literal argument (aliases fold), else undefined. */
const literalRole = (s: string): string | undefined => {
  const raw = QUOTED_RE.exec(s.trim())?.[2]
  const role = raw === undefined ? undefined : opaqueRole(raw)
  return role === undefined ? undefined : (ROLE_ALIAS[role] ?? role)
}

/** A call on a guard line passing exactly one privileged-role literal (`argIndex` -1: several, a literal role set). */
interface LiteralRoleCall {
  readonly callee: string
  readonly negated: boolean
  readonly argIndex: number
  readonly role: string
}

function literalRoleCalls(raw: string): LiteralRoleCall[] {
  const spans = [...raw.matchAll(STRING_LITERAL_RE)].map(m => [m.index, m.index + m[0].length])
  const out: LiteralRoleCall[] = []
  for (const m of raw.matchAll(CALL_SITE_RE)) {
    const at = m.index + (m[1]?.length ?? 0)
    if (spans.some(([a, b]) => at >= a! && at < b!)) continue // a call spelled inside a string literal
    const args = (m[3] ?? '').match(/(?:'[^']*'|"[^"]*"|[^,'"])+/g) ?? []
    const roles = args
      .map(literalRole)
      .map(r => (r !== undefined && isPrivilegedRole(r) ? r : undefined))
    const at1 = roles.findIndex(r => r !== undefined)
    if (at1 < 0) continue
    const several = roles.filter(r => r !== undefined).length > 1
    out.push({ callee: m[2]!, negated: !!m[1], argIndex: several ? -1 : at1, role: roles[at1]! })
  }
  return out
}

/** Parameter names of a header's parameter list (`null`: a rest / variadic / unparseable parameter). */
function paramNames(text: string, language: PolicyRule['language']): (string | null)[] {
  if (!text.trim()) return []
  return text.split(',').map(piece => {
    const p = piece.trim().replace(/=.*$/, '').trim()
    if (/^[*&]|\.\.\./.test(p)) return null
    if (language === 'php') return /\$(\w+)/.exec(p)?.[1] ?? null
    return /^[A-Za-z_]\w*/.exec(p)?.[0] ?? null
  })
}

/**
 * How one body line uses the bound role parameter `ref`: `asserts` (a deny branch / modifier on a mismatch), `predicate`
 * (the returned / final equality), else null (any other use: reassignment, inverted polarity, a set, a constant compare).
 */
function paramCheckForm(bare: string, ref: string): 'asserts' | 'predicate' | null {
  const cmps = [...bare.matchAll(COMPARISON_RE)]
  if (cmps.length !== 1) return null
  const [, l = '', op = '', r = ''] = cmps[0]!
  const other = l === ref ? r : r === ref ? l : null
  if (other === null || other === ref || !PRINCIPAL_OPERAND_RE.test(other)) return null
  const eq = op.startsWith('=')
  if (CONDITIONAL_HEAD_RE.test(bare))
    return /^(?:\}\s*)?unless\b/.test(bare) === eq ? 'asserts' : null
  if (MODIFIER_RE.test(bare)) return /\sunless\s/.test(bare) === eq ? 'asserts' : null
  return eq ? 'predicate' : null
}

type ParamBoundVerdict =
  | { readonly kind: 'verified'; readonly form: 'asserts' | 'predicate'; readonly line: number }
  | { readonly kind: 'rejected' }
const PARAM_REJECTED: ParamBoundVerdict = { kind: 'rejected' }

/**
 * Parameter-bound definition (`func Check(r *http.Request, role string)` called with `"admin"`): the literal binds to
 * the parameter at its position, every body use of that parameter is a single role comparison of one polarity, and the
 * body passes the same structural single-role deny verification as an extracted definition.
 */
function verifyParamBound(
  lines: readonly string[],
  decl: number,
  call: LiteralRoleCall,
  language: PolicyRule['language'],
  memberCall = false,
): ParamBoundVerdict {
  const head = CALLABLE_HEAD_RE.exec(lines[decl - 1] ?? '')
  if (!head || head[2]!.includes('(') || call.argIndex < 0) return PARAM_REJECTED
  // A Python method's explicit receiver shifts every positional argument: bound only through a member call.
  const method = language === 'python' && enclosingClass(lines, decl) !== null
  if (method && (!memberCall || /^\s*@staticmethod\b/.test(lines[decl - 2] ?? '')))
    return PARAM_REJECTED
  const param = paramNames(head[2]!, language)[call.argIndex + (method ? 1 : 0)]
  if (!param) return PARAM_REJECTED
  const ref = language === 'php' ? `$${param}` : param
  const checks: { line: number; form: 'asserts' | 'predicate' }[] = []
  for (const ln of blockLines(lines, decl)) {
    const bare = stripStrings((lines[ln - 1] ?? '').trim())
    const idents: readonly string[] = bare.match(FREE_IDENT_RE) ?? []
    if (!idents.includes(ref)) continue
    const form = paramCheckForm(bare, ref)
    if (form === null) return PARAM_REJECTED
    checks.push({ line: ln, form })
  }
  const form = checks[0]?.form
  if (!form || checks.some(c => c.form !== form)) return PARAM_REJECTED
  const rules = checks.map(c => ({ line: c.line, role: call.role, language }))
  const v = verifyDefinition({ symbol: bareName(head[1]!), rules }, lines, r => r === call.role)
  return v.kind === 'verified' ? { kind: 'verified', form, line: v.line } : PARAM_REJECTED
}

/** A predicate call site denies when the predicate fails: `if !p(..)` / `unless p(..)` (sole condition) or a modifier. */
function denyingCallSite(lines: readonly string[], ln: number, call: LiteralRoleCall): boolean {
  const bare = stripStrings((lines[ln - 1] ?? '').trim())
  if (CONNECTIVE_RE.test(bare) || call.negated === /\bunless\b/.test(bare)) return false
  if (/^(?:if|unless)\b/.test(bare))
    return blockLines(lines, ln).some(k => isDenyExit(stripStrings(lines[k - 1] ?? '')))
  return MODIFIER_RE.test(bare) && isDenyExit(bare.split(MODIFIER_RE)[0] ?? '')
}

type ParamBoundGuard =
  | { readonly kind: 'none' }
  | { readonly kind: 'rejected' }
  | {
      readonly kind: 'verified'
      readonly callees: ReadonlySet<string>
      readonly hit: PolyglotGuardHit
    }

/**
 * In-repo callees one guard line passes a role literal to (`r.With(RequireRole("admin"))`, `if !EvalPermission(r,
 * "admin")`), resolved through the repo's non-TS declarations: a callee with no in-repo declaration is `none` (out of
 * scope), an ambiguous / unparseable declaration, a body that does not attest the bound role, or a predicate whose call
 * site does not deny on failure is `rejected`: an in-repo name never confers the role its literal spells.
 */
function paramBoundGuard(
  policy: RepoPolicyContext,
  file: { readonly rel: string; readonly lines: readonly string[] },
  ln: number,
  role: string | null,
  symbol: string,
): ParamBoundGuard {
  const raw = file.lines[ln - 1] ?? ''
  const calls = literalRoleCalls(raw).filter(
    c => (role === null || c.role === role) && bareName(c.callee) !== symbol,
  )
  let hit: PolyglotGuardHit | null = null
  const callees = new Set<string>()
  for (const call of calls) {
    const name = bareName(call.callee)
    const decls = policy.declarationsOf(name).filter(d => {
      const ls = d.file === file.rel ? file.lines : policy.linesOf(d.file)
      const t = ls?.[d.line - 1] ?? ''
      const named = CALLABLE_HEAD_RE.exec(t)?.[1] ?? CLASS_DECL_RE.exec(t)?.[1]
      return named !== undefined && bareName(named) === name
    })
    if (decls.length === 0) continue
    const d = decls[0]!
    const ls = d.file === file.rel ? file.lines : policy.linesOf(d.file)
    const language = languageOf(d.file)
    const v =
      decls.length === 1 && ls && language ? verifyParamBound(ls, d.line, call, language) : null
    if (
      v?.kind !== 'verified' ||
      (v.form === 'predicate' && !denyingCallSite(file.lines, ln, call))
    )
      return { kind: 'rejected' }
    callees.add(name)
    const via = `${raw.replace(/\s+/g, ' ').trim().slice(0, 120)} -> ${d.file}:${v.line}`
    const crossFile = d.file !== file.rel
    hit ??= { roles: [call.role], line: ln, pattern: via, symbol, crossFile, chained: false }
  }
  return hit ? { kind: 'verified', callees, hit } : { kind: 'none' }
}

/**
 * Parameter-bound guards of a handler the extractor bound no rule to: the anchor line itself, or every top-level body
 * statement of an anchored handler declaration, that a preceding non-denying exit does not bypass. A candidate that
 * fails verification confers nothing (no extracted rule claimed it).
 */
function handlerParamBoundHits(
  policy: RepoPolicyContext,
  file: { readonly rel: string; readonly lines: readonly string[] },
  anchor: number,
  claimed: ReadonlySet<number>,
): PolyglotGuardHit[] {
  const { lines } = file
  let decl = CALLABLE_HEAD_RE.test(lines[anchor - 1] ?? '') ? anchor : null
  for (let i = anchor - 1; decl === null && i >= 1; i -= 1)
    if (indentOf(lines[i - 1] ?? '') < indentOf(lines[anchor - 1] ?? '') && live(lines[i - 1]))
      decl = CALLABLE_HEAD_RE.test(lines[i - 1] ?? '') ? i : 0
  if (!decl) return []
  const body = blockLines(lines, decl)
  const top = Math.min(...body.map(k => indentOf(lines[k - 1] ?? '')))
  const statements = body.filter(k => indentOf(lines[k - 1] ?? '') === top)
  const symbol = bareName(CALLABLE_HEAD_RE.exec(lines[decl - 1] ?? '')![1]!)
  return (decl === anchor ? statements : statements.filter(k => k === anchor)).flatMap(k => {
    if (claimed.has(k) || bypassedBefore(lines, body, k)) return []
    const g = paramBoundGuard(policy, file, k, null, symbol)
    return g.kind === 'verified' ? [g.hit] : []
  })
}

/** A bare Python decorator (`@pkg.name`; a factory call `@name(..)` never binds) and a whole-expression sole call. */
const DECORATOR_RE = /^@(?:\w+\.)*(\w+)\s*(?:#.*)?$/
const SOLE_CALL_RE = /^((?:[A-Za-z_]\w*(?:\([^()]*\))?\.)+)?([A-Za-z_]\w*)\s*\(([^()]*)\)$/
type ChainVerdict =
  | { readonly kind: 'none' | 'rejected' }
  | { readonly kind: 'verified'; readonly role: string; readonly via: readonly string[] }
const NONE: ChainVerdict = { kind: 'none' },
  REJECTED: ChainVerdict = { kind: 'rejected' }

/** The unique in-repo Python callable `name` (`null`: none in repo, out of scope; `undefined`: ambiguous). */
function pythonCallable(policy: RepoPolicyContext, name: string) {
  const ds = policy.declarationsOf(name).flatMap(d => {
    const lines = languageOf(d.file) === 'python' ? policy.linesOf(d.file) : null
    const head = CALLABLE_HEAD_RE.exec(lines?.[d.line - 1] ?? '')
    return lines && head && bareName(head[1]!) === name ? [{ ...d, lines, params: head[2]! }] : []
  })
  return ds.length > 1 ? undefined : (ds[0] ?? null)
}

/**
 * A predicate call's role chain: each hop is a unique in-repo callable whose body is one `return <sole call>`, ending in
 * a call passing exactly one string literal that binds a parameter the callee compares against a principal value (the
 * literal is the role; no callee or decorator name is ever read). A boolean connective anywhere (`is_owner(o) or
 * check_role(c, "admin")`) rejects: an owner-or-role predicate is never a single-role guard. `seen` ends cycles.
 */
function predicateChain(policy: RepoPolicyContext, expr: string, seen: Set<string>): ChainVerdict {
  if (CONNECTIVE_RE.test(stripStrings(expr))) return REJECTED
  const m = SOLE_CALL_RE.exec(expr.trim())
  const d = m ? pythonCallable(policy, bareName(m[2]!)) : null
  if (d === null) return NONE
  if (d === undefined || seen.has(`${d.file}:${d.line}`)) return REJECTED
  seen.add(`${d.file}:${d.line}`)
  const args = m![3]!.match(/(?:'[^']*'|"[^"]*"|[^,'"])+/g) ?? []
  const lits = args.flatMap((a, i) => (QUOTED_RE.test(a.trim()) ? [i] : []))
  if (lits.length > 0) {
    const role =
      lits.length === 1 ? opaqueRole(QUOTED_RE.exec(args[lits[0]!]!.trim())![2]!) : undefined
    if (!role) return REJECTED
    const call = { callee: m![2]!, negated: false, argIndex: lits[0]!, role }
    const v = verifyParamBound(d.lines, d.line, call, 'python', !!m![1])
    return v.kind === 'verified' && v.form === 'predicate'
      ? { kind: 'verified', role, via: [`${d.file}:${v.line}`] }
      : REJECTED
  }
  const body = blockLines(d.lines, d.line)
  const ret = /^return\s+(.+?)\s*(?:#.*)?$/.exec((d.lines[body[0]! - 1] ?? '').trim())
  if (body.length !== 1 || !ret) return NONE
  const next = predicateChain(policy, ret[1]!, seen)
  return next.kind === 'verified' ? { ...next, via: [`${d.file}:${body[0]}`, ...next.via] } : next
}

/**
 * The role a bare in-repo Python decorator enforces: its sole nested wrapper's first top-level `if` is the guard, either
 * `if not P(..)` whose branch exits without invoking the wrapped callable (the decorator's first parameter) while only
 * later statements invoke it, or `if P(..)` whose branch alone invokes it and whose remainder denies; `P` resolves
 * through {@link predicateChain}. Any other wrapper shape is not a guard (`none`).
 */
function decoratorRole(policy: RepoPolicyContext, name: string): ChainVerdict {
  const d = pythonCallable(policy, name)
  if (d === undefined) return REJECTED
  const fn = d && paramNames(d.params, 'python')[0]
  const inner = d
    ? blockLines(d.lines, d.line).filter(k => CALLABLE_HEAD_RE.test(d.lines[k - 1]!))
    : []
  if (!d || !fn || inner.length !== 1) return inner.length > 1 ? REJECTED : NONE
  const ls = d.lines,
    body = blockLines(ls, inner[0]!)
  const top = Math.min(...body.map(k => indentOf(ls[k - 1]!)))
  const guard = body.find(k => indentOf(ls[k - 1]!) === top && /^if\b/.test(ls[k - 1]!.trim()))
  if (guard === undefined) return NONE
  const raw = logicalLine(ls, guard, body.at(-1)!).replace(/^if\s+|:\s*(?:#.*)?$/g, '')
  const cond = stripStrings(raw).trim()
  const branch = blockLines(ls, guard),
    rest = body.filter(k => k > guard && !branch.includes(k))
  const invokes = (k: number): boolean => wordsOf(stripStrings(ls[k - 1]!)).includes(fn)
  const denies = (ks: number[]): boolean =>
    !ks.some(invokes) && ks.some(k => isDenyExit(stripStrings(ls[k - 1]!)))
  const negated = /^not\s/.test(cond)
  const sound = negated
    ? denies(branch) && rest.some(invokes)
    : branch.some(invokes) && denies(rest)
  if (!sound || wordsOf(cond).includes(fn) || body.some(k => k < guard && invokes(k))) return NONE
  const v = predicateChain(policy, raw.replace(/^\s*not\s+/, ''), new Set())
  return v.kind === 'verified' ? { ...v, via: [`${d.file}:${guard}`, ...v.via] } : v
}

/** Python decorator guards of the anchored handler (its declaration line: every decorator; a decorator line: itself). */
function decoratorHits(
  policy: RepoPolicyContext,
  file: { readonly rel: string; readonly lines: readonly string[] },
  anchor: number,
  claimed: ReadonlySet<number>,
): PolyglotGuardHit[] | null {
  const { lines } = file
  let decl = anchor
  while (/^\s*@/.test(lines[decl - 1] ?? '')) decl += 1
  const head = CALLABLE_HEAD_RE.exec(lines[decl - 1] ?? '')
  if (languageOf(file.rel) !== 'python' || !head) return []
  const decorators: number[] = []
  for (let k = decl - 1; k >= 1 && /^\s*@/.test(lines[k - 1] ?? ''); k -= 1)
    if (indentOf(lines[k - 1]!) === indentOf(lines[decl - 1]!) && !claimed.has(k))
      decorators.push(k)
  const hits: PolyglotGuardHit[] = []
  for (const k of decorators.filter(k => anchor === decl || k === anchor)) {
    const name = DECORATOR_RE.exec(lines[k - 1]!.trim())?.[1]
    const v = name ? decoratorRole(policy, name) : NONE
    if (v.kind === 'rejected') return null
    if (v.kind === 'verified') {
      const pattern = [lines[k - 1]!.trim(), ...v.via].join(' -> ')
      const crossFile = v.via.some(h => !h.startsWith(`${file.rel}:`))
      const own = { roles: [v.role], line: k, symbol: bareName(head[1]!) }
      hits.push({ ...own, pattern, crossFile, chained: false })
    }
  }
  return hits
}

/**
 * Polyglot guards of the anchor (`relPath:line`) from the whole-repo policy model, bound by guard line or handler
 * declaration line; each guard's role binds only through a verified linked definition when one exists (see module doc).
 */
export function polyglotGuardHits(ctx: {
  readonly policy: RepoPolicyContext
  readonly relPath: string
  readonly source: string
  readonly line: number
  readonly operationKey: string
}): PolyglotGuardHits {
  const { relPath, line } = ctx,
    { model, linesOf } = ctx.policy
  const lines = ctx.source.split('\n')
  const file = { rel: relPath, lines }
  const pattern = (ls: readonly string[], ln: number): string =>
    (ls[ln - 1] ?? '').replace(/\s+/g, ' ').trim().slice(0, 120)
  const bound = model.rules.filter(
    r =>
      r.file === relPath &&
      r.language !== 'typescript' &&
      isPrivilegedRole(r.role) &&
      (r.line === line || declLineOf(lines, r.enclosingSymbol, r.line) === line),
  )
  const verdicts = new Map<Definition, DefinitionVerdict>()
  const verdictOf = (d: Definition): DefinitionVerdict => {
    let v = verdicts.get(d)
    if (!v) {
      const ls = d.file === relPath ? lines : linesOf(d.file)
      v = ls ? verifyDefinition(d, ls) : { kind: 'rejected', reason: 'unreadable' }
      verdicts.set(d, v)
    }
    return v
  }
  const all = definitionsOf(model, { file: '', symbol: '' })
  let unverified = false
  const hits = bound.flatMap((r): PolyglotGuardHit[] => {
    const own = { roles: [r.role], line: r.line, symbol: r.enclosingSymbol, chained: false }
    const cls = enclosingClass(lines, r.line)
    if (cls !== null && isPolicyClassName(cls)) {
      // A policy method binds an operation only through a controller guard (another file) routed to that operation.
      const self = all.find(d => d.file === relPath && d.symbol === r.enclosingSymbol)
      const v = self ? verdictOf(self) : undefined
      const chained =
        !!self &&
        model.rules.some(c => {
          const ls = c.file === relPath || !c.routeHint ? null : linesOf(c.file)
          return (
            !!ls &&
            sameOperation(c.routeHint!, ctx.operationKey) &&
            linkedDefinitions(c, ls, all).includes(self)
          )
        })
      if (!chained || v?.kind !== 'verified' || !v.roles.includes(r.role))
        return ((unverified = true), [])
      return [{ ...own, pattern: pattern(lines, r.line), crossFile: true, chained: true }]
    }
    // A role literal passed to an in-repo callee binds only through that callee's parameter-bound body.
    const param = paramBoundGuard(ctx.policy, file, r.line, r.role, r.enclosingSymbol)
    if (param.kind === 'rejected') return ((unverified = true), [])
    const viaParam = param.kind === 'verified' ? param.callees : new Set<string>()
    const linked = linkedDefinitions(
      r,
      lines,
      definitionsOf(model, { file: relPath, symbol: r.enclosingSymbol }),
    ).filter(d => !viaParam.has(bareName(d.symbol)))
    const cross = [
      ...linked.filter(d => d.file !== relPath),
      ...undeclaredNameGuards(r, lines, ctx.policy, relPath),
    ].filter(d => !viaParam.has(bareName(d.symbol)))
    if (cross.length === 0) {
      if (param.kind === 'verified') return [{ ...param.hit, symbol: r.enclosingSymbol }]
      // Same-file semantics: the role is read on the guard's own line, or attested by a linked same-file definition.
      const attested = linked.some(d => {
        const v = verdictOf(d)
        return v.kind === 'verified' && v.roles.includes(r.role)
      })
      return attested || (namesRole(lines[r.line - 1] ?? '', r.role) && inlineGuardDenies(lines, r))
        ? [{ ...own, pattern: pattern(lines, r.line), crossFile: false }]
        : []
    }
    const vs = cross.map(d => ({ d, v: verdictOf(d) }))
    const attesting = vs.flatMap(({ d, v }) =>
      v.kind === 'verified' && v.roles.includes(r.role) ? [{ d, line: v.line }] : [],
    )
    if (vs.some(({ v }) => v.kind === 'rejected') || attesting.length === 0)
      return ((unverified = true), [])
    const ref = attesting[0]!
    const via = `${pattern(lines, r.line)} -> ${ref.d.file}:${ref.line}`
    return [{ ...own, pattern: via, crossFile: true }]
  })
  // One failed cross-file chain poisons the anchor: its handler's guard set is not a verified single-role guard.
  if (unverified) return { kind: 'none', reason: 'cross_file_policy_unverified' }
  const claimed = new Set(bound.map(r => r.line))
  const decorated = decoratorHits(ctx.policy, file, line, claimed)
  if (decorated === null) return { kind: 'none', reason: 'cross_file_policy_unverified' }
  const found = [...hits, ...decorated, ...handlerParamBoundHits(ctx.policy, file, line, claimed)]
  return found.length > 0
    ? { kind: 'hits', hits: found }
    : { kind: 'none', reason: 'no_role_guard_ast' }
}
