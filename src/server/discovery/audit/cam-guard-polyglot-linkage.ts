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
import { opaqueRole } from './cam-guard-role-operands.ts'
import type { RepoSourceIndex } from './data-access-obligations.ts'
import { isPolicyClassName, policyClassStem } from './policy-class-scope.ts'
import { repoTsImportGraph } from './policy-callee-guards.ts'
import { extractPolicyModel, type PolicyModel, type PolicyRule } from './policy-model-extractor.ts'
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
}

/** Extract the whole-repo policy context of `repoRoot` under the operator's policy-walk budget. */
export function repoPolicyContextOf(repoRoot: string): RepoPolicyContext {
  const { env } = defaultRuntimeEnv()
  const walk = withUnifiedPolicyWalk(resolvePolicyModelScanBudget({ env }), env).walk
  const index = buildPolicySourceIndex(repoRoot, walk)
  return policyContextOver(extractPolicyModel({ repoRoot, index, env }), index, repoRoot)
}

function policyContextOver(
  model: PolicyModel,
  index: RepoSourceIndex,
  repoRoot: string,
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
    return (graph = repoTsImportGraph(new Set(), fileText, repoRoot, tsDirs).graph)
  }
  return { model, linesOf, declarationsOf, importGraph }
}

/** One polyglot role guard bound to the anchor; `crossFile` when its role is attested by another file's definition. */
export interface PolyglotGuardHit {
  readonly roles: readonly string[]
  readonly line: number
  readonly pattern: string
  readonly symbol: string
  readonly crossFile: boolean
}

export type PolyglotGuardHits =
  | { readonly kind: 'hits'; readonly hits: readonly PolyglotGuardHit[] }
  | { readonly kind: 'none'; readonly reason: 'no_role_guard_ast' | 'cross_file_policy_unverified' }

/** Language definition keywords a polyglot handler declaration line starts with (grammar, not vocabulary). */
const DECL_HEADS: ReadonlySet<string> = new Set([
  'def',
  'func',
  'fn',
  'fun',
  'function',
  'public',
  'private',
  'protected',
  'internal',
  'static',
  'async',
  'final',
  'override',
  'suspend',
])
const COMMENT_RE = /^(?:#|\/\/|\/\*|\*|--)/
const TS_EXT_RE = /^\.[cm]?[jt]sx?$/
const POLICY_GUARD_KINDS: ReadonlySet<PolicyRule['guardKind']> = new Set([
  'policy_authorize',
  'ability_check',
])
/** Boolean connectives of every supported language (operators / keywords: grammar, never vocabulary). */
const CONNECTIVE_RE = /\|\||&&|\b(?:or|and)\b/
/** A literal set of >= 2 string / symbol members (`('admin', 'agent')`, `[:admin, :agent]`, `%w[admin agent]`). */
const LITERAL_SET_RE =
  /[[({]\s*(?:(?:'[^']*'|"[^"]*"|:\w+)\s*,\s*)+(?:'[^']*'|"[^"]*"|:\w+)\s*,?\s*[\])}]|%[wiWI][[({]\s*\S+\s+\S+/
/** A statement that grants unconditionally (`return true`, `True`, a bare `true` predicate value). */
const LITERAL_GRANT_RE = /^(?:return\s+)?(?:true|True|TRUE)\s*;?\s*(?:$|\b(?:if|unless)\b)/
/** Exits that only deny: throwing control flow, Go's `http.Error`, or a numeric 401 / 403 status (grammar only). */
const DENY_ONLY_RE = /\b(?:raise|throw|abort|panic)\b|\bhttp\.Error\b|\b40[13]\b/
/** Any control-flow exit (a bare `return` after `next(...)` grants, so it alone never proves a denial). */
const EXIT_RE = /\b(?:return|raise|throw|abort|panic)\b/
/** A live deny exit of a guard branch / modifier statement: any exit (`return` included) or a deny-only signal. */
const isDenyExit = (s: string): boolean => EXIT_RE.test(s) || DENY_ONLY_RE.test(s)
const CONDITIONAL_HEAD_RE = /^(?:\}\s*)?(?:if|unless|elif|elsif|else\s+if)\b/
const MODIFIER_RE = /\s(?:if|unless)\s/
const CONTINUES_RE = /(?:\|\||&&|\b(?:or|and)|[(,\\]|\b(?:if|unless))\s*$/
const CONTINUATION_HEAD_RE = /^(?:\|\||&&|(?:or|and)\b|\.)/
const CLASS_DECL_RE = /^\s*(?:(?:export|public|final|abstract|open)\s+)*class\s+([A-Za-z_]\w*)/

/** Negation, alternation, ternary / null-coalescing and nested conditionals (grammar): a conjunct that is not positive. */
const NON_POSITIVE_CONJUNCT_RE = /\|\||!|\?\?|\?:|\s\?\s|\b(?:or|not|if|unless|else)\b/
const POSITIVE_GRANT_HEAD_RE = /^(?:\}\s*)?(?:return\s+|unless\s+)/

/**
 * De Morgan-safe positive conjunction: the guard line GRANTS only when every conjunct holds, so each conjunct (the role
 * check included) is required. Only the predicate's own returned value (`return a && b`, a bare final `a && b`) or an
 * `unless` deny (`raise X unless a && b`, `unless a && b` block) qualifies; an `if` deny (`if !admin && !owner: 403`,
 * `if !admin && cond: 403`) grants on `admin || owner` / `admin || !cond` and stays disjunctive, as does any negated,
 * alternative, ternary or null-coalescing conjunct. Ruby's `return a and b` is `(return a) and b`, so a returned
 * keyword `and` qualifies only in Python.
 */
function isPositiveConjunctiveGrant(bare: string, language: PolicyRule['language']): boolean {
  if (MODIFIER_RE.test(bare) && !/\sunless\s/.test(bare)) return false
  if (CONDITIONAL_HEAD_RE.test(bare) && !/^(?:\}\s*)?unless\b/.test(bare)) return false
  const cond = MODIFIER_RE.test(bare)
    ? bare.slice(bare.lastIndexOf(' unless ') + 8)
    : bare.replace(POSITIVE_GRANT_HEAD_RE, '').replace(/\s*(?:\bthen|\bdo|[:{;])\s*$/, '')
  const returned = /^(?:\}\s*)?return\b/.test(bare)
  const keywordAnd = /\band\b/.test(cond)
  if (!cond.includes('&&') && !keywordAnd) return false
  if (keywordAnd && returned && language !== 'python') return false
  return !NON_POSITIVE_CONJUNCT_RE.test(cond)
}

const indentOf = (s: string): number => s.length - s.trimStart().length
const wordsOf = (s: string): string[] => s.split(/[^A-Za-z0-9_$]+/).filter(Boolean)
const stripStrings = (s: string): string => s.replace(/'[^']*'|"[^"]*"/g, "''")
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
const live = (s: string | undefined): s is string => !!s && !!s.trim() && !COMMENT_RE.test(s.trim())

/** Language-neutral handler declaration line of `symbol` nearest the guard line (comment lines never count). */
function declLineOf(lines: readonly string[], symbol: string, near: number): number | null {
  let best: number | null = null
  lines.forEach((raw, i) => {
    const t = raw.trim()
    if (COMMENT_RE.test(t)) return
    const words = wordsOf(t)
    if (!words.includes(symbol) || !DECL_HEADS.has(words[0] ?? '')) return
    const ln = i + 1
    if (best === null || Math.abs(ln - near) < Math.abs(best - near)) best = ln
  })
  return best
}

/** 1-based body lines of the block a header line opens: every following line indented deeper (blank lines kept). */
function blockLines(lines: readonly string[], header: number): number[] {
  const base = indentOf(lines[header - 1] ?? '')
  const out: number[] = []
  for (let i = header; i < lines.length; i += 1) {
    const s = lines[i] ?? ''
    if (s.trim() && indentOf(s) <= base) break
    if (live(s)) out.push(i + 1)
  }
  return out
}

/** The logical expression starting at a guard line, joined across operator / open-paren continuation lines. */
function logicalLine(lines: readonly string[], line: number, last: number): string {
  let text = (lines[line - 1] ?? '').trim()
  for (let i = line; i < last; i += 1) {
    const next = (lines[i] ?? '').trim()
    if (!CONTINUES_RE.test(stripStrings(text)) && !CONTINUATION_HEAD_RE.test(next)) break
    text = `${text} ${next}`
  }
  return text
}

/** Name of the class a line sits in (nearest less-indented `class X` above it), else null. */
function enclosingClass(lines: readonly string[], line: number): string | null {
  let ind = indentOf(lines[line - 1] ?? '')
  for (let i = line - 2; i >= 0; i -= 1) {
    const s = lines[i] ?? ''
    if (!s.trim() || indentOf(s) >= ind) continue
    const m = CLASS_DECL_RE.exec(s)
    if (m) return m[1]!
    ind = indentOf(s)
  }
  return null
}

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

/** Structural single-role deny verification of one definition's body (see the module doc). */
function verifyDefinition(def: DefinitionGuards, lines: readonly string[]): DefinitionVerdict {
  if (def.rules.length === 0) return { kind: 'rejected', reason: 'name_only' }
  const first = Math.min(...def.rules.map(r => r.line))
  const decl = declLineOf(lines, def.symbol, first)
  if (decl === null) return { kind: 'rejected', reason: 'name_only' }
  const body = blockLines(lines, decl)
  const last = body.at(-1) ?? decl
  const guards = def.rules.filter(r => r.line > decl && r.line <= last)
  const roles = [...new Set(guards.map(r => r.role).filter(isPrivilegedRole))]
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
): ParamBoundVerdict {
  const head = CALLABLE_HEAD_RE.exec(lines[decl - 1] ?? '')
  if (!head || head[2]!.includes('(') || call.argIndex < 0) return PARAM_REJECTED
  // A Python method's explicit receiver shifts every positional argument: never bound.
  if (language === 'python' && enclosingClass(lines, decl) !== null) return PARAM_REJECTED
  const param = paramNames(head[2]!, language)[call.argIndex]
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
  const v = verifyDefinition({ symbol: bareName(head[1]!), rules }, lines)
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
    hit ??= { roles: [call.role], line: ln, pattern: via, symbol, crossFile: d.file !== file.rel }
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
    const own = { roles: [r.role], line: r.line, symbol: r.enclosingSymbol }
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
      return [{ ...own, pattern: pattern(lines, r.line), crossFile: true }]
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
      return attested || namesRole(lines[r.line - 1] ?? '', r.role)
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
  const found = [...hits, ...handlerParamBoundHits(ctx.policy, file, line, claimed)]
  return found.length > 0
    ? { kind: 'hits', hits: found }
    : { kind: 'none', reason: 'no_role_guard_ast' }
}
