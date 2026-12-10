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

/** Structural single-role deny verification of one definition's body (see the module doc). */
function verifyDefinition(def: Definition, lines: readonly string[]): DefinitionVerdict {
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
  for (const ln of body) {
    const t = stripStrings((lines[ln - 1] ?? '').trim())
    if (!guardLines.has(ln) && LITERAL_GRANT_RE.test(t))
      return { kind: 'rejected', reason: 'disjunctive' }
    if (ln >= firstGuard || !CONDITIONAL_HEAD_RE.test(t)) continue
    // An earlier branch that exits without denying (`if role == "agent" { next(...); return }`) bypasses the guard.
    const branch = blockLines(lines, ln)
    const text = branch.map(k => stripStrings(lines[k - 1] ?? '')).join('\n')
    if (!branch.includes(firstGuard) && EXIT_RE.test(text) && !DENY_ONLY_RE.test(text))
      return { kind: 'rejected', reason: 'disjunctive' }
  }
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
    const linked = linkedDefinitions(
      r,
      lines,
      definitionsOf(model, { file: relPath, symbol: r.enclosingSymbol }),
    )
    const cross = [
      ...linked.filter(d => d.file !== relPath),
      ...undeclaredNameGuards(r, lines, ctx.policy, relPath),
    ]
    if (cross.length === 0) {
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
  return hits.length > 0 ? { kind: 'hits', hits } : { kind: 'none', reason: 'no_role_guard_ast' }
}
