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
 *   - Go route / `Use` / middleware-factory statements, Python decorators and wrapper guards, and literal-role call
 *     sites are read from the Tree-sitter syntax IR (`RepoPolicyContext.irOf`); an unparsed file binds nothing.
 */
import { isPrivilegedRole } from '../../core/auth/persona-rank.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { resolvePolicyModelScanBudget } from '../../run-safety-budgets.ts'
import {
  blockLines,
  CLASS_DECL_RE,
  COMMENT_RE,
  DECL_HEADS,
  classAt,
  declLineOf,
  declView,
  stripStrings,
  TS_EXT_RE,
  wordsOf,
} from './cam-guard-polyglot-grammar.ts'
import { goRouteHintsAt } from './cam-guard-go-capability.ts'
import { opaqueRole } from './cam-guard-role-operands.ts'
import {
  bareName,
  bypassedBefore,
  checkRustRoleMatch,
  languageOf,
  rustAssertionDenies,
  type DefinitionCheck,
  verifyDefinition,
} from './cam-guard-param-bound.ts'
import {
  blockStmts,
  type Call,
  calleeName,
  declaredAt,
  declStmt,
  exitsBefore,
  exprsOf,
  exprStmt,
  fileStmts,
  flatArgs,
  hasConnective,
  identChain,
  loweredCallable,
  loweredGuardOf,
  NEGATIONS,
  negates,
  opaqueNames,
  opaqueStmtsOf,
  type ParamFlow,
  refsOf,
  type ResolvedCallable,
  rootOf,
  type Scope,
  scopesOf,
  stmtsOf,
  verifyParamBound,
} from './cam-guard-param-bound-ir.ts'
import { armDenies, armExits, type ReturnStmt } from './guard-deny-dominance.ts'
import type { RepoSourceIndex } from './data-access-obligations.ts'
import { isPolicyClassName, policyClassStem } from './policy-class-scope.ts'
import { repoTsImportGraph } from './policy-callee-guards.ts'
import { extractPolicyModel, type PolicyModel, type PolicyRule } from './policy-model-extractor.ts'
import type { PolicySyntaxSource } from './policy-model-types.ts'
import { buildPolicySourceIndex, withUnifiedPolicyWalk } from './policy-source-walk.ts'
import { syntaxFileOf } from './policy-syntax-phase.ts'
import { sameOperation } from './sibling-role-attestation.ts'
import type { ImportGraph } from '../route-ir/import-graph.ts'
import { ancestorDirs } from '../route-ir/workspace-package-resolver.ts'
import { isLoweredComplete } from '../syntax/lowered-ir-result.ts'
import type { Annotation, Expr, ParsedSyntaxFile, Stmt } from '../syntax/polyglot-ir.ts'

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
  /** Syntax IR of one source (`lines` of `rel`) through `syntax`, memoized per line array; unparsed reads `null`. */
  readonly irOf: (rel: string, lines: readonly string[]) => ParsedSyntaxFile | null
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
      const raws = linesOf(f.rel) ?? []
      declView(f.rel, raws).forEach((view, i) => {
        const raw = raws[i] ?? '',
          t = view.trim(),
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
  const ir = new WeakMap<readonly string[], ParsedSyntaxFile | null>()
  const irOf = (rel: string, ls: readonly string[]): ParsedSyntaxFile | null => {
    if (ir.has(ls)) return ir.get(ls)!
    const sf = syntaxFileOf(syntax, rel, ls.join('\n'))
    ir.set(ls, sf.kind === 'parsed' ? sf : null)
    return ir.get(ls)!
  }
  return { model, linesOf, declarationsOf, importGraph, syntax, irOf }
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
  /** The anchored route statement's own literal operation (`POST /api/users`) a target hit must serve, else null. */
  readonly route: string | null
}

export type PolyglotGuardHits =
  | { readonly kind: 'hits'; readonly hits: readonly PolyglotGuardHit[] }
  | { readonly kind: 'none'; readonly reason: 'no_role_guard_ast' | 'cross_file_policy_unverified' }

const POLICY_GUARD_KINDS: ReadonlySet<PolicyRule['guardKind']> = new Set([
  'policy_authorize',
  'ability_check',
])

const actionOf = (s: string): string => bareName(s.toLowerCase())
/** One source text as a single-spaced pattern (every whitespace run folds to one space). */
const oneLine = (s: string): string =>
  [...s]
    .map(c => (c.trim() === '' ? ' ' : c))
    .join('')
    .split(' ')
    .filter(Boolean)
    .join(' ')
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

/**
 * An inline guard (an `if` / `unless` / modifier statement on the guard line inside the handler's block, read from the
 * syntax IR) gates only when it exits on a live deny and no earlier IR arm (an `if` / loop / `try` / `try .. else` arm)
 * returns without denying ({@link exitsBefore}). Fail closed: an unparsed file, an unlowered statement (Go `switch` /
 * `select`, Python `match`, Ruby `case`, Java `switch`, an `ERROR` subtree) from the body's start through the guard (it
 * may hold the guard itself or an earlier non-denying exit), or an unlowered expression in the guard never gates.
 * Declaration-line, decorator and class-level guards are not inline statements and pass through unchanged.
 */
function inlineGuardDenies(file: AnchorFile, sf: ParsedSyntaxFile | null, r: PolicyRule): boolean {
  const { lines } = file
  const decl = declLineOf(declView(file.rel, lines), r.enclosingSymbol, r.line)
  const body = decl === null || decl >= r.line ? [] : blockLines(lines, decl)
  if (!body.includes(r.line)) return true
  if (!sf) return false
  const g = ifAt(sf, r.line)
  const rustMatch =
    sf.lang === 'rust' && g ? checkRustRoleMatch(g.stmt, lines.join('\n'), r.role) : null
  if (rustMatch?.kind === 'rejected') return false
  const own = g ? [exprStmt(g.stmt.test)] : stmtsOf(sf).filter(s => s.span.startLine === r.line)
  // The Rust check verifies every opaque pattern. The subject and deny arm still pass the shared lowering gate.
  const checked =
    rustMatch?.kind === 'verified' ? [exprStmt(rustMatch.subject), rustMatch.deny] : own
  const end = g ? g.stmt.span.endLine : r.line
  if (!isLoweredComplete(loweredGuardOf(sf, fileStmts(sf), body[0]!, end, checked))) return false
  if (exitsBefore(sf, r.line)) return false
  if (!g || rustMatch?.kind === 'verified') return true
  const { test, then, otherwise } = g.stmt
  // An `else` arm denies for the condition only on a deny-only exit under an un-negated condition (`if admin: ...
  // else: abort(403)`); a bare `return` there may be the success path of an inverted check.
  const chained = otherwise.length === 1 && otherwise[0]!.kind === 'if'
  const arm = otherwise.length > 0 && !chained && !negates(test)
  return armExits(then) || (arm && armDenies(otherwise, () => false))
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
  const decl = declLineOf(declView(r.file, lines), r.enclosingSymbol, r.line)
  const src = [r.line, ...(decl === r.line ? blockLines(lines, r.line) : [])]
  const idents = new Set(src.flatMap(k => wordsOf(stripStrings(lines[k - 1] ?? ''))))
  const classes = [...idents]
    .filter(w => w[0]! >= 'A' && w[0]! <= 'Z')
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
  const decl = declLineOf(declView(r.file, lines), r.enclosingSymbol, r.line)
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

// ---- syntax IR queries (the policy context's own syntax source; an unparsed file answers nothing: fail closed) ---------

type IfStmt = Extract<Stmt, { kind: 'if' }>
/** One anchored source file (repo-relative path and its lines). */
interface AnchorFile {
  readonly rel: string
  readonly lines: readonly string[]
}

/** The `if` / `unless` / modifier statement headed on `line` (`alternative`: an `elif` / `else if` arm), else null. */
function ifAt(sf: ParsedSyntaxFile, line: number) {
  const ifs = stmtsOf(sf).filter((s): s is IfStmt => s.kind === 'if')
  const stmt = ifs.find(s => s.span.startLine === line)
  return stmt ? { stmt, alternative: ifs.some(p => p.otherwise[0] === stmt) } : null
}
/** The source text a span covers, whitespace folded to single spaces. */
const spanText = (lines: readonly string[], s: Stmt): string =>
  oneLine(lines.join('\n').slice(s.span.startOffset, s.span.endOffset))

/** A call on a guard line passing exactly one privileged-role literal (`argIndex` -1: several, a literal role set). */
interface LiteralRoleCall {
  readonly callee: string
  readonly call: Call
  readonly argIndex: number
  readonly role: string
}

/** One-line calls with flat arguments on line `ln` (`!auth.Check(r, "admin")`, `not check(u, 'admin')`), in order. */
function literalRoleCalls(sf: ParsedSyntaxFile | null, ln: number): LiteralRoleCall[] {
  const near = sf ? fileStmts(sf).filter(s => s.span.startLine <= ln && ln <= s.span.endLine) : []
  const calls = exprsOf(near).filter(
    (e): e is Call => e.kind === 'call' && e.span.startLine === ln && e.span.endLine === ln,
  )
  return calls
    .sort((a, b) => a.span.startOffset - b.span.startOffset)
    .flatMap(c => {
      const callee = flatArgs(c) ? calleeName(c) : null
      const roles = c.args.map(a => {
        const r = a.value.kind === 'string' ? opaqueRole(a.value.value) : undefined
        const role = r === undefined ? undefined : (ROLE_ALIAS[r] ?? r) // aliases fold
        return role !== undefined && isPrivilegedRole(role) ? role : undefined
      })
      const at = roles.findIndex(r => r !== undefined)
      if (callee === null || at < 0) return []
      const several = roles.filter(r => r !== undefined).length > 1
      return [{ callee, call: c, argIndex: several ? -1 : at, role: roles[at]! }]
    })
}

/** A predicate call site denies when the predicate fails: `if !p(..)` / `unless p(..)` / a modifier, sole condition. */
function denyingCallSite(sf: ParsedSyntaxFile | null, ln: number, call: LiteralRoleCall): boolean {
  const g = sf ? ifAt(sf, ln) : null
  const t = g && !g.alternative && !hasConnective(g.stmt.test) ? g.stmt.test : null
  return (
    t?.kind === 'unary' && NEGATIONS.has(t.op) && t.operand === call.call && armExits(g!.stmt.then)
  )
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
  file: AnchorFile,
  ln: number,
  role: string | null,
  symbol: string,
): ParamBoundGuard {
  const raw = file.lines[ln - 1] ?? ''
  const sf = policy.irOf(file.rel, file.lines)
  const calls = literalRoleCalls(sf, ln).filter(
    c => (role === null || c.role === role) && bareName(c.callee) !== symbol,
  )
  let hit: PolyglotGuardHit | null = null
  const callees = new Set<string>()
  for (const call of calls) {
    const name = bareName(call.callee)
    const decls = declaredOf(policy, name, file)
    if (decls.length === 0) continue
    const d = decls[0]!
    const language = languageOf(d.file)
    const c = decls.length === 1 && d.kind === 'callable' ? d.callable : null
    const v =
      c && language ? verifyParamBound(c, call, language, false, flowOf(policy, language)) : null
    if (v?.kind !== 'verified' || (v.form === 'predicate' && !denyingCallSite(sf, ln, call)))
      return { kind: 'rejected' }
    // Rust denies by returned `Err` only: the asserting callee must return it and this call site propagate it (`?`).
    const site = sf
      ? exprsOf(fileStmts(sf).filter(s => s.span.startLine <= ln && ln <= s.span.endLine))
      : []
    if (
      language === 'rust' &&
      v.form === 'asserts' &&
      !rustAssertionDenies(c!.fn.body ?? [], v.line, site, call.call)
    )
      return { kind: 'rejected' }
    callees.add(name)
    const via = `${oneLine(raw).slice(0, 120)} -> ${d.file}:${v.line}`
    const crossFile = d.file !== file.rel
    hit ??= {
      roles: [call.role],
      line: ln,
      pattern: via,
      symbol,
      crossFile,
      chained: false,
      route: null,
    }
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
  file: AnchorFile,
  anchor: number,
  claimed: ReadonlySet<number>,
): PolyglotGuardHit[] {
  const { lines } = file
  const sf = languageOf(file.rel) ? policy.irOf(file.rel, lines) : null
  const fns = sf ? scopesOf(fileStmts(sf)).fns : []
  const fn =
    fns.find(f => f.nameSpan.startLine === anchor) ??
    fns.find(f => (f.body ?? []).some(s => s.span.startLine === anchor))
  if (!fn) return []
  const decl = fn.nameSpan.startLine,
    body = blockLines(lines, decl)
  const statements = (fn.body ?? []).map(s => s.span.startLine)
  const symbol = bareName(fn.name)
  return (decl === anchor ? statements : [anchor]).flatMap(k => {
    if (claimed.has(k) || bypassedBefore(lines, body, k)) return []
    const g = paramBoundGuard(policy, file, k, null, symbol)
    return g.kind === 'verified' ? [g.hit] : []
  })
}

type ChainVerdict =
  | { readonly kind: 'none' | 'rejected' }
  | { readonly kind: 'verified'; readonly role: string; readonly via: readonly string[] }
const NONE: ChainVerdict = { kind: 'none' },
  REJECTED: ChainVerdict = { kind: 'rejected' }

type Declared =
  | { readonly kind: 'callable'; readonly file: string; readonly callable: ResolvedCallable }
  | { readonly kind: 'type' | 'unparsed'; readonly file: string }
/**
 * In-repo declarations of `name` read from the syntax IR: a function or type the IR declares on the candidate line (an
 * unparsed file's candidate stays `unparsed`, so it fails closed instead of vanishing).
 */
function declaredOf(policy: RepoPolicyContext, name: string, own: AnchorFile | null): Declared[] {
  return policy.declarationsOf(name).flatMap((d): Declared[] => {
    const lines = own && d.file === own.rel ? own.lines : policy.linesOf(d.file)
    const sf = lines && policy.irOf(d.file, lines)
    if (!lines || !sf) return lines ? [{ kind: 'unparsed', file: d.file }] : []
    const decl = declaredAt(sf, d.line, name)
    if (decl?.kind !== 'function') return decl ? [{ kind: 'type', file: d.file }] : []
    return [
      {
        kind: 'callable',
        file: d.file,
        callable: { ...d, line: decl.nameSpan.startLine, lines, fn: decl, sf },
      },
    ]
  })
}
/** The unique in-repo callable `name` of `language` (`null`: none in repo; `undefined`: ambiguous or unparsed). */
function callableOf(
  policy: RepoPolicyContext,
  name: string,
  language: PolicyRule['language'] = 'python',
): ResolvedCallable | null | undefined {
  const ds = declaredOf(policy, name, null).filter(
    d => d.kind !== 'type' && languageOf(d.file) === language,
  )
  const d = ds[0]
  if (d === undefined) return null
  return ds.length > 1 || d.kind !== 'callable' ? undefined : d.callable
}
/** A fresh forwarding-hop resolver of one language over the whole-repo declarations (`verifyParamBound`). */
const flowOf = (policy: RepoPolicyContext, language: PolicyRule['language']): ParamFlow => ({
  lookup: name => callableOf(policy, name, language),
  active: new Set(),
})

/**
 * A predicate call's role chain: each hop is a unique in-repo callable whose body is one `return <sole call>`, ending in
 * a call passing exactly one string literal that binds a parameter the callee compares against a principal value (the
 * literal is the role; no callee or decorator name is ever read). A boolean connective anywhere (`is_owner(o) or
 * check_role(c, "admin")`) rejects: an owner-or-role predicate is never a single-role guard. `seen` ends cycles.
 */
function predicateChain(policy: RepoPolicyContext, expr: Expr, seen: Set<string>): ChainVerdict {
  if (hasConnective(expr)) return REJECTED
  const call = expr.kind === 'call' && flatArgs(expr) ? expr : null
  const name = call && calleeName(call)
  const d = name ? callableOf(policy, bareName(name)) : null
  if (d === null) return NONE
  if (d === undefined || seen.has(`${d.file}:${d.line}`)) return REJECTED
  seen.add(`${d.file}:${d.line}`)
  const lits = call!.args.flatMap(a => (a.value.kind === 'string' ? [a.value.value] : []))
  if (lits.length > 0) {
    const role = lits.length === 1 ? opaqueRole(lits[0]!) : undefined
    if (!role) return REJECTED
    const call1 = { argIndex: call!.args.findIndex(a => a.value.kind === 'string'), role }
    const memberCall = call!.callee.kind === 'member'
    const v = verifyParamBound(d, call1, 'python', memberCall, flowOf(policy, 'python'))
    return v.kind === 'verified' && v.form === 'predicate'
      ? { kind: 'verified', role, via: [`${d.file}:${v.line}`] }
      : REJECTED
  }
  const body = d.fn.body ?? []
  const ret = body.length === 1 ? body[0]! : null
  if (ret?.kind !== 'return' || !ret.value || ret.span.startLine !== ret.span.endLine) return NONE
  const next = predicateChain(policy, ret.value, seen)
  return next.kind === 'verified'
    ? { ...next, via: [`${d.file}:${ret.span.startLine}`, ...next.via] }
    : next
}

/**
 * A wrapper's asserting guard statement (`_guard_hop(kwargs["user"], "admin")`): a top-level one-line sole call passing
 * exactly one privileged-role literal to a unique in-repo callable whose parameter-bound body verifies as a denying
 * assertion (`verifyParamBound`), before any invocation of the wrapped callable and with no earlier non-denying exit. A
 * callee outside the repo is `none`; one that fails verification rejects.
 */
function wrapperStatementGuard(
  policy: RepoPolicyContext,
  d: ResolvedCallable,
  body: readonly number[],
  s: Stmt,
): ChainVerdict {
  const k = s.span.startLine
  const e = s.kind === 'expr' && k === s.span.endLine ? s.expr : null
  const sole = e?.kind === 'unary' && e.op === 'await' ? e.operand : e
  const calls = literalRoleCalls(policy.irOf(d.file, d.lines), k)
  const name = sole?.kind === 'call' && flatArgs(sole) ? calleeName(sole) : null
  if (!name || calls.length !== 1 || calls[0]!.argIndex < 0 || calls[0]!.callee !== name)
    return NONE
  const callee = callableOf(policy, bareName(name))
  if (callee === null) return NONE
  if (callee === undefined || bypassedBefore(d.lines, body, k)) return REJECTED
  const memberCall = (sole as Call).callee.kind === 'member'
  const v = verifyParamBound(callee, calls[0]!, 'python', memberCall, flowOf(policy, 'python'))
  return v.kind === 'verified' && v.form === 'asserts'
    ? {
        kind: 'verified',
        role: calls[0]!.role,
        via: [`${d.file}:${k}`, `${callee.file}:${v.line}`],
      }
    : REJECTED
}

/**
 * The role an in-repo Python decorator enforces: its sole nested wrapper's first top-level `if` is the guard, either
 * `if not P(..)` whose branch exits without invoking the wrapped callable (the decorator's first parameter) while only
 * later statements invoke it, or `if P(..)` whose branch alone invokes it and whose remainder denies; `P` resolves
 * through {@link predicateChain}. A top-level asserting statement before it guards instead
 * ({@link wrapperStatementGuard}). A factory `@name("x")` (`lit`) has one parameter, read only as a direct argument of
 * that `P` call (bound to the literal), and one nested decorator. Any other wrapper shape is not a guard (`none`).
 */
function decoratorRole(policy: RepoPolicyContext, name: string, lit: Expr | null): ChainVerdict {
  const d = callableOf(policy, name)
  if (d === undefined) return REJECTED
  const top = d && d.fn
  const p = lit === null ? null : top?.params.length === 1 ? top.params[0]!.name : undefined
  const nested = top ? scopesOf(top.body ?? []).fns : []
  const outer = p === null ? top : p !== undefined && nested.length === 2 ? nested[0] : null
  const fn = outer?.params[0]?.name
  const inner = outer ? scopesOf(outer.body ?? []).fns : []
  if (!d || !fn || inner.length !== 1) return inner.length > 1 ? REJECTED : NONE
  const ls = d.lines,
    body = inner[0]!.body ?? []
  const at = body.findIndex(s => s.kind === 'if')
  const guard = at < 0 ? null : (body[at] as IfStmt)
  // The first line invoking the wrapped callable (Infinity: never invoked, so no statement precedes an invocation).
  const first = Math.min(...refsOf(body, fn).map(e => e.span.startLine))
  const invokes = (ss: readonly Stmt[]): boolean => refsOf(ss, fn).length > 0
  const stmt = body.find(
    (s, i) =>
      (guard === null || i < at) &&
      first !== Infinity &&
      s.span.startLine < first &&
      literalRoleCalls(policy.irOf(d.file, ls), s.span.startLine).length > 0,
  )
  if (stmt !== undefined)
    return p
      ? NONE
      : wrapperStatementGuard(policy, d, blockLines(ls, inner[0]!.nameSpan.startLine), stmt)
  if (guard === null) return NONE
  const rest = [...guard.otherwise, ...body.slice(at + 1)]
  const denies = (ss: readonly Stmt[]): boolean => !invokes(ss) && armExits(ss)
  const negated = guard.test.kind === 'unary' && guard.test.op === 'not'
  const sound = negated ? denies(guard.then) && invokes(rest) : invokes(guard.then) && denies(rest)
  if (!sound || invokes([exprStmt(guard.test)]) || first < guard.span.startLine) return NONE
  const cond = guard.test.kind === 'unary' && negated ? guard.test.operand : guard.test
  const ix =
    cond.kind === 'call' && p
      ? cond.args.findIndex(a => a.value.kind === 'ident' && a.value.name === p)
      : -1
  if (p && (ix < 0 || refsOf(top!.body ?? [], p).length !== 1)) return NONE
  const bound =
    cond.kind === 'call' && ix >= 0
      ? { ...cond, args: cond.args.map((a, i) => (i === ix ? { ...a, value: lit! } : a)) }
      : cond
  const v = predicateChain(policy, bound, new Set())
  return v.kind === 'verified' ? { ...v, via: [`${d.file}:${guard.span.startLine}`, ...v.via] } : v
}

/** A Python decorator's name: bare (`@pkg.name`, `lit` null) or a one-string-literal factory call (`@name("x")`). */
function decoratorOf(lines: readonly string[], a: Annotation) {
  const t = (lines[a.span.startLine - 1] ?? '').trim()
  const rest = t.startsWith(`@${a.name}`) ? t.slice(a.name.length + 1).trim() : '('
  const arg =
    a.args.length === 1 && a.args[0]!.name === null && !a.args[0]!.spread ? a.args[0]!.value : null
  const lit = rest.startsWith('(') && arg?.kind === 'string' ? arg : null
  const name = a.name.split('.').at(-1)
  return name && (lit || rest === '' || rest.startsWith('#')) ? { name, lit } : null
}

/** Python decorator guards of the anchored handler (its declaration line: every decorator; a decorator line: itself). */
function decoratorHits(
  policy: RepoPolicyContext,
  file: AnchorFile,
  anchor: number,
  claimed: ReadonlySet<number>,
): PolyglotGuardHit[] | null {
  const { lines } = file
  const sf = languageOf(file.rel) === 'python' ? policy.irOf(file.rel, lines) : null
  const fn = (sf ? scopesOf(fileStmts(sf)).fns : []).find(
    f => f.nameSpan.startLine === anchor || f.annotations.some(a => a.span.startLine === anchor),
  )
  if (!fn) return []
  const decl = fn.nameSpan.startLine
  const hits: PolyglotGuardHit[] = []
  for (const a of fn.annotations) {
    const k = a.span.startLine
    if (claimed.has(k) || (anchor !== decl && k !== anchor)) continue
    const dec = decoratorOf(lines, a)
    const v = dec ? decoratorRole(policy, dec.name, dec.lit) : NONE
    if (v.kind === 'rejected') return null
    if (v.kind === 'verified') {
      const pattern = [lines[k - 1]!.trim(), ...v.via].join(' -> ')
      const crossFile = v.via.some(h => !h.startsWith(`${file.rel}:`))
      const own = { roles: [v.role], line: k, symbol: bareName(fn.name) }
      hits.push({ ...own, pattern, crossFile, chained: false, route: null })
    }
  }
  return hits
}

interface GoMiddleware {
  readonly name: string
  readonly qualifier: string | null
  readonly constant: string | null
}
/**
 * A Go middleware argument: a value (`adminOnly`, `mw.RequireAuth`) or a one-constant factory (`perm(models.PermX)`);
 * in the route's handler slot (`wraps`) only a handler wrapper `pm(models.PermX, handleX)`.
 */
function goMiddleware(e: Expr, wraps: boolean): GoMiddleware | null {
  const named = (x: Expr): string | null =>
    x.kind === 'ident'
      ? x.name
      : x.kind === 'member' && x.object.kind === 'ident'
        ? x.property
        : null
  if (e.kind !== 'call') {
    const name = wraps ? null : named(e)
    return name === null ? null : { name, qualifier: null, constant: null }
  }
  const name = named(e.callee),
    flat = e.args.length === (wraps ? 2 : 1) && e.args.every(a => a.name === null && !a.spread)
  const arg = flat && (!wraps || named(e.args[1]!.value) !== null) ? e.args[0]!.value : null
  return name !== null && arg?.kind === 'member' && arg.object.kind === 'ident'
    ? { name, qualifier: arg.object.name, constant: arg.property }
    : null
}
/** The `if` statement on `line` directly in one callable scope of `scopes` (never under another statement). */
function scopedIfAt(scopes: readonly Scope[], line: number) {
  for (const scope of scopes) {
    const at = scope.body.findIndex(s => s.kind === 'if' && s.span.startLine === line)
    if (at >= 0) return { stmt: scope.body[at] as IfStmt, after: scope.body.slice(at + 1) }
  }
  return null
}

/**
 * The guard of one in-repo Go middleware `d`: a bare middleware's single-role body guard (the model's rules inside its
 * body, {@link verifyDefinition}; its name confers nothing), or a one-parameter factory's sole use of the constant it
 * is passed (`role`): `if !recv.Pred(.., p, ..) {` over a unique in-repo predicate whose body reads that parameter. The
 * guard sits directly in a function body (never under another condition), its branch exits on a deny-only signal
 * (`http.Error`, a 401 / 403 literal, `panic`) or returns a non-nil error value no parameter roots (`return
 * echo.ErrX`, never a silent `return` or `return c.JSON(..)`), no earlier branch passes through, and some continuation
 * (a function parameter the pass path invokes at the guard's depth) is never mentioned before the guard or inside its
 * branch. A handler wrapper (`wraps`) takes the constant then the handler, which must be such a continuation.
 */
function goMiddlewareGuard(
  policy: RepoPolicyContext,
  d: ResolvedCallable,
  name: string,
  role: string | null,
  wraps: boolean,
): { readonly line: number; readonly roles: readonly string[] } | null {
  const ls = d.lines,
    body = blockLines(ls, d.line)
  const fn = d.fn
  // The declaration's own scope first, then every function literal nested in it.
  const scopes = scopesOf([declStmt(fn)]).scopes
  let guard: { readonly line: number; readonly roles: readonly string[] }
  if (role === null) {
    const rules = policy.model.rules.filter(r => r.file === d.file && body.includes(r.line))
    const v = verifyDefinition({ symbol: name, rules }, ls)
    if (v.kind !== 'verified') return null
    guard = v
  } else {
    const p = fn.params.length === (wraps ? 2 : 1) ? fn.params[0]!.name : null
    const uses = new Set(p === null ? [] : refsOf(fn.body ?? [], p).map(e => e.span.startLine))
    const gIf = uses.size === 1 ? scopedIfAt(scopes, [...uses][0]!)?.stmt : undefined
    const test = gIf?.test
    const call =
      test?.kind === 'unary' && test.op === '!' && test.operand.kind === 'call'
        ? test.operand
        : null
    const head = gIf
      ? (ls[gIf.span.startLine - 1] ?? '').slice(gIf.span.startCol - 1, test!.span.startCol - 1)
      : ''
    const at = call ? call.args.findIndex(a => a.value.kind === 'ident' && a.value.name === p) : -1
    if (
      !call ||
      head.trim() !== 'if' ||
      hasConnective(test!) ||
      !flatArgs(call) ||
      !identChain(call.callee) ||
      at < 0 ||
      call.args.filter(a => a.value.kind === 'ident' && a.value.name === p).length !== 1 ||
      (call.callee.kind === 'ident' && call.args.length < 2)
    )
      return null
    const pred = callableOf(policy, calleeName(call)!, 'go')
    const q = pred?.fn.params[at]?.name
    if (!q || refsOf(pred!.fn.body ?? [], q).length === 0) return null
    // A literal-`true` return anywhere in the predicate (nested literals included) is an alternative grant; an
    // unlowered statement (`switch u.Kind { case "owner": return true }`) may hide one.
    const lowered = loweredCallable(pred!)
    if (!isLoweredComplete(lowered)) return null
    const grants = scopesOf([declStmt(lowered.value.fn)]).scopes.flatMap(x => blockStmts(x.body))
    if (grants.some(x => x.kind === 'return' && x.value?.kind === 'bool' && x.value.value))
      return null
    guard = { line: gIf!.span.startLine, roles: [role] }
  }
  const g = guard.line,
    found = scopedIfAt(scopes, g)
  // Fail closed: an unlowered statement (Go `switch` / `select`) through the guard may exit or invoke a continuation.
  const end = found?.stmt.span.endLine ?? g
  if (!found || bypassedBefore(ls, body, g) || !isLoweredComplete(loweredCallable(d, end)))
    return null
  const arm = found.stmt.then
  // Parameters of the declaration and of every function literal headed before the guard.
  const params = scopes.flatMap((s, i) => (i === 0 || s.line < g ? s.params.map(x => x.name) : []))
  const valued = (r: ReturnStmt): boolean => {
    const v = r.value ? rootOf(r.value) : null
    return v !== null && v !== 'nil' && v !== 'true' && v !== 'false' && !params.includes(v)
  }
  if (!armDenies(arm, valued)) return null
  const roots = found.after.flatMap(s =>
    exprsOf([s]).flatMap(e =>
      e.kind === 'call' && e.span.startLine === s.span.startLine ? [rootOf(e.callee)] : [],
    ),
  )
  const conts = params.filter(c => roots.includes(c))
  const early = exprsOf([declStmt(fn)]).filter(e => e.span.startLine <= end)
  const clean = (c: string): boolean =>
    refsOf(arm, c).length === 0 &&
    refsOf(fn.body ?? [], c).every(e => e.span.startLine >= g) &&
    !opaqueNames(ls, early, c)
  const handled = !wraps || conts.includes(fn.params[1]!.name)
  return handled && conts.length > 0 && conts.every(clean) ? guard : null
}

/**
 * Go middleware guards of the route statement at `anchor` (`r.Post("/p", h)`, `g.DELETE("/p", h, perm(models.X))`,
 * `s.HandleFunc("/p", h).Methods("GET")`): the statement's own middleware arguments plus the receiver's same-depth
 * `r.Use(...)` statements since its last rebinding (a rebinding anywhere detaches them) and, when that rebinding is a
 * `g := r.Group("/prefix", mw...)`-shaped call (first argument a string literal), its middleware arguments. Each resolves
 * to a unique in-repo Go middleware whose guard {@link goMiddlewareGuard} verifies; an external, ambiguous or
 * non-gating middleware (logging) confers nothing. Each hit binds (`route`) one `METHOD /path` the shared Go route table
 * resolves for the statement (group / subrouter prefixes applied); an unresolved registration binds nothing.
 */
function goMiddlewareHits(
  policy: RepoPolicyContext,
  file: AnchorFile,
  anchor: number,
): PolyglotGuardHit[] {
  const { lines } = file
  const sf = languageOf(file.rel) === 'go' ? policy.irOf(file.rel, lines) : null
  const { fns, scopes } = sf ? scopesOf(fileStmts(sf)) : { fns: [], scopes: [] }
  for (const scope of scopes) {
    const at = scope.body.findIndex(s => s.span.startLine === anchor)
    const stmt = scope.body[at]
    let call = stmt?.kind === 'expr' && stmt.expr.kind === 'call' ? stmt.expr : null
    // A matcher chain (`s.HandleFunc("/p", h).Methods("GET")`) registers through its innermost member call.
    const routePath = (c: Call | null): string | null => {
      const a = c?.args[0]?.value
      return a?.kind === 'string' && a.value.startsWith('/') ? a.value : null
    }
    while (call?.callee.kind === 'member' && call.callee.object.kind === 'call' && !routePath(call))
      call = call.callee.object
    const callee = call?.callee.kind === 'member' ? call.callee : null
    const recv = callee?.object.kind === 'ident' ? callee.object.name : null
    const verb = callee?.property ?? ''
    if (
      !recv ||
      routePath(call) === null ||
      call!.args.length < 2 ||
      [...verb].some(c => c.toLowerCase() === c.toUpperCase())
    )
      continue
    const top = fns.find(f => f.span.startLine <= anchor && anchor <= f.span.endLine)
    const symbol = bareName(top?.name ?? '')
    const locals = new Set(scope.params.map(p => p.name))
    const sites = [{ stmt: stmt!, exprs: call!.args.slice(1).map(a => a.value) }]
    for (let i = at - 1; i >= 0; i -= 1) {
      const s = scope.body[i]!
      const nested = [s, ...scopesOf([s]).scopes.flatMap(x => x.body)]
      const assigned = blockStmts(nested).flatMap(x =>
        x.kind === 'assign' ? x.targets.flatMap(t => (t.kind === 'ident' ? [t.name] : [])) : [],
      )
      for (const n of assigned) locals.add(n)
      const [bound, ...more] = s.kind === 'assign' ? s.targets : []
      const group = s.kind === 'assign' && s.value.kind === 'call' ? s.value : null
      if (
        bound?.kind === 'ident' &&
        bound.name === recv &&
        more.length === 0 &&
        group?.callee.kind === 'member' &&
        group.args[0]?.value.kind === 'string'
      )
        sites.push({ stmt: s, exprs: group.args.slice(1).map(a => a.value) })
      // An unlowered statement (`switch env { case ..: r = .. }`) may rebind the receiver: earlier `Use` detaches.
      if (assigned.includes(recv) || opaqueStmtsOf([s]).length > 0) break
      const use = s.kind === 'expr' && s.expr.kind === 'call' ? s.expr : null
      const on = use?.callee.kind === 'member' ? use.callee : null
      if (on?.property === 'Use' && on.object.kind === 'ident' && on.object.name === recv)
        sites.push({ stmt: s, exprs: use!.args.map(a => a.value) })
    }
    const routes = goRouteHintsAt(policy, file, anchor)
    return sites.flatMap(site =>
      site.exprs.flatMap((expr, i): PolyglotGuardHit[] => {
        const wraps = site.stmt === stmt && i === 0
        const mw = goMiddleware(expr, wraps)
        const role = mw?.constant ? opaqueRole(mw.constant) : null
        const local = mw?.qualifier != null && locals.has(mw.qualifier)
        const d = mw && !local ? callableOf(policy, mw.name, 'go') : null
        const g =
          d && role !== undefined ? goMiddlewareGuard(policy, d, mw!.name, role, wraps) : null
        if (!d || !g) return []
        const pattern = `${spanText(lines, site.stmt).slice(0, 120)} -> ${d.file}:${g.line}`
        const own = { roles: g.roles, line: site.stmt.span.startLine, pattern, symbol }
        return routes.map(route => ({
          ...own,
          crossFile: d.file !== file.rel,
          chained: false,
          route,
        }))
      }),
    )
  }
  return []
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
  const lines = ctx.source.split('\n'),
    view = declView(relPath, lines)
  const file = { rel: relPath, lines }
  const sf = ctx.policy.irOf(relPath, lines)
  const pattern = (ls: readonly string[], ln: number): string =>
    oneLine(ls[ln - 1] ?? '').slice(0, 120)
  const bound = model.rules.filter(
    r =>
      r.file === relPath &&
      r.language !== 'typescript' &&
      isPrivilegedRole(r.role) &&
      (r.line === line || declLineOf(view, r.enclosingSymbol, r.line) === line),
  )
  const verdicts = new Map<Definition, DefinitionCheck>()
  const verdictOf = (d: Definition): DefinitionCheck => {
    let v = verdicts.get(d)
    if (!v) {
      const ls = d.file === relPath ? lines : linesOf(d.file)
      v = ls
        ? verifyDefinition(d, declView(d.file, ls))
        : { kind: 'rejected', reason: 'unreadable' }
      verdicts.set(d, v)
    }
    return v
  }
  const all = definitionsOf(model, { file: '', symbol: '' })
  let unverified = false
  const hits = bound.flatMap((r): PolyglotGuardHit[] => {
    const own = {
      roles: [r.role],
      line: r.line,
      symbol: r.enclosingSymbol,
      chained: false,
      route: null,
    }
    const cls = classAt(sf, r.line)
    if (cls === undefined) return ((unverified = true), [])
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
      // Same-file semantics: the role is read on the guard's own line, or attested by a linked same-file definition. A
      // linked definition proven to pass through or never deny (`if preview { return Ok(()) }` before the check)
      // refutes the guard: its call line's name (`check_admin_preview(&u)?`) never confers the role.
      const vs = linked.map(verdictOf)
      if (
        vs.some(v => v.kind === 'rejected' && v.reason !== 'name_only' && v.reason !== 'unreadable')
      )
        return ((unverified = true), [])
      const attested = vs.some(v => v.kind === 'verified' && v.roles.includes(r.role))
      return attested ||
        (namesRole(lines[r.line - 1] ?? '', r.role) && inlineGuardDenies(file, sf, r))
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
  const found = [
    ...hits,
    ...decorated,
    ...handlerParamBoundHits(ctx.policy, file, line, claimed),
    ...goMiddlewareHits(ctx.policy, file, line),
  ]
  return found.length > 0
    ? { kind: 'hits', hits: found }
    : { kind: 'none', reason: 'no_role_guard_ast' }
}
