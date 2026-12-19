/**
 * C32-E5 / C45-S05 / C50: host verifier for `file:line` role-guard anchors (`layer: discovery`): CAM blueprint anchors
 * and `kovo-run --prove --guard-anchor` (explicit and auto-resolved anchors take the SAME path). Roles are OPAQUE
 * constants (`cam-guard-role-operands.ts`); the canonical ASCENDING kernel-parity rank only orders the admitted set.
 *
 *   - TS / JS: the TypeScript AST of the exported handler, router registration (`router.post(path, ...mw, fn)`, in the
 *     module body or a live nested router factory, gated by its receiver's preceding `.use` middleware:
 *     `cam-guard-ts-handlers.ts`) or tRPC router procedure (`x: adminProcedure.mutation(...)`) enclosing the anchor
 *     line. A guard is an `if` whose
 *     branch DOMINATES a live deny exit and compares a principal value against role constants, or a decorator /
 *     statement-position call / router middleware / named terminal handler (the operation's own chain only) /
 *     procedure-builder root that RESOLVES to a body holding such a check
 *     (role arguments bind to that body's parameters): a same-file definition, or an import binding (named, default,
 *     CommonJS `require`, namespace member) the shared `import-graph.ts` binder walks to an indexed in-repo source file
 *     the run's shared `ImportGraph` resolves (`tsGuardImporter`, depth-bounded, cycle-safe). A guard's name never confers a role:
 *     unresolvable (external / missing) imports, comments, string literals, dead `if (false)` branches,
 *     non-dominating exits, authentication-only checks, per-owner / request entity-ID bindings (`doc.ownerId === user.id`, lookups keyed by `req.params.id`) and
 *     resolved bodies with no live deny exit never count.
 *   - Python / Ruby / Go / Java / PHP: the shared polyglot policy extractor's structural guards (decorators /
 *     `Depends`, `before_action`, middleware, `@PreAuthorize`) bound to the anchor by their enclosing handler, read from
 *     the run-cached WHOLE-REPO policy model so a cross-file policy (Pundit `WebhookPolicy#create?`, a DRF permission
 *     class, a Go middleware) resolves through exact, structurally verified linkage (`cam-guard-polyglot-linkage.ts`).
 */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { extname, isAbsolute, relative, resolve } from 'node:path'
import ts from 'typescript-v6'
import { rankRole } from '../../core/auth/persona-rank.ts'
import { linkedBinding, linkedExport, type ModuleLinker } from '../route-ir/import-graph.ts'
import { resolvePolicyModelScanBudget } from '../../run-safety-budgets.ts'
import {
  polyglotGuardHits,
  repoPolicyContextOf,
  type RepoPolicyContext,
} from './cam-guard-polyglot-linkage.ts'
import {
  phpGuardLineServes,
  phpStructuralAnchorHits,
  isPhpSource,
} from './cam-guard-php-structural.ts'
import { roleConditionBypassable } from './policy-model-extractor.ts'
import {
  openPolicySyntaxPhase,
  type PolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
} from './policy-syntax-phase.ts'
import { goRouteCapabilityHits, goRouteHintsAt } from './cam-guard-go-capability.ts'
import { javaPermissionCallHitsAt } from './policy-java-rails-extractors.ts'
import {
  hasAnyDenyExit,
  isFalsy,
  isStatementCall,
  opaqueRole,
  roleAnalyzer,
  type GuardImportResolver,
  type LocalGuard,
  type Requirement,
  type RoleAnalyzer,
  type RoleScope,
} from './cam-guard-role-operands.ts'
import { passThroughBypasses } from './cam-guard-control-flow.ts'
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'
import { findHandlerAt, type Handler } from './cam-guard-ts-handlers.ts'
import { listCamGuardAnchors } from './cam-guard-anchor-listing.ts'
import type { RbacGuardAnchorListing } from '../../core/ports/kovo-scan-runtime.ts'
import {
  CAM_RESOURCE_GUARD_TUPLE_EXTRACTED,
  extractResourceGuards,
  type CamResourceGuardCounter,
} from './cam-resource-guard-verifier.ts'
import { indexWireObservedOpenApiOps, type PolicyRoleTableFact } from './policy-openapi-dispatch.ts'
import { READ_OPERATION_KEY_RE } from './sibling-premise-eligibility.ts'
import {
  resolveVerifiedRolePremise,
  routerLinkedSiblingGuard,
  sameOperation,
  type VerifiedRolePremise,
} from './sibling-role-attestation.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

export const CAM_GUARD_ANCHOR_HOST_VERIFIED = 'rbac.cam_guard_anchor.host_verified'
/** A verified anchor whose role is attested by a linked policy definition in another file (C49 Move 3). */
export const CAM_GUARD_CROSS_FILE_POLICY_VERIFIED =
  'rbac.cam_guard_anchor.cross_file_policy_verified'
/** The port's whole-repo policy context (model + source index) was extracted (once per port, i.e. per run). */
export const CAM_GUARD_POLICY_MODEL_EXTRACTED = 'rbac.cam_guard_anchor.policy_model_extracted'
/** C62 M6: the probe operation's premise resolved under its wire-observed OpenAPI declared key / `operationId`. */
const CAM_GUARD_OPENAPI_DISPATCH_RESOLVED = 'rbac.cam_guard_anchor.openapi_dispatch_resolved'
/** C62 M6 truncation telemetry: the spec walk hit the policy walk budget (the OpenAPI index is partial). */
const CAM_GUARD_OPENAPI_SPEC_TRUNCATED = 'rbac.cam_guard_anchor.openapi_spec_walk_truncated'
export type CamGuardAnchorCounter =
  | typeof CAM_GUARD_ANCHOR_HOST_VERIFIED
  | typeof CAM_GUARD_CROSS_FILE_POLICY_VERIFIED
  | typeof CAM_GUARD_POLICY_MODEL_EXTRACTED
  | typeof CAM_GUARD_OPENAPI_DISPATCH_RESOLVED
  | typeof CAM_GUARD_OPENAPI_SPEC_TRUNCATED
  | CamResourceGuardCounter
type CountCamGuard = (counter: CamGuardAnchorCounter) => void

export interface CamGuardAnchorInput {
  readonly anchor: string
  readonly operationKey: string
  readonly scope?: 'target' | 'sibling'
  readonly requiredRole?: string
}

export interface VerifiedCamGuardPremise {
  readonly kind: 'whitebox_guard'
  readonly hostVerified: true
  readonly operationKey: string
  readonly requiredRole: string
  readonly scope: 'target' | 'sibling'
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly guardPattern: string
}

export type CamGuardAnchorRejectReason =
  | 'invalid_anchor'
  | 'outside_repo'
  | 'file_unreadable'
  | 'line_out_of_range'
  | 'no_exported_handler'
  | 'no_role_guard_ast'
  | 'vacuous_guard'
  | 'entity_binding_guard'
  | 'role_not_guarded'
  | 'cross_file_policy_unverified'
  | 'operation_unbound'

export type CamGuardAnchorVerification =
  | {
      readonly verified: true
      readonly file: string
      readonly line: number
      readonly symbol: string
      readonly requiredRole: string
      readonly guardPattern: string
      readonly scope: 'target' | 'sibling'
      readonly premise: VerifiedCamGuardPremise
    }
  | { readonly verified: false; readonly reason: CamGuardAnchorRejectReason }

interface GuardHit {
  readonly roles: readonly string[]
  readonly line: number
  readonly pattern: string
  /** True when a linked policy definition in another file attests the role (polyglot only). */
  readonly crossFile: boolean
}
// @syntactic-regex: Source anchor format path:line[:column].
const ANCHOR_RE = /^(.+?):(\d+)(?::\d+)?$/
const TS_EXTS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
])
const fail = (reason: CamGuardAnchorRejectReason): CamGuardAnchorVerification => ({
  verified: false,
  reason,
})
const lineOf = (sf: ts.SourceFile, pos: number): number =>
  sf.getLineAndCharacterOfPosition(pos).line + 1
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
const memo = <T>(f: () => T): (() => T) => {
  let v: { readonly value: T } | undefined
  return () => (v ??= { value: f() }).value
}
/** Least privileged admitted role first: kernel-parity declared rank (undeclared `-1` never dropped), then lexical. */
const ascending = (roles: readonly string[]): string[] =>
  uniq(roles).sort((a, b) => rankRole(a) - rankRole(b) || a.localeCompare(b))
/** The entries closest to the anchor line (ties kept, in source order): the anchored guard, not a file-wide pick. */
const nearest = <T extends { readonly line: number }>(xs: readonly T[], line: number): T[] => {
  const d = Math.min(...xs.map(x => Math.abs(x.line - line)))
  return xs.filter(x => Math.abs(x.line - line) === d)
}

/** A guard site that yielded no role: a vacuous / dead guard, or an entity-bypassable (per-owner / entity-ID) one. */
interface GuardMiss {
  readonly line: number
  readonly reason: 'vacuous_guard' | 'entity_binding_guard'
}
/** Reject reason of the guard site nearest the anchor (a dead branch elsewhere never masks an anchored entity guard). */
const missReason = (misses: readonly GuardMiss[], line: number): CamGuardAnchorRejectReason => {
  if (misses.length === 0) return 'no_role_guard_ast'
  const near = nearest(misses, line)
  return near.some(m => m.reason === 'vacuous_guard') ? 'vacuous_guard' : 'entity_binding_guard'
}

/**
 * RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP: the anchored handler must BE the probed operation's own registration, so a bare
 * middleware / helper definition (or another route's handler) never lends its guard to an open route. A router
 * registration binds through its own literal `METHOD path` (a mount-prefixed or dynamic path binds nothing: fail
 * closed); any other handler shape binds only when the policy model routes a guard rule of that same handler (same
 * file, symbol and span) to the operation. Both compare through the shared `sameOperation` key shape.
 */
function handlerServesOperation(
  h: Handler,
  relPath: string,
  opKey: string,
  policy: () => RepoPolicyContext,
): boolean {
  if (h.route) {
    // @syntactic-regex: Leading method token in an operation key.
    const method = h.route.method === 'ALL' ? (/^(\S+)\s/.exec(opKey)?.[1] ?? '') : h.route.method
    return declaredRouteServes(`${method} ${h.route.path}`, opKey)
  }
  const name = h.symbol.split('.').at(-1)
  return policy().model.rules.some(
    r =>
      r.file === relPath &&
      r.enclosingSymbol === name &&
      r.line >= h.start &&
      r.line <= h.end &&
      r.routeHint !== undefined &&
      declaredRouteServes(r.routeHint, opKey),
  )
}

/**
 * RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP (polyglot): a non-PHP `target` guard never lends itself to another operation. A
 * hit a routed controller chain bound (policy method) passes; a handler the policy model routes (same file and symbol:
 * a guard rule, missing-guard or guard-level lead) binds only an operation one of its routes serves; a handler the model
 * routes nowhere binds nothing the model routes elsewhere (a role premise, a routed rule / lead or an unguarded
 * operation of another handler serving the key). Vetoes only: a handler with no route evidence keeps its explicit binding.
 */
function polyglotHandlerServes(
  model: RepoPolicyContext['model'],
  relPath: string,
  hit: { readonly symbol: string; readonly chained: boolean },
  opKey: string,
): boolean {
  if (hit.chained) return true
  const serves = (h: string): boolean => routeHintServes(h, opKey)
  const routed = [...model.rules, ...model.missingGuardLeads, ...model.guardLevelLeads]
  const own = routed.filter(x => x.file === relPath && x.enclosingSymbol === hit.symbol)
  const hints = own.flatMap(x => (x.routeHint === undefined ? [] : [x.routeHint]))
  if (hints.length > 0) return hints.some(serves)
  const elsewhere = [
    ...routed
      .filter(x => !own.includes(x))
      .flatMap(x => (x.routeHint === undefined ? [] : [x.routeHint])),
    ...model.rolePremises
      .filter(p => p.file !== relPath || !own.some(x => x.line === p.line))
      .map(p => p.operationHint),
    ...(model.unguardedOperations ?? []),
  ]
  return !elsewhere.some(serves)
}

/**
 * The policy model routes the statement at `relPath:line` to the probed operation: its producer emitted a
 * `whitebox_guard_premise` anchored at that statement (the route table resolved its group prefix) for that operation.
 */
function modelRoutesStatement(
  ctx: RepoPolicyContext,
  relPath: string,
  line: number,
  opKey: string,
): boolean {
  return ctx.model.rolePremises.some(
    p =>
      p.kind === 'whitebox_guard_premise' &&
      p.file === relPath &&
      p.line === line &&
      declaredRouteServes(p.operationHint, opKey),
  )
}
/** {@link declaredRouteServes} where an `ANY` / `ALL` hint method is a wildcard for the probed method. */
function routeHintServes(hint: string, opKey: string): boolean {
  // @syntactic-regex: Leading method token in an operation key.
  const method = /^(\S+)\s/.exec(opKey)?.[1] ?? ''
  // @syntactic-regex: ANY and ALL are method wildcards in route hints.
  return declaredRouteServes(hint.replace(/^(?:ANY|ALL)(?=\s)/i, method), opKey)
}
// @syntactic-regex: Single-segment placeholders in route templates.
const PARAM_SEG_RE = /^(?::\w+|\{[^}/]+\}|<[^>/]+>|\[[^\]/]+\])$/
/**
 * A declared route hint serves the probed operation key: the shared `sameOperation` shape, or the same method with a
 * segment-for-segment match where a declared parameter segment matches exactly one concrete wire segment and every
 * literal segment is equal (a templated wire segment matches only a declared parameter).
 */
function declaredRouteServes(hint: string, opKey: string): boolean {
  if (sameOperation(hint, opKey)) return true
  // @syntactic-regex: METHOD and absolute path in a declared route hint.
  const d = /^([A-Za-z]+)\s+(\/[^\s#?]*)$/.exec(hint.trim()),
    // @syntactic-regex: METHOD and absolute path in a probed operation key.
    k = /^([A-Za-z]+)\s+(\/[^\s#?]*)$/.exec(opKey.trim())
  if (!d || !k || d[1]!.toUpperCase() !== k[1]!.toUpperCase()) return false
  const ds = d[2]!.split('/').filter(Boolean),
    ks = k[2]!.split('/').filter(Boolean)
  return (
    ds.length === ks.length &&
    ds.every((seg, i) =>
      PARAM_SEG_RE.test(seg) ? true : !PARAM_SEG_RE.test(ks[i]!) && seg === ks[i],
    )
  )
}

/** Repo-relative path of `p` inside `root`, else null (outside, or the root itself). */
const insideRoot = (root: string, p: string): string | null => {
  // @syntactic-regex: Normalize Windows path separators to POSIX slashes.
  const rel = relative(root, p).replace(/\\/g, '/')
  return !rel || rel.startsWith('..') || isAbsolute(rel) ? null : rel
}
// @syntactic-regex: TypeScript declaration filename suffixes.
const DECLARATION_FILE_RE = /\.d\.[cm]?ts$/i

/** {@link GuardImportResolver} over the mounted repo plus the number of cross-file guards it has resolved. */
interface TsGuardImporter extends GuardImportResolver {
  readonly resolutions: () => number
}

/**
 * Cross-file TS guard resolution (C52 E9): a specifier resolves through the run's SHARED `ImportGraph`
 * (`RepoPolicyContext.importGraph`, the same resolver policy callee guards attest with: relative / `.js`-mapped
 * specifiers, `tsconfig` / `jsconfig` `paths` + `baseUrl`, directory `index.*`, in-repo workspace packages), and the
 * binding itself (import table, default / CommonJS / namespace bindings, barrel re-exports, star exports) follows the
 * shared `import-graph.ts` binder, so the anchor verifier and the policy model never disagree on an import. The target
 * is analyzed in its own module scope from the SAME bounded source index. Unresolvable / external specifiers,
 * declaration files and files the policy walk did not index resolve nothing (fail closed: no role), and a barrel walk
 * that cycles (`a -> b -> a`) or exceeds the binder's depth bound resolves nothing.
 */
// Residual Heuristic (Debt): sunset after 2 consecutive warm-farm waves of 100% wire-witness RBAC settlement
function tsGuardImporter(policyContext: () => RepoPolicyContext): TsGuardImporter {
  const analyzers = new Map<string, RoleAnalyzer | null>()
  let resolutions = 0
  const moduleFile = (fromRel: string, spec: string): string | null => {
    const rel = policyContext().importGraph().resolveModule(fromRel, spec)
    return rel !== null && !DECLARATION_FILE_RE.test(rel) && TS_EXTS.has(extname(rel).toLowerCase())
      ? rel
      : null
  }
  const analyzerOf = (rel: string): RoleAnalyzer | null => {
    if (analyzers.has(rel)) return analyzers.get(rel)!
    const lines = policyContext().linesOf(rel)
    const kind = rel.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const a = lines
      ? roleAnalyzer(
          ts.createSourceFile(rel, lines.join('\n'), ts.ScriptTarget.Latest, true, kind),
          new Set(),
          importer,
        )
      : null
    analyzers.set(rel, a)
    return a
  }
  // The shared `import-graph.ts` binder (one link table + barrel walk, depth-bounded and cycle-safe) over lazily parsed
  // in-repo files from the policy walk's bounded source index; module resolution is the run's shared `ImportGraph`.
  const linker: ModuleLinker = {
    shapeOf: rel => analyzerOf(rel)?.shape,
    resolveModule: moduleFile,
  }
  const importer: TsGuardImporter = {
    importedGuard: (fromFile, local, member) => {
      const bound = linkedBinding(linker, fromFile, local)
      const target =
        bound?.name === '*'
          ? member === null
            ? null
            : linkedExport(linker, bound.file, member)
          : member === null
            ? bound
            : null
      // A name bound in `fromFile` itself is no import (same-file guards resolve locally).
      if (!target || target.file === fromFile) return undefined
      const guard = analyzerOf(target.file)?.localGuard(target.name)
      if (guard) resolutions += 1
      return guard
    },
    resolutions: () => resolutions,
  }
  return importer
}

function findRoleGuardHits(sf: ts.SourceFile, h: Handler, importer: TsGuardImporter) {
  const hits: GuardHit[] = [],
    misses: GuardMiss[] = []
  /** Why the guard site `push` is evaluating yielded no role (composite entity + role conditions are one site). */
  let seen = new Set<GuardMiss['reason']>()
  const ra = roleAnalyzer(sf, h.routeParams, importer)
  /** Records the roles `compute` yields at `node`; `crossFile` when an imported guard definition was resolved for them. */
  const push = (node: ts.Node, compute: () => readonly string[]) => {
    const before = importer.resolutions()
    seen = new Set()
    const roles = compute()
    const line = lineOf(sf, node.getStart(sf))
    if (roles.length > 0)
      hits.push({
        roles: ascending(roles),
        line,
        // @syntactic-regex: Fold whitespace in a display snippet.
        pattern: node.getText(sf).replace(/\s+/g, ' ').trim().slice(0, 120),
        crossFile: importer.resolutions() > before,
      })
    else for (const reason of seen) misses.push({ line, reason })
  }
  /** Roles one branch requirement contributes: an entity-bypassable or role-denying branch contributes none. */
  const rolesOf = (req: Requirement | null): readonly string[] => {
    if (!req) return []
    if (req.entity) seen.add('entity_binding_guard')
    else if (req.deniesRole && req.roles.length === 0) seen.add('vacuous_guard')
    return req.entity ? [] : req.roles
  }
  /**
   * Roles a resolved guard definition requires: every condition whose branch dominates a live deny exit, plus nested
   * resolved guard calls (role arguments bound to the definition's parameters). A definition with no deny exit at all
   * is vacuous.
   */
  const definitionRoles = (
    guard: LocalGuard,
    args: readonly ts.Expression[],
    caller: RoleScope,
    at: RoleAnalyzer,
  ): string[] => {
    if (caller.inProgress.has(guard)) return []
    if (!hasAnyDenyExit(guard.node)) {
      seen.add('vacuous_guard')
      return []
    }
    // Arguments bind in the CALLER's module scope (`at`); the body reads in the definition's own (`guard.home`).
    const sc = at.scopeOf(guard, args, caller),
      home = guard.home
    const out: string[] = [],
      bypassed = passThroughBypasses(guard.node)
    const walk = (n: ts.Node): void => {
      if (ts.isIfStatement(n) && isFalsy(n.expression))
        return n.elseStatement ? walk(n.elseStatement) : undefined
      if (ts.isIfStatement(n)) {
        const req = home.branchRequirement(n, sc)
        if (!bypassed(n)) out.push(...rolesOf(req))
        else if (req?.roles.length) seen.add('vacuous_guard') // an earlier pass-through skips it
      } else if (ts.isCallExpression(n) && isStatementCall(n) && !bypassed(n)) {
        const inner = home.resolve(n.expression)
        if (inner) out.push(...definitionRoles(inner, n.arguments, sc, home))
      }
      ts.forEachChild(n, walk)
    }
    walk(guard.node)
    return out
  }
  /** Roles a guard call / decorator asserts: only through its resolved definition (a name confers nothing). */
  const callRoles = (n: ts.CallExpression, caller: RoleScope): string[] => {
    const guard = ra.resolve(n.expression)
    return guard ? definitionRoles(guard, n.arguments, caller, ra) : []
  }
  const top = ra.rootScope(h.node)
  for (const dec of h.decs) {
    const call = dec.expression
    if (ts.isCallExpression(call)) push(dec, () => callRoles(call, top))
  }
  for (const g of h.gates) {
    // A bare middleware reference: an identifier or a namespace-import member (`guards.requireAdmin`).
    if (ts.isIdentifier(g) || ts.isPropertyAccessExpression(g)) {
      push(g, () => {
        const guard = ra.resolve(g)
        return guard ? definitionRoles(guard, [], top, ra) : []
      })
    } else if (ts.isCallExpression(g)) push(g, () => callRoles(g, top))
  }
  // The named terminal handler's own body (module-local, else its imported definition): only the probed operation's
  // chain is followed, and a handler with no live deny exit contributes nothing (no role, no vacuous miss).
  const terminal = h.terminal
  if (terminal)
    push(terminal, () => {
      const def = ra.resolve(terminal)
      return def && hasAnyDenyExit(def.node) ? definitionRoles(def, [], top, ra) : []
    })
  const visit = (n: ts.Node): void => {
    if (ts.isIfStatement(n)) {
      if (isFalsy(n.expression)) {
        misses.push({ line: lineOf(sf, n.getStart(sf)), reason: 'vacuous_guard' })
        if (n.elseStatement) visit(n.elseStatement)
        return
      }
      push(n.expression, () => rolesOf(ra.branchRequirement(n, top)))
      visit(n.thenStatement)
      if (n.elseStatement) visit(n.elseStatement)
      return
    }
    if (ts.isCallExpression(n) && isStatementCall(n)) push(n, () => callRoles(n, top))
    ts.forEachChild(n, visit)
  }
  visit(h.node)
  return { hits, misses }
}

/**
 * Host-verify one `file:line` role-guard anchor in the mounted repository. A polyglot anchor reads `policyContext` (the
 * run's lazily cached whole-repo policy context); a one-off caller without a run cache extracts the whole repo once
 * through one bounded syntax phase (`openPolicySyntaxPhase`) that closes when this verification returns.
 */
export function verifyCamGuardAnchor(
  repoRoot: string,
  input: CamGuardAnchorInput,
  opts: { readonly count?: CountCamGuard; readonly policyContext?: () => RepoPolicyContext } = {},
): CamGuardAnchorVerification {
  const shared = opts.policyContext
  if (shared !== undefined) return verifyAnchorWith(repoRoot, input, opts.count, () => shared())
  const owned: PolicySyntaxPhase[] = []
  try {
    return verifyAnchorWith(repoRoot, input, opts.count, realRoot => {
      const phase = openPolicySyntaxPhase(realRoot, policySyntaxDeadlineAtMs())
      owned.push(phase)
      return repoPolicyContextOf(realRoot, phase.source)
    })
  } finally {
    for (const phase of owned) phase.close()
  }
}

function verifyAnchorWith(
  repoRoot: string,
  input: CamGuardAnchorInput,
  count: CountCamGuard | undefined,
  policyOf: (realRoot: string) => RepoPolicyContext,
): CamGuardAnchorVerification {
  const m = ANCHOR_RE.exec(input.anchor.trim()),
    opKey = input.operationKey.trim()
  if (!m || !opKey) return fail('invalid_anchor')
  const relRaw = m[1]!.trim(),
    line = Number(m[2]!)
  if (!relRaw || !Number.isInteger(line) || line <= 0 || isAbsolute(relRaw))
    return fail('invalid_anchor')
  const inside = insideRoot
  let realRoot: string, realFile: string
  try {
    realRoot = realpathSync(resolve(repoRoot))
    const candidate = resolve(realRoot, relRaw)
    if (inside(realRoot, candidate) === null) return fail('outside_repo')
    if (!existsSync(candidate)) return fail('file_unreadable')
    realFile = realpathSync(candidate)
  } catch {
    return fail('file_unreadable')
  }
  const relPath = inside(realRoot, realFile)
  if (relPath === null) return fail('outside_repo')
  let source: string
  try {
    if (statSync(realFile).size > resolvePolicyModelScanBudget().walk.maxFileBytes)
      return fail('file_unreadable')
    source = readFileSync(realFile, 'utf8')
  } catch {
    return fail('file_unreadable')
  }
  if (line > source.split('\n').length) return fail('line_out_of_range')
  // The whole-repo policy context is extracted lazily, only once a named import or a polyglot anchor needs it.
  const policy = memo(() => policyOf(realRoot))
  let hits: readonly GuardHit[], symbol: string
  if (TS_EXTS.has(extname(relPath).toLowerCase())) {
    const sf = ts.createSourceFile(
      relPath,
      source,
      ts.ScriptTarget.Latest,
      true,
      relPath.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
    )
    const handler = findHandlerAt(sf, line)
    if (!handler) return fail('no_exported_handler')
    const found = findRoleGuardHits(sf, handler, tsGuardImporter(policy))
    if (found.hits.length === 0) {
      const reason = missReason(found.misses, line)
      if (reason === 'entity_binding_guard')
        countResourceGuards(relPath, source, handler.routeParams, policy, count)
      return fail(reason)
    }
    // A `target` guard binds the probed operation's own chain; a `sibling` guard is the kernel's router-bound C20 shape.
    if (
      (input.scope ?? 'target') === 'target' &&
      !handlerServesOperation(handler, relPath, opKey, policy)
    )
      return fail('operation_unbound')
    hits = found.hits
    symbol = handler.symbol
  } else {
    const php = isPhpSource(relPath)
    const ctx = policy()
    const anchor = { policy: ctx, relPath, source, line, operationKey: opKey }
    const structural = php ? phpStructuralAnchorHits(anchor) : null
    if (structural?.kind === 'rejected') return fail(structural.reason)
    const model = structural?.kind === 'hits' ? structural : polyglotGuardHits(anchor)
    // No model rule binds the anchor: the route statement's capability guards (`R.Use(F(pkg.Flag))`, `W(h, "perm")`)
    // or a Java in-body permission-check call, through the policy-model producer's exact structural checks.
    const fallback = model.kind === 'none' && model.reason === 'no_role_guard_ast'
    const at = { rel: relPath, lines: source.split('\n') }
    const flags = fallback
      ? goRouteCapabilityHits(
          ctx,
          at,
          line,
          // @syntactic-regex: Leading method token in an operation key.
          /^(\S+)\s/.exec(opKey)?.[1] ?? '',
        )
      : []
    const inBody = fallback && !flags.length ? javaPermissionCallHitsAt(ctx, at, line) : []
    const capability = flags.length > 0 ? flags : inBody
    const poly = capability.length > 0 ? { kind: 'hits' as const, hits: capability } : model
    if (poly.kind === 'none') return fail(poly.reason)
    // A PHP guard inside a request-parameter dispatch branch binds only the operation selecting that branch.
    const served = poly.hits.filter(h => !php || phpGuardLineServes(anchor, h.line))
    if (served.length === 0) return fail('operation_unbound')
    // An entity / ownership operand beside the role check (`owner == u or u.access_role == ADMIN`) admits any role.
    const srcLines = source.split('\n')
    const sound = served.filter(h => !roleConditionBypassable(relPath, srcLines, h.line))
    if (sound.length === 0) {
      countResourceGuards(relPath, source, new Set(), policy, count)
      return fail('entity_binding_guard')
    }
    // A `target` guard binds the probed operation's own handler (PHP binds through its dispatch branch above).
    const routed =
      php || (input.scope ?? 'target') !== 'target'
        ? sound
        : sound.filter(h =>
            flags.length > 0
              ? goRouteHintsAt(ctx, at, line).some(r => routeHintServes(r, opKey)) ||
                modelRoutesStatement(ctx, relPath, line, opKey)
              : 'route' in h && typeof h.route === 'string'
                ? routeHintServes(h.route, opKey)
                : polyglotHandlerServes(
                    ctx.model,
                    relPath,
                    { symbol: h.symbol, chained: 'chained' in h && h.chained === true },
                    opKey,
                  ),
          )
    if (routed.length === 0) return fail('operation_unbound')
    hits = routed
    symbol = routed[0]!.symbol
  }
  // The guard nearest the anchor line names the role (least privileged it admits, ascending index 0); a caller-named
  // role must be one some guard of the enclosing handler admits, bound to the nearest guard that admits it.
  const hint = input.requiredRole ? opaqueRole(input.requiredRole) : undefined
  const requiredRole = hint
    ? hits.some(h => h.roles.includes(hint))
      ? hint
      : undefined
    : ascending(nearest(hits, line).flatMap(h => h.roles))[0]
  if (!requiredRole) return fail('role_not_guarded')
  const best = nearest(
    hits.filter(h => h.roles.includes(requiredRole)),
    line,
  )[0]!
  const scope = input.scope ?? 'target'
  // The kernel binds a role only as a bounded identifier token (`requireAdmin` never names `admin`).
  const guardPattern = best.pattern
    .toLowerCase()
    .split(
      // @syntactic-regex: Bound role tokens to ASCII letters, digits, underscores, and hyphens.
      /[^a-z0-9_-]+/,
    )
    .includes(requiredRole)
    ? best.pattern
    : `${best.pattern} (${requiredRole})`
  count?.(CAM_GUARD_ANCHOR_HOST_VERIFIED)
  if (best.crossFile) count?.(CAM_GUARD_CROSS_FILE_POLICY_VERIFIED)
  const premise: VerifiedCamGuardPremise = {
    kind: 'whitebox_guard',
    hostVerified: attestHostVerifiedPremise('whitebox_guard'),
    operationKey: opKey,
    requiredRole,
    scope,
    file: relPath,
    line: best.line,
    symbol,
    guardPattern,
  }
  return {
    verified: true,
    file: relPath,
    line: best.line,
    symbol,
    requiredRole,
    guardPattern,
    scope,
    premise,
  }
}

/** Auto-resolved route guard of one operation (`ProveGuardAnchorResolution`, structurally). */
export type CamGuardAnchorResolution =
  | {
      readonly kind: 'resolved'
      readonly anchor: string
      readonly verdict: Extract<CamGuardAnchorVerification, { verified: true }>
    }
  | { readonly kind: 'unresolved'; readonly reason: string }

/**
 * Auto-resolve `operationKey`'s white-box route guard: the policy model's verified `whitebox_guard_premise` site
 * (`resolveVerifiedRolePremise`; on a miss, under the wire-observed OpenAPI declared key, then its `operationId`), then
 * the SAME `file:line` AST verification of the WIRE operation an explicit `--guard-anchor` gets, so only a guard whose
 * resolved body has a live deny exit binds. OpenAPI / SDL `schema_role_annotation` premises are advisory
 * targeting only: they are stripped BEFORE resolution, so a schema annotation can neither license a binding nor block one
 * (by out-ranking or shadowing the operation's own verified guard, or by vetoing its multiplexed sibling group).
 */
function resolveCamGuardAnchor(
  root: string,
  policyContext: () => RepoPolicyContext,
  operationKey: string,
  count: CountCamGuard,
  openApiFactOf: (operationKey: string) => PolicyRoleTableFact | null,
): CamGuardAnchorResolution {
  const model = policyContext().model
  const behavioral = {
    ...model,
    rolePremises: model.rolePremises.filter(p => p.kind !== 'schema_role_annotation'),
  }
  let hit = resolveVerifiedRolePremise(behavioral, operationKey)
  const fact = hit ? null : openApiFactOf(operationKey)
  if (fact) {
    hit =
      resolveVerifiedRolePremise(behavioral, fact.declaredOperationKey) ??
      resolveVerifiedRolePremise(behavioral, fact.operationId)
    if (hit) count(CAM_GUARD_OPENAPI_DISPATCH_RESOLVED)
  }
  if (!hit) return { kind: 'unresolved', reason: 'no_verified_route_guard' }
  if (hit.kind === 'sibling_handler_premise')
    return resolveAttestedSiblingGuard(root, policyContext, hit, operationKey, count)
  if (hit.kind !== 'whitebox_guard_premise')
    return { kind: 'unresolved', reason: `premise_kind_${hit.kind}` }
  const anchor = `${hit.file}:${hit.line}`
  const verdict = verifyCamGuardAnchor(
    root,
    { anchor, operationKey, scope: 'target' },
    { count, policyContext },
  )
  return verdict.verified
    ? { kind: 'resolved', anchor, verdict }
    : { kind: 'unresolved', reason: verdict.reason }
}

/**
 * The probed handler enforces no role guard but the policy model attests it against verified guarded siblings
 * (`sibling_handler_premise`): the resource group's guard is its policy, so the target binds the SAME-FILE sibling
 * guard of the same resource (or its attested router-file registration: `routerLinkedSiblingGuard`) that passes the
 * full AST verification (resolved deny-exit body requiring the attested role) as a `target` guard, the binding the policy projection gives an attested sibling group. The sibling guard may
 * itself resolve through a verified cross-file policy (same run-cached whole-repo model). A sibling in another file,
 * of another resource, or whose guard fails verification never binds (`sibling_guard_unverified`).
 * C62 M5: a READ target never takes a sibling's guard as `target` (`sibling_guard_read_relabel_banned`, the shared
 * `READ_OPERATION_KEY_RE`): a resource's write guard says nothing about who may read it. The REST attestation already
 * refuses read siblings upstream; this bans the relabel at the verifier boundary for every premise source.
 */
function resolveAttestedSiblingGuard(
  root: string,
  policyContext: () => RepoPolicyContext,
  hit: VerifiedRolePremise,
  operationKey: string,
  count: CountCamGuard,
): CamGuardAnchorResolution {
  if (READ_OPERATION_KEY_RE.test(operationKey))
    return { kind: 'unresolved', reason: 'sibling_guard_read_relabel_banned' }
  const model = policyContext().model
  for (const g of model.rolePremises) {
    if (g.kind !== 'whitebox_guard_premise' || g.resource !== hit.resource) continue
    if (g.file !== hit.file && !routerLinkedSiblingGuard(model, g, hit)) continue
    if (canonicalRoleOperationKey(g.operationHint) === hit.operationKey) continue
    const anchor = `${g.file}:${g.line}`
    // The sibling guard binds to the SIBLING's own operation (its registration chain); the attestation keys it here.
    const verdict = verifyCamGuardAnchor(
      root,
      {
        anchor,
        operationKey: canonicalRoleOperationKey(g.operationHint),
        scope: 'target',
        requiredRole: hit.requiredRole,
      },
      { count, policyContext },
    )
    if (verdict.verified)
      return {
        kind: 'resolved',
        anchor,
        verdict: { ...verdict, premise: { ...verdict.premise, operationKey } },
      }
  }
  return { kind: 'unresolved', reason: 'sibling_guard_unverified' }
}

/**
 * Advisory telemetry only (never a verdict input): an `entity_binding_guard` rejection's opaque per-resource role-guard
 * tuples (`cam-resource-guard-verifier.ts`), counted per deny-bound tuple over the run's shared module resolution.
 */
function countResourceGuards(
  relPath: string,
  source: string,
  routeParams: ReadonlySet<string>,
  policy: () => RepoPolicyContext,
  count: CountCamGuard | undefined,
): void {
  if (!count) return
  const tuples = extractResourceGuards({
    file: relPath,
    modules: {
      textOf: f => (f === relPath ? source : policy().linesOf(f)?.join('\n')),
      resolveModule: (from, spec) => policy().importGraph().resolveModule(from, spec),
    },
    routeParams,
    count,
  })
  for (const t of tuples) if (t.hasDenyExit) count(CAM_RESOURCE_GUARD_TUPLE_EXTRACTED)
}

/**
 * The prove host's guard-anchor port over the run's mounted repository (`ProveGuardAnchorPort`, structurally):
 * `mounted` host-verifies each `--guard-anchor` and auto-resolves an operation's route guard over ONE whole-repo
 * policy model extracted lazily once per port, i.e. per run (`CAM_GUARD_POLICY_MODEL_EXTRACTED` counts it); no
 * repository => `unavailable` (anchored rounds fail closed). Each `resolve` key is a host-recorded probe operation, so
 * the OpenAPI index (M6) is keyed by wire-observed operations only (memoized per key: bounded by the run's operations).
 * `list` (`cam-guard-anchor-listing.ts`) runs that same resolution keyed by the model's own premise operations instead
 * (zero-send advisory targeting; a settlement still resolves its wire operation): memo bounded by the premise budget.
 */
export function camGuardAnchorPortOf(
  repoDir: string | null,
  count: CountCamGuard,
):
  | {
      readonly kind: 'mounted'
      readonly verify: (input: {
        readonly anchor: string
        readonly operationKey: string
        readonly scope: 'target' | 'sibling'
      }) => CamGuardAnchorVerification
      readonly resolve: (input: { readonly operationKey: string }) => CamGuardAnchorResolution
      readonly list: () => readonly RbacGuardAnchorListing[]
    }
  | { readonly kind: 'unavailable'; readonly reason: string } {
  const root = repoDir?.trim() ?? ''
  if (!root) return { kind: 'unavailable', reason: 'no_source_repo' }
  // One syntax index per port (i.e. per run), bounded by the run wall-clock budget from the port's creation; each
  // synchronous verify / resolve call is one grammar phase whose worker retires when the call returns.
  const deadlineAtMs = policySyntaxDeadlineAtMs()
  let phase: PolicySyntaxPhase | undefined
  let policy: RepoPolicyContext | undefined
  const policyOf = (): RepoPolicyContext => {
    if (policy === undefined) {
      phase = openPolicySyntaxPhase(root, deadlineAtMs)
      policy = repoPolicyContextOf(root, phase.source)
      count(CAM_GUARD_POLICY_MODEL_EXTRACTED)
    }
    return policy
  }
  const openApiFacts = new Map<string, PolicyRoleTableFact | null>()
  const openApiFactOf = (operationKey: string): PolicyRoleTableFact | null => {
    const known = openApiFacts.get(operationKey)
    if (known !== undefined) return known
    const walk = resolvePolicyModelScanBudget().walk
    const index = indexWireObservedOpenApiOps(root, walk, new Set([operationKey]))
    if (index.truncated) count(CAM_GUARD_OPENAPI_SPEC_TRUNCATED)
    const fact = index.byWireKey.get(operationKey) ?? null
    openApiFacts.set(operationKey, fact)
    return fact
  }
  const inPhase = <T>(run: () => T): T => {
    try {
      return run()
    } finally {
      phase?.endPhase()
    }
  }
  return {
    kind: 'mounted',
    verify: input =>
      inPhase(() => verifyCamGuardAnchor(root, input, { count, policyContext: policyOf })),
    resolve: input =>
      inPhase(() =>
        resolveCamGuardAnchor(root, policyOf, input.operationKey, count, openApiFactOf),
      ),
    list: () =>
      inPhase(() =>
        listCamGuardAnchors(policyOf().model.rolePremises, k =>
          resolveCamGuardAnchor(root, policyOf, k, count, openApiFactOf),
        ),
      ),
  }
}
