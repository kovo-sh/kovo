/**
 * C32-E5 / C45-S05 / C50: host verifier for `file:line` role-guard anchors (`layer: discovery`): CAM blueprint anchors
 * and `kovo-run --prove --guard-anchor` (explicit and auto-resolved anchors take the SAME path). Roles are OPAQUE
 * constants (`cam-guard-role-operands.ts`); the canonical ASCENDING kernel-parity rank only orders the admitted set.
 *
 *   - TS / JS: the TypeScript AST of the exported handler, router registration (`router.post(path, ...mw, fn)`) or
 *     tRPC router procedure (`x: adminProcedure.mutation(...)`) enclosing the anchor line. A guard is an `if` whose
 *     branch DOMINATES a live deny exit and compares a principal value against role constants, or a decorator /
 *     statement-position call / router middleware / procedure-builder root that RESOLVES to a body holding such a check
 *     (role arguments bind to that body's parameters): a same-file definition, or an import binding (named, default,
 *     CommonJS `require`, namespace member) the shared `import-graph.ts` binder walks to an in-repo source file the
 *     TypeScript module resolver maps (`tsGuardImporter`, depth-bounded, cycle-safe). A guard's name never confers a role:
 *     unresolvable (external / missing) imports, comments, string literals, dead `if (false)` branches,
 *     non-dominating exits, authentication-only checks, per-owner / request entity-ID bindings (`doc.ownerId === user.id`, lookups keyed by `req.params.id`) and
 *     resolved bodies with no live deny exit never count.
 *   - Python / Ruby / Go / Java / PHP: the shared polyglot policy extractor's structural guards (decorators /
 *     `Depends`, `before_action`, middleware, `@PreAuthorize`) bound to the anchor by their enclosing handler, read from
 *     the run-cached WHOLE-REPO policy model so a cross-file policy (Pundit `WebhookPolicy#create?`, a DRF permission
 *     class, a Go middleware) resolves through exact, structurally verified linkage (`cam-guard-polyglot-linkage.ts`).
 */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { dirname, extname, isAbsolute, join, relative, resolve } from 'node:path'
import ts from 'typescript'
import { rankRole } from '../../core/auth/persona-rank.ts'
import { linkedBinding, linkedExport, type ModuleLinker } from '../route-ir/import-graph.ts'
import { resolvePolicyModelScanBudget } from '../../run-safety-budgets.ts'
import {
  polyglotGuardHits,
  repoPolicyContextOf,
  type RepoPolicyContext,
} from './cam-guard-polyglot-linkage.ts'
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
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'
import { resolveVerifiedRolePremise, type VerifiedRolePremise } from './sibling-role-attestation.ts'

export const CAM_GUARD_ANCHOR_HOST_VERIFIED = 'rbac.cam_guard_anchor.host_verified'
/** A verified anchor whose role is attested by a linked policy definition in another file (C49 Move 3). */
export const CAM_GUARD_CROSS_FILE_POLICY_VERIFIED =
  'rbac.cam_guard_anchor.cross_file_policy_verified'
/** The port's whole-repo policy context (model + source index) was extracted (once per port, i.e. per run). */
export const CAM_GUARD_POLICY_MODEL_EXTRACTED = 'rbac.cam_guard_anchor.policy_model_extracted'
export type CamGuardAnchorCounter =
  | typeof CAM_GUARD_ANCHOR_HOST_VERIFIED
  | typeof CAM_GUARD_CROSS_FILE_POLICY_VERIFIED
  | typeof CAM_GUARD_POLICY_MODEL_EXTRACTED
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
/** Least privileged admitted role first: kernel-parity declared rank (undeclared `-1` never dropped), then lexical. */
const ascending = (roles: readonly string[]): string[] =>
  uniq(roles).sort((a, b) => rankRole(a) - rankRole(b) || a.localeCompare(b))

interface Handler {
  readonly symbol: string
  readonly node: ts.Node
  readonly decs: readonly ts.Decorator[]
  /** Router middleware arguments and tRPC procedure-builder roots guarding the handler. */
  readonly gates: readonly ts.Expression[]
  /** Route-template parameter names of a router registration (`/x/:id` -> `id`): request entity-ID selectors. */
  readonly routeParams: ReadonlySet<string>
  readonly span: number
}

/** Root identifier of a builder chain (`adminProcedure.input(x).mutation(fn)` -> `adminProcedure`). */
function chainRoot(e: ts.Expression): ts.Identifier | null {
  let cur: ts.Expression = e
  for (;;) {
    if (ts.isCallExpression(cur)) cur = cur.expression
    else if (ts.isPropertyAccessExpression(cur)) cur = cur.expression
    else return ts.isIdentifier(cur) ? cur : null
  }
}

function findHandlerAt(sf: ts.SourceFile, targetLine: number): Handler | null {
  const reExp = new Set<string>()
  for (const st of sf.statements) {
    if (ts.isExportDeclaration(st) && st.exportClause && ts.isNamedExports(st.exportClause))
      for (const el of st.exportClause.elements) reExp.add((el.propertyName ?? el.name).text)
    else if (ts.isExportAssignment(st) && ts.isIdentifier(st.expression))
      reExp.add(st.expression.text)
  }
  const hasExp = (n: ts.Node) =>
    (ts.canHaveModifiers(n) ? ts.getModifiers(n) : undefined)?.some(
      m => m.kind === ts.SyntaxKind.ExportKeyword,
    ) ?? false
  const out: Handler[] = []
  const add = (
    symbol: string,
    node: ts.Node,
    decs: readonly ts.Decorator[],
    gates: readonly ts.Expression[] = [],
    routeParams: ReadonlySet<string> = new Set(),
  ) => {
    const start = Math.min(
      lineOf(sf, node.getStart(sf)),
      ...decs.map(d => lineOf(sf, d.getStart(sf))),
    )
    const end = lineOf(sf, node.getEnd())
    if (targetLine >= start && targetLine <= end)
      out.push({ symbol, node, decs, gates, routeParams, span: end - start })
  }
  const addRouterProcedures = (owner: string, init: ts.CallExpression) => {
    for (const arg of init.arguments)
      if (ts.isObjectLiteralExpression(arg))
        for (const p of arg.properties)
          if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name)) {
            const root = chainRoot(p.initializer)
            add(`${owner}.${p.name.text}`, p, [], root ? [root] : [])
          }
  }
  for (const st of sf.statements) {
    if (
      ts.isFunctionDeclaration(st) &&
      st.name &&
      st.body &&
      (hasExp(st) || reExp.has(st.name.text))
    )
      add(st.name.text, st, [])
    else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (
          ts.isIdentifier(d.name) &&
          d.initializer &&
          (hasExp(st) || reExp.has(d.name.text)) &&
          (ts.isFunctionLike(d.initializer) || ts.isCallExpression(d.initializer))
        ) {
          add(d.name.text, st, [])
          if (ts.isCallExpression(d.initializer)) addRouterProcedures(d.name.text, d.initializer)
        }
    } else if (ts.isClassDeclaration(st) && st.name && (hasExp(st) || reExp.has(st.name.text))) {
      const cDecs = ts.canHaveDecorators(st) ? [...(ts.getDecorators(st) ?? [])] : []
      for (const m of st.members)
        if (ts.isMethodDeclaration(m) && m.body && ts.isIdentifier(m.name))
          add(`${st.name.text}.${m.name.text}`, m, [
            ...cDecs,
            ...(ts.canHaveDecorators(m) ? (ts.getDecorators(m) ?? []) : []),
          ])
    } else if (ts.isExpressionStatement(st) && ts.isCallExpression(st.expression)) {
      // Router registration: `router.post('/path', ...middleware, handler)` (the handler is the last arg: an inline
      // function or a named handler; a named handler's own body is not scanned here, only the middleware gates).
      const call = st.expression,
        args = call.arguments,
        last = args[args.length - 1]
      if (!ts.isPropertyAccessExpression(call.expression) || args.length < 2) continue
      if (!last || !(ts.isFunctionLike(last) || ts.isIdentifier(last))) continue
      const routeArg = args[0]
      const route = routeArg && ts.isStringLiteralLike(routeArg) ? ` ${routeArg.text}` : ''
      const routeParams = new Set([...route.matchAll(/:(\w+)/g)].map(x => x[1]!))
      add(
        `${call.expression.getText(sf)}${route}`,
        call,
        [],
        args.slice(route ? 1 : 0, -1),
        routeParams,
      )
    }
  }
  return out.sort((a, b) => a.span - b.span)[0] ?? null
}

/** Repo-relative path of `p` inside `root`, else null (outside, or the root itself). */
const insideRoot = (root: string, p: string): string | null => {
  const rel = relative(root, p).replace(/\\/g, '/')
  return !rel || rel.startsWith('..') || isAbsolute(rel) ? null : rel
}
const DECLARATION_FILE_RE = /\.d\.[cm]?ts$/i
/** Resolution overrides: extensionless / `.js`-mapped specifiers and `paths` aliases resolve like the bundler does. */
const MODULE_RESOLUTION_OPTIONS: ts.CompilerOptions = {
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  module: ts.ModuleKind.ESNext,
  allowJs: true,
  noEmit: true,
}

/** {@link GuardImportResolver} over the mounted repo plus the number of cross-file guards it has resolved. */
interface TsGuardImporter extends GuardImportResolver {
  readonly resolutions: () => number
}

/**
 * Cross-file TS guard resolution (C52 E9): the TypeScript compiler's own module resolution (`ts.resolveModuleName`, the
 * nearest in-repo `tsconfig.json` `paths` / `baseUrl` honored) maps a specifier to an in-repo source file, which is
 * parsed once per verification and analyzed in its own module scope; the binding itself (import table, barrel
 * re-exports, star exports) follows the shared `import-graph.ts` binder the policy model's callee guards use. External
 * packages, declaration files, files outside the repo or past the policy walk's per-file byte budget resolve nothing
 * (fail closed: no role), and a barrel walk that cycles (`a -> b -> a`) or exceeds its depth bound resolves nothing.
 */
// Residual Heuristic (Debt): sunset after 2 consecutive warm-farm waves of 100% wire-witness RBAC settlement
function tsGuardImporter(realRoot: string, maxFileBytes: number): TsGuardImporter {
  const analyzers = new Map<string, RoleAnalyzer | null>(),
    configs = new Map<string, ts.CompilerOptions>()
  let resolutions = 0
  const parseHost: ts.ParseConfigHost = {
    useCaseSensitiveFileNames: ts.sys.useCaseSensitiveFileNames,
    readDirectory: () => [],
    fileExists: f => ts.sys.fileExists(f),
    readFile: f => ts.sys.readFile(f),
  }
  /** Nearest `tsconfig.json` from `dir` up to the repo root (never above it), with resolution overrides. */
  const optionsFor = (dir: string): ts.CompilerOptions => {
    for (let d = dir; d === realRoot || insideRoot(realRoot, d) !== null; d = dirname(d)) {
      const cfg = join(d, 'tsconfig.json')
      if (!existsSync(cfg)) continue
      let opts = configs.get(cfg)
      if (!opts) {
        const read = ts.readConfigFile(cfg, f => ts.sys.readFile(f))
        const parsed = read.error ? null : ts.parseJsonConfigFileContent(read.config, parseHost, d)
        opts = { ...(parsed?.options ?? {}), ...MODULE_RESOLUTION_OPTIONS }
        configs.set(cfg, opts)
      }
      return opts
    }
    return MODULE_RESOLUTION_OPTIONS
  }
  const moduleFile = (fromRel: string, spec: string): string | null => {
    const fromAbs = join(realRoot, fromRel)
    const hit = ts.resolveModuleName(spec, fromAbs, optionsFor(dirname(fromAbs)), ts.sys)
    const r = hit.resolvedModule
    if (!r || r.isExternalLibraryImport || DECLARATION_FILE_RE.test(r.resolvedFileName)) return null
    try {
      const rel = insideRoot(realRoot, realpathSync(r.resolvedFileName))
      return rel && TS_EXTS.has(extname(rel).toLowerCase()) ? rel : null
    } catch {
      return null
    }
  }
  const analyzerOf = (rel: string): RoleAnalyzer | null => {
    if (analyzers.has(rel)) return analyzers.get(rel) ?? null
    let a: RoleAnalyzer | null = null
    try {
      const abs = join(realRoot, rel)
      if (statSync(abs).size <= maxFileBytes) {
        const kind = rel.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
        const sf = ts.createSourceFile(
          rel,
          readFileSync(abs, 'utf8'),
          ts.ScriptTarget.Latest,
          true,
          kind,
        )
        a = roleAnalyzer(sf, new Set(), importer)
      }
    } catch {
      a = null // unreadable between resolution and read: the import confers nothing
    }
    analyzers.set(rel, a)
    return a
  }
  // The shared `import-graph.ts` binder (one link table + barrel walk, depth-bounded and cycle-safe) over lazily parsed
  // in-repo files; only module resolution is host-specific (the TS compiler's own, tsconfig-aware).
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
  const hits: GuardHit[] = []
  let sawVacuous = false,
    sawEntity = false
  const ra = roleAnalyzer(sf, h.routeParams, importer)
  /** Records the roles `compute` yields at `node`; `crossFile` when an imported guard definition was resolved for them. */
  const push = (node: ts.Node, compute: () => readonly string[]) => {
    const before = importer.resolutions()
    const roles = compute()
    if (roles.length > 0)
      hits.push({
        roles: ascending(roles),
        line: lineOf(sf, node.getStart(sf)),
        pattern: node.getText(sf).replace(/\s+/g, ' ').trim().slice(0, 120),
        crossFile: importer.resolutions() > before,
      })
  }
  /** Roles one branch requirement contributes: an entity-bypassable or role-denying branch contributes none. */
  const rolesOf = (req: Requirement | null): readonly string[] => {
    if (!req) return []
    if (req.entity) sawEntity = true
    else if (req.deniesRole && req.roles.length === 0) sawVacuous = true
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
      sawVacuous = true
      return []
    }
    // Arguments bind in the CALLER's module scope (`at`); the body reads in the definition's own (`guard.home`).
    const sc = at.scopeOf(guard, args, caller),
      home = guard.home
    const out: string[] = []
    const walk = (n: ts.Node): void => {
      if (ts.isIfStatement(n) && isFalsy(n.expression))
        return n.elseStatement ? walk(n.elseStatement) : undefined
      if (ts.isIfStatement(n)) out.push(...rolesOf(home.branchRequirement(n, sc)))
      else if (ts.isCallExpression(n) && isStatementCall(n)) {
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
  const visit = (n: ts.Node): void => {
    if (ts.isIfStatement(n)) {
      if (isFalsy(n.expression)) {
        sawVacuous = true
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
  return { hits, sawVacuous, sawEntity }
}

/**
 * Host-verify one `file:line` role-guard anchor in the mounted repository. A polyglot anchor reads `policyContext` (the
 * run's lazily cached whole-repo policy context; a one-off caller without a run cache extracts the whole repo once).
 */
export function verifyCamGuardAnchor(
  repoRoot: string,
  input: CamGuardAnchorInput,
  opts: { readonly count?: CountCamGuard; readonly policyContext?: () => RepoPolicyContext } = {},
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
    const maxFileBytes = resolvePolicyModelScanBudget().walk.maxFileBytes
    const found = findRoleGuardHits(sf, handler, tsGuardImporter(realRoot, maxFileBytes))
    if (found.hits.length === 0)
      return fail(
        found.sawVacuous
          ? 'vacuous_guard'
          : found.sawEntity
            ? 'entity_binding_guard'
            : 'no_role_guard_ast',
      )
    hits = found.hits
    symbol = handler.symbol
  } else {
    const policy = opts.policyContext?.() ?? repoPolicyContextOf(realRoot)
    const poly = polyglotGuardHits({ policy, relPath, source, line, operationKey: opKey })
    if (poly.kind === 'none') return fail(poly.reason)
    hits = poly.hits
    symbol = poly.hits[0]!.symbol
  }
  // Least privileged opaque role every guard path admits (ascending: index 0), unless the caller names a guarded one.
  const allRoles = ascending(hits.flatMap(h => h.roles))
  const hint = input.requiredRole ? opaqueRole(input.requiredRole) : undefined
  const requiredRole = hint ? (allRoles.includes(hint) ? hint : undefined) : allRoles[0]
  if (!requiredRole) return fail('role_not_guarded')
  const best =
    hits.find(h => h.roles.includes(requiredRole) && Math.abs(h.line - line) <= 3) ??
    hits.find(h => h.roles.includes(requiredRole)) ??
    hits[0]!
  const scope = input.scope ?? 'target'
  // The kernel binds a role only as a bounded identifier token (`requireAdmin` never names `admin`).
  const guardPattern = best.pattern
    .toLowerCase()
    .split(/[^a-z0-9_-]+/)
    .includes(requiredRole)
    ? best.pattern
    : `${best.pattern} (${requiredRole})`
  opts.count?.(CAM_GUARD_ANCHOR_HOST_VERIFIED)
  if (best.crossFile) opts.count?.(CAM_GUARD_CROSS_FILE_POLICY_VERIFIED)
  const premise: VerifiedCamGuardPremise = {
    kind: 'whitebox_guard',
    hostVerified: true,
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
 * (`resolveVerifiedRolePremise`), then the SAME `file:line` AST verification an explicit `--guard-anchor` gets, so only
 * a guard whose resolved body has a live deny exit binds. OpenAPI / SDL `schema_role_annotation` premises are advisory
 * targeting only: they are stripped BEFORE resolution, so a schema annotation can neither license a binding nor block one
 * (by out-ranking or shadowing the operation's own verified guard, or by vetoing its multiplexed sibling group).
 */
function resolveCamGuardAnchor(
  root: string,
  policyContext: () => RepoPolicyContext,
  operationKey: string,
  count: CountCamGuard,
): CamGuardAnchorResolution {
  const model = policyContext().model
  const behavioral = model.rolePremises.filter(p => p.kind !== 'schema_role_annotation')
  const hit = resolveVerifiedRolePremise({ ...model, rolePremises: behavioral }, operationKey)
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
 * guard of the same resource that passes the full AST verification (resolved deny-exit body requiring the attested
 * role) as a `target` guard, the binding the policy projection gives an attested sibling group. The sibling guard may
 * itself resolve through a verified cross-file policy (same run-cached whole-repo model). A sibling in another file,
 * of another resource, or whose guard fails verification never binds (`sibling_guard_unverified`).
 */
function resolveAttestedSiblingGuard(
  root: string,
  policyContext: () => RepoPolicyContext,
  hit: VerifiedRolePremise,
  operationKey: string,
  count: CountCamGuard,
): CamGuardAnchorResolution {
  for (const g of policyContext().model.rolePremises) {
    if (g.kind !== 'whitebox_guard_premise' || g.resource !== hit.resource || g.file !== hit.file)
      continue
    if (canonicalRoleOperationKey(g.operationHint) === hit.operationKey) continue
    const anchor = `${g.file}:${g.line}`
    const verdict = verifyCamGuardAnchor(
      root,
      { anchor, operationKey, scope: 'target', requiredRole: hit.requiredRole },
      { count, policyContext },
    )
    if (verdict.verified) return { kind: 'resolved', anchor, verdict }
  }
  return { kind: 'unresolved', reason: 'sibling_guard_unverified' }
}

/**
 * The prove host's guard-anchor port over the run's mounted repository (`ProveGuardAnchorPort`, structurally):
 * `mounted` host-verifies each `--guard-anchor` and auto-resolves an operation's route guard over ONE whole-repo
 * policy model extracted lazily once per port, i.e. per run (`CAM_GUARD_POLICY_MODEL_EXTRACTED` counts it); no
 * repository => `unavailable` (anchored rounds fail closed).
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
    }
  | { readonly kind: 'unavailable'; readonly reason: string } {
  const root = repoDir?.trim() ?? ''
  if (!root) return { kind: 'unavailable', reason: 'no_source_repo' }
  let policy: RepoPolicyContext | undefined
  const policyOf = (): RepoPolicyContext => {
    if (policy === undefined) {
      policy = repoPolicyContextOf(root)
      count(CAM_GUARD_POLICY_MODEL_EXTRACTED)
    }
    return policy
  }
  return {
    kind: 'mounted',
    verify: input => verifyCamGuardAnchor(root, input, { count, policyContext: policyOf }),
    resolve: input => resolveCamGuardAnchor(root, policyOf, input.operationKey, count),
  }
}
