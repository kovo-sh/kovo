/**
 * C32-E5 / C45-S05: host verifier for `file:line` role-guard anchors (`layer: discovery`): CAM blueprint anchors and
 * `kovo-run --prove --guard-anchor`. Role order is the canonical ASCENDING kernel-parity rank (`core/auth/persona-rank`).
 *
 *   - TS / JS: the TypeScript AST of the exported handler, router registration (`router.post(path, ...mw, fn)`) or
 *     tRPC router procedure (`x: adminProcedure.mutation(...)`) enclosing the anchor line. A guard is a decorator role
 *     argument, an `if` role check whose branch has a live deny exit, or a statement-position call / router middleware
 *     / procedure-builder root that RESOLVES to a same-file body whose own role check has a live deny exit (role
 *     arguments bind to that body's parameters). A guard's name never confers a role: unresolved (imported) guards,
 *     comments, string literals, dead `if (false)` branches, authentication-only checks, resource-binding predicates
 *     (`isOwner(user, doc)`) and resolved bodies with no live deny exit never count.
 *   - Python / Ruby / Go / Java / PHP: the shared polyglot policy extractor's structural guards (decorators /
 *     `Depends`, `before_action`, middleware, `@PreAuthorize`) bound to the anchor by their enclosing handler.
 */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { extname, isAbsolute, relative, resolve } from 'node:path'
import ts from 'typescript'
import { isPrivilegedRole, rankRole } from '../../core/auth/persona-rank.ts'
import { resolvePolicyModelScanBudget } from '../../run-safety-budgets.ts'
import { extractPolicyModel, type PolicyModel } from './policy-model-extractor.ts'
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'
import { resolveVerifiedRolePremise, type VerifiedRolePremise } from './sibling-role-attestation.ts'

export const CAM_GUARD_ANCHOR_HOST_VERIFIED = 'rbac.cam_guard_anchor.host_verified'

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
  | 'role_not_privileged'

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
const ALIAS: Readonly<Record<string, string>> = {
  superuser: 'superadmin',
  administrator: 'admin',
  sysadmin: 'superadmin',
}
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
const fail = (reason: CamGuardAnchorRejectReason): CamGuardAnchorVerification => ({
  verified: false,
  reason,
})
const lineOf = (sf: ts.SourceFile, pos: number): number =>
  sf.getLineAndCharacterOfPosition(pos).line + 1
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
/** Ascending canonical rank order (least privileged first). */
const ascending = (roles: readonly string[]): string[] =>
  uniq(roles).sort((a, b) => rankRole(a) - rankRole(b) || a.localeCompare(b))

/** A canonical ranked role named by one source token (`'ADMIN'`, `Role.OWNER`, `ROLE_ADMIN`), else undefined. */
function normRole(raw: string): string | undefined {
  let t = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
  if (t.startsWith('role') && t.length > 4) t = t.slice(4)
  t = ALIAS[t] ?? t
  return rankRole(t) >= 0 ? t : undefined
}

/** Whole identifier words (`requireOrgAdmin` -> require, org, admin; `is_superuser` -> is, superuser). */
const identWords = (name: string): string[] =>
  name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)

/** Ranked roles named by identifiers / string literals inside one expression (AST tokens, never raw text). */
function rolesFromExpr(expr: ts.Node): string[] {
  const out: string[] = []
  const walk = (n: ts.Node): void => {
    const raw = ts.isStringLiteralLike(n)
      ? n.text
      : ts.isPropertyAccessExpression(n)
        ? n.name.text
        : ts.isIdentifier(n)
          ? n.text
          : null
    if (raw === null) return ts.forEachChild(n, walk)
    const r = normRole(raw)
    if (r) out.push(r)
    // `['admin', 'owner'].includes(x)`: a non-role member name still has a receiver that may list roles.
    else if (ts.isPropertyAccessExpression(n)) walk(n.expression)
  }
  walk(expr)
  return ascending(out)
}

/** True when an expression reads a role attribute (`user.role`, `session.roles`, `ctx.user.role`) structurally. */
function readsRoleAttribute(expr: ts.Node): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found) return
    const name = ts.isPropertyAccessExpression(n) ? n.name.text : ts.isIdentifier(n) ? n.text : null
    if (name !== null && identWords(name).some(w => w === 'role' || w === 'roles')) found = true
    ts.forEachChild(n, walk)
  }
  walk(expr)
  return found
}

const calleeName = (call: ts.CallExpression): string =>
  ts.isPropertyAccessExpression(call.expression)
    ? call.expression.name.text
    : ts.isIdentifier(call.expression)
      ? call.expression.text
      : ''

function hasLiveDenyExit(node: ts.Node): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return
    if (
      ts.isThrowStatement(n) ||
      (ts.isReturnStatement(n) && n.expression?.kind !== ts.SyntaxKind.TrueKeyword)
    ) {
      found = true
      return
    }
    if (ts.isCallExpression(n)) {
      const c = calleeName(n),
        a0 = n.arguments[0]
      if (
        c === 'redirect' ||
        (c === 'status' &&
          a0 &&
          ts.isNumericLiteral(a0) &&
          (a0.text === '401' || a0.text === '403'))
      ) {
        found = true
        return
      }
    }
    ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}

const unparen = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? unparen(e.expression) : e

/**
 * True when a condition is a NEGATIVE check (`!pred(u)`, `role !== x`, `rank(role) < k`), so an exit in its branch
 * denies the unentitled caller; a positive branch (`if (isAdmin(u)) return data`) grants and is never a guard.
 */
function isNegativeCheck(cond: ts.Expression): boolean {
  const e = unparen(cond)
  if (ts.isPrefixUnaryExpression(e)) return e.operator === ts.SyntaxKind.ExclamationToken
  if (!ts.isBinaryExpression(e)) return false
  const op = e.operatorToken.kind
  if (op === ts.SyntaxKind.BarBarToken) return isNegativeCheck(e.left) && isNegativeCheck(e.right)
  if (op === ts.SyntaxKind.AmpersandAmpersandToken)
    return isNegativeCheck(e.left) || isNegativeCheck(e.right)
  return (
    op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
    op === ts.SyntaxKind.ExclamationEqualsToken ||
    op === ts.SyntaxKind.LessThanToken
  )
}

const isFalsy = (e: ts.Expression): boolean =>
  e.kind === ts.SyntaxKind.FalseKeyword ||
  e.kind === ts.SyntaxKind.NullKeyword ||
  (ts.isNumericLiteral(e) && e.text === '0') ||
  (ts.isIdentifier(e) && e.text === 'undefined')

interface Handler {
  readonly symbol: string
  readonly node: ts.Node
  readonly decs: readonly ts.Decorator[]
  /** Router middleware arguments and tRPC procedure-builder roots guarding the handler. */
  readonly gates: readonly ts.Expression[]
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
  ) => {
    const start = Math.min(
      lineOf(sf, node.getStart(sf)),
      ...decs.map(d => lineOf(sf, d.getStart(sf))),
    )
    const end = lineOf(sf, node.getEnd())
    if (targetLine >= start && targetLine <= end)
      out.push({ symbol, node, decs, gates, span: end - start })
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
      add(`${call.expression.getText(sf)}${route}`, call, [], args.slice(route ? 1 : 0, -1))
    }
  }
  return out.sort((a, b) => a.span - b.span)[0] ?? null
}

/** A same-file guard definition: positional parameter names (`rest` for `...xs`) and the node its checks live in. */
interface LocalGuard {
  readonly params: readonly { readonly name: string; readonly rest: boolean }[]
  readonly node: ts.Node
}

const paramsOf = (fn: ts.SignatureDeclaration): LocalGuard['params'] =>
  fn.parameters.map(p => ({
    name: ts.isIdentifier(p.name) ? p.name.text : '',
    rest: p.dotDotDotToken !== undefined,
  }))

/**
 * Same-file guard definitions by name: function declarations, `const x = (...) => { ... }`, and builder chains
 * (`const adminProcedure = t.procedure.use(({ ctx, next }) => { ... })`) whose nested callbacks hold the checks.
 */
function localGuards(sf: ts.SourceFile): ReadonlyMap<string, LocalGuard> {
  const out = new Map<string, LocalGuard>()
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name && st.body)
      out.set(st.name.text, { params: paramsOf(st), node: st.body })
    else if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations) {
        if (!ts.isIdentifier(d.name) || !d.initializer) continue
        const init = d.initializer
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
          out.set(d.name.text, { params: paramsOf(init), node: init.body })
        else if (ts.isCallExpression(init)) out.set(d.name.text, { params: [], node: init })
      }
  }
  return out
}

/** A call in statement position (`requireAdmin(u)`, `await assertRole(u, 'admin')`): it asserts, never branches. */
function isStatementCall(n: ts.CallExpression): boolean {
  let p: ts.Node = n.parent
  while (ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p)) p = p.parent
  return ts.isExpressionStatement(p)
}

/** True when any live deny exit exists anywhere in a guard definition (nested middleware callbacks included). */
function hasAnyDenyExit(node: ts.Node): boolean {
  if (hasLiveDenyExit(node)) return true
  let found = false
  const walk = (n: ts.Node): void => {
    if (found) return
    if (ts.isFunctionLike(n) && (n as ts.FunctionLikeDeclarationBase).body)
      found = hasLiveDenyExit((n as ts.FunctionLikeDeclarationBase).body!)
    ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}

/**
 * Roles a guard expression binds through the guard's parameters: each parameter identifier in `expr` (never a
 * property name) contributes the roles of the call argument at its position (`requireRole('admin')` +
 * `if (req.user.role !== role)`).
 */
function paramBoundRoles(
  expr: ts.Node,
  guard: LocalGuard,
  args: readonly ts.Expression[],
): string[] {
  const out: string[] = []
  const walk = (n: ts.Node): void => {
    if (ts.isPropertyAccessExpression(n)) return walk(n.expression)
    if (ts.isIdentifier(n)) {
      const i = guard.params.findIndex(p => p.name === n.text)
      const p = guard.params[i]
      if (p) out.push(...(p.rest ? args.slice(i) : args.slice(i, i + 1)).flatMap(rolesFromExpr))
      return
    }
    ts.forEachChild(n, walk)
  }
  walk(expr)
  return out
}

function findRoleGuardHits(sf: ts.SourceFile, h: Handler) {
  const hits: GuardHit[] = []
  let sawVacuous = false
  const local = localGuards(sf)
  const push = (roles: readonly string[], node: ts.Node) => {
    const priv = roles.filter(isPrivilegedRole)
    if (priv.length > 0)
      hits.push({
        roles: priv,
        line: lineOf(sf, node.getStart(sf)),
        pattern: node.getText(sf).replace(/\s+/g, ' ').trim().slice(0, 120),
      })
  }
  /** Same-file guard a plain identifier names (a member callee `auth.x(...)` never resolves to a local `x`). */
  const resolve = (callee: ts.Expression): LocalGuard | undefined =>
    ts.isIdentifier(callee) ? local.get(callee.text) : undefined
  /**
   * Roles a resolved guard definition requires: every negative role check (`role !== x`, `!roles.includes(r)`)
   * whose branch has a live deny exit, plus nested resolved guard calls. `inProgress` breaks recursion cycles.
   */
  const definitionRoles = (
    guard: LocalGuard,
    args: readonly ts.Expression[],
    inProgress: ReadonlySet<LocalGuard>,
  ): string[] => {
    if (!hasAnyDenyExit(guard.node)) {
      sawVacuous = true
      return []
    }
    const next = new Set(inProgress).add(guard)
    const out: string[] = []
    const walk = (n: ts.Node): void => {
      if (ts.isIfStatement(n)) {
        if (isFalsy(n.expression)) return n.elseStatement ? walk(n.elseStatement) : undefined
        const cond = n.expression
        if (hasLiveDenyExit(n.thenStatement) && isNegativeCheck(cond) && readsRoleAttribute(cond))
          out.push(...rolesFromExpr(cond), ...paramBoundRoles(cond, guard, args))
      } else if (ts.isCallExpression(n) && isStatementCall(n)) {
        const inner = resolve(n.expression)
        if (inner && !next.has(inner)) out.push(...definitionRoles(inner, n.arguments, next))
      }
      ts.forEachChild(n, walk)
    }
    walk(guard.node)
    return ascending(out)
  }
  /** Roles a guard call asserts: only through its resolved same-file definition (a name confers nothing). */
  const callRoles = (n: ts.CallExpression): string[] => {
    const guard = resolve(n.expression)
    return guard ? definitionRoles(guard, n.arguments, new Set()) : []
  }
  /**
   * Roles a predicate in a denying condition tests (`if (!hasRole(u, 'admin')) throw`): the resolved same-file
   * predicate's returned role-attribute comparison, with role arguments bound to its parameters.
   */
  const predicateRoles = (n: ts.CallExpression): string[] => {
    const guard = resolve(n.expression)
    if (!guard) return []
    const out: string[] = []
    const take = (e: ts.Expression): void => {
      // Only a POSITIVE test (`u.role === r`) names the role the caller's negation requires.
      if (readsRoleAttribute(e) && !isNegativeCheck(e))
        out.push(...rolesFromExpr(e), ...paramBoundRoles(e, guard, n.arguments))
    }
    if (ts.isBlock(guard.node)) {
      const walk = (x: ts.Node): void => {
        if (ts.isFunctionLike(x)) return
        if (ts.isReturnStatement(x) && x.expression) take(x.expression)
        ts.forEachChild(x, walk)
      }
      walk(guard.node)
    } else if (guard.params.length > 0 && ts.isExpression(guard.node)) take(guard.node)
    return ascending(out)
  }
  for (const dec of h.decs)
    if (ts.isCallExpression(dec.expression))
      push(dec.expression.arguments.flatMap(rolesFromExpr), dec)
  for (const g of h.gates) {
    if (ts.isIdentifier(g)) {
      const guard = resolve(g)
      if (guard) push(definitionRoles(guard, [], new Set()), g)
    } else if (ts.isCallExpression(g)) push(callRoles(g), g)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isIfStatement(n)) {
      if (isFalsy(n.expression)) {
        sawVacuous = true
        if (n.elseStatement) visit(n.elseStatement)
        return
      }
      if (hasLiveDenyExit(n.thenStatement)) {
        const cond = n.expression
        const eq =
          ts.isBinaryExpression(cond) &&
          (cond.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
            cond.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken)
        const testedRoles: string[] = []
        const scan = (x: ts.Node): void => {
          if (ts.isCallExpression(x)) testedRoles.push(...predicateRoles(x))
          ts.forEachChild(x, scan)
        }
        scan(cond)
        if (readsRoleAttribute(cond) && eq) {
          // `if (user.role === 'admin') throw` DENIES the named role: never a requirement on the caller.
          sawVacuous = true
        } else if (isNegativeCheck(cond)) {
          const attr = readsRoleAttribute(cond) ? rolesFromExpr(cond) : []
          push(ascending([...attr, ...testedRoles]), cond)
        }
      }
      visit(n.thenStatement)
      if (n.elseStatement) visit(n.elseStatement)
      return
    }
    if (ts.isCallExpression(n) && isStatementCall(n)) push(callRoles(n), n)
    ts.forEachChild(n, visit)
  }
  visit(h.node)
  return { hits, sawVacuous }
}

/** Language-neutral handler declaration line of `symbol` nearest the guard line (comment lines never count). */
function declLineOf(lines: readonly string[], symbol: string, near: number): number | null {
  let best: number | null = null
  lines.forEach((raw, i) => {
    const t = raw.trim()
    if (/^(?:#|\/\/|\/\*|\*|--)/.test(t)) return
    const words = t.split(/[^A-Za-z0-9_$]+/).filter(Boolean)
    if (!words.includes(symbol) || !DECL_HEADS.has(words[0] ?? '')) return
    const ln = i + 1
    if (best === null || Math.abs(ln - near) < Math.abs(best - near)) best = ln
  })
  return best
}

interface PolyglotHit extends GuardHit {
  readonly symbol: string
}

/** Polyglot guards via the shared policy extractor, bound to the anchor by guard line or handler declaration line. */
function polyglotGuardHits(relPath: string, source: string, line: number): PolyglotHit[] {
  const model = extractPolicyModel({
    index: {
      files: [{ rel: relPath, ext: extname(relPath).toLowerCase(), text: source }],
      truncated: false,
      bytesRead: Buffer.byteLength(source, 'utf8'),
    },
  })
  const lines = source.split('\n')
  return model.rules.flatMap(r => {
    if (r.file !== relPath || r.language === 'typescript' || !isPrivilegedRole(r.role)) return []
    if (r.line !== line && declLineOf(lines, r.enclosingSymbol, r.line) !== line) return []
    const pattern = (lines[r.line - 1] ?? '').replace(/\s+/g, ' ').trim().slice(0, 120)
    return [{ roles: [r.role], line: r.line, pattern, symbol: r.enclosingSymbol }]
  })
}

/** Host-verify one `file:line` role-guard anchor in the mounted repository. */
export function verifyCamGuardAnchor(
  repoRoot: string,
  input: CamGuardAnchorInput,
  opts: { readonly count?: (counter: typeof CAM_GUARD_ANCHOR_HOST_VERIFIED) => void } = {},
): CamGuardAnchorVerification {
  const m = ANCHOR_RE.exec(input.anchor.trim()),
    opKey = input.operationKey.trim()
  if (!m || !opKey) return fail('invalid_anchor')
  const relRaw = m[1]!.trim(),
    line = Number(m[2]!)
  if (!relRaw || !Number.isInteger(line) || line <= 0 || isAbsolute(relRaw))
    return fail('invalid_anchor')
  const inside = (root: string, p: string): string | null => {
    const rel = relative(root, p).replace(/\\/g, '/')
    return !rel || rel.startsWith('..') || isAbsolute(rel) ? null : rel
  }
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
    const found = findRoleGuardHits(sf, handler)
    if (found.hits.length === 0)
      return fail(found.sawVacuous ? 'vacuous_guard' : 'no_role_guard_ast')
    hits = found.hits
    symbol = handler.symbol
  } else {
    const poly = polyglotGuardHits(relPath, source, line)
    if (poly.length === 0) return fail('no_role_guard_ast')
    hits = poly
    symbol = poly[0]!.symbol
  }
  // Least privileged role every guard path admits (ascending rank: index 0), unless the caller names one.
  const allRoles = ascending(hits.flatMap(h => h.roles))
  const hint = input.requiredRole ? normRole(input.requiredRole) : undefined
  if (hint && !isPrivilegedRole(hint)) return fail('role_not_privileged')
  const requiredRole = hint ? (allRoles.includes(hint) ? hint : undefined) : allRoles[0]
  if (!requiredRole) return fail('role_not_privileged')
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
 * a guard whose resolved body has a live deny exit binds. Sibling / schema premises never auto-bind (fail closed).
 */
function resolveCamGuardAnchor(
  root: string,
  model: () => PolicyModel,
  operationKey: string,
  count: (counter: typeof CAM_GUARD_ANCHOR_HOST_VERIFIED) => void,
): CamGuardAnchorResolution {
  const m = model()
  const hit = resolveVerifiedRolePremise(m, operationKey)
  if (!hit) return { kind: 'unresolved', reason: 'no_verified_route_guard' }
  if (hit.kind === 'sibling_handler_premise')
    return resolveAttestedSiblingGuard(root, m, hit, operationKey, count)
  if (hit.kind !== 'whitebox_guard_premise')
    return { kind: 'unresolved', reason: `premise_kind_${hit.kind}` }
  const anchor = `${hit.file}:${hit.line}`
  const verdict = verifyCamGuardAnchor(root, { anchor, operationKey, scope: 'target' }, { count })
  return verdict.verified
    ? { kind: 'resolved', anchor, verdict }
    : { kind: 'unresolved', reason: verdict.reason }
}

/**
 * The probed handler enforces no role guard but the policy model attests it against verified guarded siblings
 * (`sibling_handler_premise`): the resource group's guard is its policy, so the target binds the SAME-FILE sibling
 * guard of the same resource that passes the full AST verification (resolved deny-exit body requiring the attested
 * role) as a `target` guard, the binding the policy projection gives an attested sibling group. A sibling in another
 * file, of another resource, or whose guard fails verification never binds (`sibling_guard_unverified`).
 */
function resolveAttestedSiblingGuard(
  root: string,
  model: PolicyModel,
  hit: VerifiedRolePremise,
  operationKey: string,
  count: (counter: typeof CAM_GUARD_ANCHOR_HOST_VERIFIED) => void,
): CamGuardAnchorResolution {
  for (const g of model.rolePremises) {
    if (g.kind !== 'whitebox_guard_premise' || g.resource !== hit.resource || g.file !== hit.file)
      continue
    if (canonicalRoleOperationKey(g.operationHint) === hit.operationKey) continue
    const anchor = `${g.file}:${g.line}`
    const verdict = verifyCamGuardAnchor(
      root,
      { anchor, operationKey, scope: 'target', requiredRole: hit.requiredRole },
      { count },
    )
    if (verdict.verified) return { kind: 'resolved', anchor, verdict }
  }
  return { kind: 'unresolved', reason: 'sibling_guard_unverified' }
}

/**
 * The prove host's guard-anchor port over the run's mounted repository (`ProveGuardAnchorPort`, structurally):
 * `mounted` host-verifies each `--guard-anchor` and auto-resolves an operation's route guard (the policy model is
 * extracted once per port, i.e. per run, on first use); no repository => `unavailable` (anchored rounds fail closed).
 */
export function camGuardAnchorPortOf(
  repoDir: string | null,
  count: (counter: typeof CAM_GUARD_ANCHOR_HOST_VERIFIED) => void,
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
  let model: PolicyModel | undefined
  const modelOf = (): PolicyModel => (model ??= extractPolicyModel({ repoRoot: root }))
  return {
    kind: 'mounted',
    verify: input => verifyCamGuardAnchor(root, input, { count }),
    resolve: input => resolveCamGuardAnchor(root, modelOf, input.operationKey, count),
  }
}
