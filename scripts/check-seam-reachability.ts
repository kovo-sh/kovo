#!/usr/bin/env node
/**
 * Seam-reachability + Zero-Pipeline-Feature-Flags guard (Plan L3 S5 / Plan M4; hermetic, read-only, <1.5s).
 *
 * "Hollow wiring" = a capability that exists on one side of a seam but is unreachable from the other (a tool
 * handler the model is never offered, a verdict tool whose prompt rule was dropped, a skill file nothing loads)
 * or a new default-OFF pipeline flag that forks `main` into two products. This guard fails closed on all three:
 *
 *   C1 pipeline_flag        — a pipeline/stage feature-flag token (`PIPELINE_FLAG_RE`: `KOVO_V<n>_*`,
 *                             `KOVO_FRONTIER_V<n>`, `KOVO_PROVE_HYPOTHESIS_V<n>`, `KOVO_STATIC_TOOL_SURFACE`,
 *                             `KOVO_ROUTE_IR_V<n>`, `KOVO_ENABLE_*`) in a string literal or `.KOVO_*` member read
 *                             under `src/server/**` / `worker/**` (tests excluded) that is NOT in
 *                             `scripts/pipeline-flags-baseline.json#pipelineFlags`. Operational config (timeouts,
 *                             budgets, caps, dirs: `OPERATIONAL_FLAG_RE`) is exempt. Comments and `*_ENV` const
 *                             identifiers are not reads. Plan M3 ratchets the baseline to `[]`.
 *   The production tool surface is the coding swarm's (`src/server/engine/coding-swarm/tool-surface.ts`, C38 W3):
 *   C2 unregistered_tool    — a tool literal dispatched by `dispatchCodingSwarmToolCall` with no schema in the static
 *                             `CODING_SWARM_TOOLS` list (identifier elements resolved through their declaring module),
 *                             or a host builtin dispatched by `dispatchCodingSwarmBuiltin` that the `bash` schema the
 *                             model sees never documents.
 *      undispatched_tool    — a `CODING_SWARM_TOOLS` schema with no `dispatchCodingSwarmToolCall` case (exhaustive).
 *      unresolved_schema    — a `CODING_SWARM_TOOLS` / `OPTION7_PI_TOOLS` element whose `name` cannot be statically
 *                             resolved.
 *      undeclared_driver_tool — a provider schema the live turn driver can offer (`OPTION7_PI_TOOLS` in
 *                             `src/server/engine/live-turn-driver.ts`) that is not a `CODING_SWARM_TOOLS` schema (a
 *                             dead / retired tool schema can never sneak back onto a provider turn) nor a Coordinator
 *                             schema (`COORDINATOR_SWARM_TOOLS` in `coding-swarm/coordinator-tool-surface.ts`).
 *      stripped_coordinator_tool — a `COORDINATOR_SWARM_TOOLS` schema missing from `OPTION7_PI_TOOLS` (the live driver
 *                             would silently drop it from every production Coordinator turn).
 *                             Both experiment engines also check their tool tables against their dispatchers.
 *      missing_seam_call    — an invariant has no AST call site, or a confirmation trigger marker is missing.
 *   C3 verdict_tool_orphan  — the unified `kovo-run` builtin (C40) is missing from the builtin dispatcher, or the
 *                             `bash` schema description never documents it together with its `--prove` verdict mode
 *                             (the only path to a kernel verdict).
 *      retired_builtin      — a retired pre-C40 builtin (`kovo-http`, `kovo-prove`) is dispatched by either dispatcher
 *                             or still documented in the `bash` schema (no resurrected dual path beside `kovo-run`).
 *      orphan_skill         — a `src/skills/*.md` no `src/server|worker` source references (not in `orphanSkills`).
 *      phantom_skill_tool   — a bare `snake_case(` tool call in a skill that is neither offered nor dispatched
 *                             (not in `phantomSkillToolRefs`; `ctx.*` script-SDK calls are not tool calls).
 *
 * Baseline lists only move DOWN: entries no longer present are reported as lowerable (PASS) and
 * `--update-baseline` rewrites them away; it refuses (exit 1) while any current entry is missing from the baseline.
 *
 *   node scripts/check-seam-reachability.ts [--json] [--root <repo>] [--baseline <file>] [--update-baseline]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const TAG = 'check-seam-reachability'

export const BASELINE_REL = 'scripts/pipeline-flags-baseline.json'
export const FLAG_SCAN_ROOTS: readonly string[] = Object.freeze(['src/server', 'worker'])
export const PIPELINE_FLAG_RE = /^KOVO_(?:V\d+_[A-Z0-9_]+|FRONTIER_V\d+|PROVE_HYPOTHESIS_V\d+|STATIC_TOOL_SURFACE|ROUTE_IR_V\d+|ENABLE_[A-Z0-9_]+)/
/** Operational knobs (timeouts, budgets, caps, locations) are run configuration, never pipeline forks. */
export const OPERATIONAL_FLAG_RE = /_(?:MS|TIMEOUTS?|COOLDOWN|BUDGET|LIMIT|CAP|CONCURRENCY|DIR|PATH|URL|PORT|BYTES|SECONDS|TURNS)$|_(?:MAX|MIN)_/
const KOVO_TOKEN_RE = /(?<![A-Z0-9_])KOVO_[A-Z0-9_]+/g
const SOURCE_EXT_RE = /\.(?:[cm]?ts|[cm]?js)$/
const TEST_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]s$/
const SKIP_DIRS: ReadonlySet<string> = new Set(['node_modules', 'dist', 'build', '.git', 'tests', '__tests__'])

export const TOOL_SURFACE_FILE = 'src/server/engine/coding-swarm/tool-surface.ts'
export const LIVE_DRIVER_FILE = 'src/server/engine/live-turn-driver.ts'
export const LIVE_DRIVER_SCHEMA_CONST = 'OPTION7_PI_TOOLS'
export const COORDINATOR_TOOL_SURFACE_FILE = 'src/server/engine/coding-swarm/coordinator-tool-surface.ts'
export const COORDINATOR_SCHEMA_CONST = 'COORDINATOR_SWARM_TOOLS'
export const SKILLS_DIR = 'src/skills'
export const SCHEMA_CONST = 'CODING_SWARM_TOOLS'
export const DISPATCH_FN = 'dispatchCodingSwarmToolCall'
export const BUILTIN_DISPATCH_FN = 'dispatchCodingSwarmBuiltin'
/** The tool whose schema description documents every host builtin. */
export const SHELL_TOOL = 'bash'
export const VERDICT_BUILTIN = 'kovo-run'
/** The `kovo-run` mode that submits a proof script to the confirmation kernel; the `bash` schema must document it. */
export const VERDICT_PROVE_FLAG = '--prove'
/** Builtins `kovo-run` replaced (C40 W2); dispatching or documenting either again forks the probe/verdict path. */
export const RETIRED_BUILTINS: readonly string[] = Object.freeze(['kovo-http', 'kovo-prove'])
const SKILL_TOOL_CALL_RE = /(?<![.\w$])([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\(/g

export type SeamRule =
  | 'pipeline_flag' | 'unregistered_tool' | 'undispatched_tool' | 'unresolved_schema' | 'undeclared_driver_tool'
  | 'stripped_coordinator_tool'
  | 'verdict_tool_orphan' | 'retired_builtin' | 'orphan_skill' | 'phantom_skill_tool' | 'missing_seam_file' | 'missing_seam_call'
export interface SeamViolation { readonly rule: SeamRule; readonly file: string; readonly line: number; readonly detail: string }
export interface SeamBaseline { readonly pipelineFlags: readonly string[]; readonly orphanSkills: readonly string[]; readonly phantomSkillToolRefs: readonly string[] }
export interface SeamReport {
  readonly ok: boolean
  readonly violations: readonly SeamViolation[]
  /** Current ratcheted inventories (what `--update-baseline` would write). */
  readonly current: SeamBaseline
  /** Baseline entries that no longer occur (lower them with `--update-baseline`). */
  readonly lowerable: SeamBaseline
  readonly stats: {
    readonly flagFilesScanned: number; readonly schemaTools: number; readonly dispatchedTools: number
    readonly driverTools: number; readonly coordinatorTools: number; readonly builtins: number; readonly skills: number
  }
}

const toPosix = (p: string): string => p.split('\\').join('/')
const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].sort()
const parse = (file: string, text: string): ts.SourceFile => ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
const lineOf = (sf: ts.SourceFile, n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
const literalText = (n: ts.Node | undefined): string | null => (n && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : null)

/** A `KOVO_*` token is a pipeline flag when it matches `PIPELINE_FLAG_RE` and is not operational config. */
export function isPipelineFlag(token: string): boolean {
  return PIPELINE_FLAG_RE.test(token) && !OPERATIONAL_FLAG_RE.test(token)
}

/** Pure scan of one source text: pipeline-flag tokens in string/template literals and `.KOVO_*` member reads. */
export function scanPipelineFlags(file: string, text: string): Array<{ flag: string; file: string; line: number }> {
  const out: Array<{ flag: string; file: string; line: number }> = []
  if (!text.includes('KOVO_')) return out
  const sf = parse(file, text)
  const add = (node: ts.Node, raw: string): void => {
    for (const m of raw.matchAll(KOVO_TOKEN_RE)) if (isPipelineFlag(m[0])) out.push({ flag: m[0], file, line: lineOf(sf, node) })
  }
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) add(node, node.text)
    else if (ts.isPropertyAccessExpression(node) && node.name.text.startsWith('KOVO_')) add(node.name, node.name.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

function walkSources(root: string, rel: string, out: string[]): void {
  const abs = join(root, rel)
  if (!existsSync(abs)) return
  for (const ent of readdirSync(abs, { withFileTypes: true })) {
    const childRel = `${rel}/${ent.name}`
    if (ent.isDirectory()) { if (!SKIP_DIRS.has(ent.name)) walkSources(root, childRel, out) }
    else if (ent.isFile() && SOURCE_EXT_RE.test(ent.name) && !TEST_FILE_RE.test(ent.name)) out.push(childRel)
  }
}

/** Every non-test source file under the flag scan roots (repo-relative, sorted). */
export function listScanFiles(root: string): string[] {
  const out: string[] = []
  for (const rel of FLAG_SCAN_ROOTS) walkSources(root, rel, out)
  return out.sort()
}

type Resolved = { name: string; description: string } | { error: string }

/** Find a top-level `const <name> = <init>` initializer in a source file. */
function findConstInit(sf: ts.SourceFile, name: string): ts.Expression | undefined {
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt)) continue
    for (const d of stmt.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === name && d.initializer) return d.initializer
  }
  return undefined
}

/** Module file that `sf` imports `name` from (relative specifiers only), or undefined. */
function importSourceOf(root: string, sfRel: string, sf: ts.SourceFile, name: string): string | undefined {
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
    const bindings = stmt.importClause?.namedBindings
    if (!bindings || !ts.isNamedImports(bindings) || !bindings.elements.some(e => e.name.text === name)) continue
    const spec = stmt.moduleSpecifier.text
    return spec.startsWith('.') ? toPosix(relative(root, resolve(root, dirname(sfRel), spec))) : undefined
  }
  return undefined
}

/** Resolve an expression to a string constant: literal, same-file const, or imported const (depth-bounded). */
function resolveString(ctx: SeamCtx, sfRel: string, expr: ts.Expression | undefined, depth = 0): string | null {
  const lit = literalText(expr)
  if (lit !== null || !expr || depth > 4) return lit
  if (ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isParenthesizedExpression(expr)) return resolveString(ctx, sfRel, expr.expression, depth + 1)
  if (ts.isPropertyAccessExpression(expr)) {
    const base = resolveObject(ctx, sfRel, expr.expression, depth + 1)
    return base ? resolveString(ctx, base.file, propInit(base.obj, expr.name.text), depth + 1) : null
  }
  if (!ts.isIdentifier(expr)) return null
  const located = locateConst(ctx, sfRel, expr.text)
  return located ? resolveString(ctx, located.file, located.init, depth + 1) : null
}

/** Resolve an expression to an object literal: inline, a local/imported const, or a property-access chain into one. */
function resolveObject(
  ctx: SeamCtx, sfRel: string, expr: ts.Expression | undefined, depth = 0,
): { file: string; obj: ts.ObjectLiteralExpression } | null {
  if (!expr || depth > 4) return null
  const e = unwrapExpr(expr)
  if (ts.isObjectLiteralExpression(e)) return { file: sfRel, obj: e }
  if (ts.isIdentifier(e)) {
    const located = locateConst(ctx, sfRel, e.text)
    return located ? resolveObject(ctx, located.file, located.init, depth + 1) : null
  }
  if (!ts.isPropertyAccessExpression(e)) return null
  const base = resolveObject(ctx, sfRel, e.expression, depth + 1)
  return base ? resolveObject(ctx, base.file, propInit(base.obj, e.name.text), depth + 1) : null
}

function locateConst(ctx: SeamCtx, sfRel: string, name: string): { file: string; init: ts.Expression } | undefined {
  const sf = ctx.source(sfRel)
  if (!sf) return undefined
  const local = findConstInit(sf, name)
  if (local) return { file: sfRel, init: local }
  const from = importSourceOf(ctx.root, sfRel, sf, name)
  const target = from ? ctx.source(from) : undefined
  const init = from && target ? findConstInit(target, name) : undefined
  return from && init ? { file: from, init } : undefined
}

const unwrapExpr = (e: ts.Expression): ts.Expression =>
  ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isParenthesizedExpression(e) ? unwrapExpr(e.expression) : e
const memberName = (e: ts.Expression): string | undefined =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : undefined
const propInit = (obj: ts.ObjectLiteralExpression, key: string): ts.Expression | undefined =>
  obj.properties.find((p): p is ts.PropertyAssignment =>
    ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === key)?.initializer

/** Every string-literal / template text inside an expression (a `[...].join('\n')` description included). */
function literalTexts(node: ts.Node): string {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    const text = ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n)
      || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)
    if (text) out.push(n.text)
    ts.forEachChild(n, visit)
  }
  visit(node)
  return out.join('\n')
}

/** Resolve one `CODING_SWARM_TOOLS` element (inline object literal or identifier of a local/imported tool const). */
function resolveSchemaElement(ctx: SeamCtx, sfRel: string, el: ts.Expression): Resolved {
  let file = sfRel, obj: ts.Expression = el
  if (ts.isIdentifier(el)) {
    const located = locateConst(ctx, sfRel, el.text)
    if (!located) return { error: `cannot locate declaration of '${el.text}'` }
    file = located.file; obj = located.init
  }
  obj = unwrapExpr(obj)
  if (!ts.isObjectLiteralExpression(obj)) return { error: `element '${el.getText().slice(0, 60)}' is not an object literal` }
  // Provider function-tool shape (`{ type: 'function', function: { name, description } }`) or a flat `{ name }` schema.
  const fnInit = propInit(obj, 'function')
  const fn = fnInit ? unwrapExpr(fnInit) : undefined
  const decl = fn && ts.isObjectLiteralExpression(fn) ? fn : obj
  const name = resolveString(ctx, file, propInit(decl, 'name'))
  const description = propInit(decl, 'description')
  if (name === null) return { error: `element '${el.getText().slice(0, 60)}' has no statically resolvable name` }
  return { name, description: description ? literalTexts(description) : '' }
}

interface SeamCtx { readonly root: string; source(rel: string): ts.SourceFile | undefined }

function makeCtx(root: string): SeamCtx {
  const cache = new Map<string, ts.SourceFile | undefined>()
  return {
    root,
    source(rel) {
      if (!cache.has(rel)) { const abs = join(root, rel); cache.set(rel, existsSync(abs) ? parse(rel, readFileSync(abs, 'utf8')) : undefined) }
      return cache.get(rel)
    },
  }
}

type SchemaList = { names: Map<string, string>; lines: Map<string, number>; violations: SeamViolation[] }

/** Tool names (+ literal description text) of the static schema array `constName` declared in `file`. */
function collectSchemaList(ctx: SeamCtx, file: string, constName: string, factory?: string): SchemaList {
  const names = new Map<string, string>(), lines = new Map<string, number>(), violations: SeamViolation[] = []
  const sf = ctx.source(file)
  const raw = sf ? findConstInit(sf, constName) : undefined
  let init = raw ? unwrapExpr(raw) : undefined
  if (init && ts.isCallExpression(init) && ts.isPropertyAccessExpression(init.expression) &&
      ts.isIdentifier(init.expression.expression) && init.expression.expression.text === 'Object' &&
      init.expression.name.text === 'freeze' && init.arguments.length === 1)
    init = unwrapExpr(init.arguments[0]!)
  if (!sf || !init || !ts.isArrayLiteralExpression(init)) {
    violations.push({ rule: 'missing_seam_file', file, line: 0, detail: `cannot find array literal '${constName}'` })
    return { names, lines, violations }
  }
  for (const el of init.elements) {
    if (factory && ts.isCallExpression(el) && ts.isIdentifier(el.expression) && el.expression.text === factory) {
      const name = resolveString(ctx, file, el.arguments[0])
      if (name !== null) { names.set(name, ''); lines.set(name, lineOf(sf, el)); continue }
    }
    const r = ts.isSpreadElement(el)
      ? { error: 'spread elements hide schema names from static review' }
      : resolveSchemaElement(ctx, file, el)
    if ('name' in r) { names.set(r.name, r.description); lines.set(r.name, lineOf(sf, el)) }
    else violations.push({ rule: 'unresolved_schema', file, line: lineOf(sf, el), detail: `${constName}: ${r.error}` })
  }
  return { names, lines, violations }
}

/** Schema tool names offered by `CODING_SWARM_TOOLS` (+ each tool's literal description text). */
export function collectSchemaTools(root: string, ctx: SeamCtx = makeCtx(root)): SchemaList {
  return collectSchemaList(ctx, TOOL_SURFACE_FILE, SCHEMA_CONST)
}

/** Provider schemas the live turn driver can offer (`OPTION7_PI_TOOLS`). */
export function collectDriverTools(root: string, ctx: SeamCtx = makeCtx(root)): SchemaList {
  return collectSchemaList(ctx, LIVE_DRIVER_FILE, LIVE_DRIVER_SCHEMA_CONST)
}

/** Coordinator tool schemas (`COORDINATOR_SWARM_TOOLS`); a sparse `--root` fixture without the module skips them. */
export function collectCoordinatorTools(root: string, ctx: SeamCtx = makeCtx(root), completeRoot = true): SchemaList {
  if (!completeRoot && !ctx.source(COORDINATOR_TOOL_SURFACE_FILE)) return { names: new Map(), lines: new Map(), violations: [] }
  return collectSchemaList(ctx, COORDINATOR_TOOL_SURFACE_FILE, COORDINATOR_SCHEMA_CONST)
}

/**
 * D4: every live-driver provider schema is a `CODING_SWARM_TOOLS` or `COORDINATOR_SWARM_TOOLS` schema (no dead schema on
 * a provider turn), and every Coordinator schema is registered in `OPTION7_PI_TOOLS` (never silently stripped).
 */
function checkDriverTools(schema: ReadonlyMap<string, string>, coordinator: SchemaList, driver: SchemaList): SeamViolation[] {
  const out: SeamViolation[] = []
  for (const [tool, line] of driver.lines) {
    if (schema.has(tool) || coordinator.names.has(tool)) continue
    const detail = `'${tool}' is offered by ${LIVE_DRIVER_SCHEMA_CONST} but is not a ${SCHEMA_CONST} schema`
      + ` (nor a ${COORDINATOR_SCHEMA_CONST} schema: dead provider schema)`
    out.push({ rule: 'undeclared_driver_tool', file: LIVE_DRIVER_FILE, line, detail })
  }
  for (const [tool, line] of coordinator.lines) {
    if (driver.names.has(tool)) continue
    const detail = `'${tool}' is a ${COORDINATOR_SCHEMA_CONST} schema missing from ${LIVE_DRIVER_SCHEMA_CONST}`
      + ' (the live driver would strip it from every production Coordinator turn)'
    out.push({ rule: 'stripped_coordinator_tool', file: COORDINATOR_TOOL_SURFACE_FILE, line, detail })
  }
  return out
}

function walkAst(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node)
  ts.forEachChild(node, child => walkAst(child, visit))
}

function callableBody(sf: ts.SourceFile, name: string): ts.Block | undefined {
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name?.text === name && stmt.body) return stmt.body
    if (!ts.isClassDeclaration(stmt)) continue
    for (const member of stmt.members) {
      if (ts.isMethodDeclaration(member) && ts.isIdentifier(member.name) && member.name.text === name && member.body)
        return member.body
    }
  }
}

function comparedLiteral(node: ts.BinaryExpression, matches: (expr: ts.Expression) => boolean): string | null {
  if (matches(node.left)) return literalText(node.right)
  if (matches(node.right)) return literalText(node.left)
  return null
}

const isName = (expr: ts.Expression): boolean => ts.isIdentifier(expr) && expr.text === 'name'

/** Collect tool cases and selector comparisons from the dispatcher's AST. */
function collectCaseLiterals(ctx: SeamCtx, fnName: string, file = TOOL_SURFACE_FILE, selector?: 'name' | 'function.name') {
  const tools = new Map<string, number>()
  const sf = ctx.source(file)
  const body = sf && callableBody(sf, fnName)
  if (!sf || !body) {
    const detail = `cannot find function '${fnName}'`
    const violations: SeamViolation[] = [{ rule: 'missing_seam_file', file, line: 0, detail }]
    return { tools, violations }
  }
  const isSelector = (expr: ts.Expression): boolean => {
    if (!selector) return memberName(expr) === 'tool'
    if (selector === 'name') return isName(expr)
    return ts.isPropertyAccessExpression(expr) && expr.name.text === 'name' && memberName(expr.expression) === 'function'
  }
  walkAst(body, node => {
    const caseLit = ts.isCaseClause(node) && (!selector || isSelector(node.parent.parent.expression))
      ? literalText(node.expression) : null
    if (caseLit !== null && !tools.has(caseLit)) tools.set(caseLit, lineOf(sf, node))
    if (ts.isBinaryExpression(node) && (node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        (!selector && node.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken))) {
      const lit = comparedLiteral(node, isSelector)
      if (lit !== null && !tools.has(lit)) tools.set(lit, lineOf(sf, node))
    }
  })
  return { tools, violations: [] }
}

function hasCall(node: ts.Node | undefined, callee: string): boolean {
  let found = false
  if (node) walkAst(node, n => {
    if (ts.isCallExpression(n) && memberName(unwrapExpr(n.expression)) === callee) found = true
  })
  return found
}

function checkInvariantCalls(ctx: SeamCtx, completeRoot: boolean): SeamViolation[] {
  const violations: SeamViolation[] = []
  for (const [file, callee] of [
    ['src/server/execution.ts', 'evaluateDispatchStop'],
    ['src/server/store.ts', 'enforceConfirmationEvidence'],
  ]) {
    const sf = ctx.source(file)
    if ((sf || completeRoot) && !hasCall(sf, callee))
      violations.push({ rule: 'missing_seam_call', file, line: 0, detail: `missing call to '${callee}'` })
    if (sf && callee === 'enforceConfirmationEvidence') {
      const triggerMarkers = new Set(['invariant.confirmation_evidence', 'findings_confirmation_evidence_insert'])
      walkAst(sf, node => {
        if (ts.isStringLiteral(node) || ts.isTemplateLiteralToken(node)) {
          for (const marker of triggerMarkers) if (node.text.includes(marker)) triggerMarkers.delete(marker)
        }
      })
      for (const marker of triggerMarkers)
        violations.push({ rule: 'missing_seam_call', file, line: 0, detail: `missing confirmation trigger marker '${marker}'` })
    }
  }
  return violations
}

function checkExperimentTools(ctx: SeamCtx, completeRoot: boolean): SeamViolation[] {
  const high = 'src/server/experiments/coding-swarm-high-coord'
  const area = 'src/server/experiments/coding-swarm-accelerated/area-tools.ts'
  const coordinator = `${high}/coordinator-tools.ts`, planner = `${high}/lead-planner.ts`
  const out: SeamViolation[] = []

  function compare(file: string, table: string, dispatchFile: string, method: string, factory?: string): void {
    if (!completeRoot && !ctx.source(file) && !ctx.source(dispatchFile)) return
    const schema = collectSchemaList(ctx, file, table, factory)
    const handled = collectCaseLiterals(ctx, method, dispatchFile, method === 'diagnoseNow' ? 'function.name' : 'name')
    out.push(...schema.violations, ...handled.violations)
    if (schema.violations.length || handled.violations.length) return
    if (method === 'planTurn') {
      const planSource = ctx.source(planner)!
      const repoSource = ctx.source(coordinator)!
      if (hasCall(callableBody(planSource, method), 'runCoordinatorRepoTool')) {
        const repoTools = collectCaseLiterals(ctx, 'runCoordinatorRepoTool', coordinator, 'name')
        out.push(...repoTools.violations)
        for (const [name] of repoTools.tools) handled.tools.set(name, 0)
        // The repo dispatcher handles read_repo_slice in its fallback branch.
        const repoBody = callableBody(repoSource, 'runCoordinatorRepoTool')
        if (repoBody) walkAst(repoBody, node => {
          if (!ts.isIfStatement(node)) return
          const condition = unwrapExpr(node.expression)
          if (ts.isBinaryExpression(condition) && condition.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken &&
              comparedLiteral(condition, isName) === 'list_repo_files' && hasCall(node.elseStatement, 'readSlice'))
            handled.tools.set('read_repo_slice', 0)
        })
      }
    }
    for (const [name, line] of schema.lines) {
      if (!handled.tools.has(name)) out.push({
        rule: 'undispatched_tool', file, line, detail: `'${name}' in ${table} has no handler in ${method}`,
      })
    }
    for (const [name, line] of handled.tools) {
      if (!schema.names.has(name)) out.push({
        rule: 'unregistered_tool', file: dispatchFile, line, detail: `'${name}' in ${method} has no schema in ${table}`,
      })
    }
  }

  compare(coordinator, 'PLAN_TOOLS', planner, 'planTurn')
  compare(coordinator, 'REFINE_TOOLS', planner, 'diagnoseNow')
  compare(area, 'CODING_SWARM_ACCELERATED_TOOLS', area, 'dispatch', 'tool')
  return out
}

/** Tool literals dispatched by `dispatchCodingSwarmToolCall`. */
export function collectDispatchedTools(root: string, ctx: SeamCtx = makeCtx(root)): { tools: Map<string, number>; violations: SeamViolation[] } {
  return collectCaseLiterals(ctx, DISPATCH_FN)
}

/** C2 (exhaustive both ways) + C3: tool cases ⊆ schemas ⊆ tool cases; every builtin (verdict included) is documented. */
function checkToolSurface(
  schema: ReadonlyMap<string, string>, dispatched: ReadonlyMap<string, number>, builtins: ReadonlyMap<string, number>,
): SeamViolation[] {
  const out: SeamViolation[] = [], file = TOOL_SURFACE_FILE
  for (const [tool, line] of dispatched) {
    if (schema.has(tool)) continue
    const detail = `'${tool}' is dispatched by ${DISPATCH_FN} but has no schema in ${SCHEMA_CONST} (the model can never call it)`
    out.push({ rule: 'unregistered_tool', file, line, detail })
  }
  for (const tool of schema.keys()) {
    if (dispatched.has(tool)) continue
    const detail = `'${tool}' is offered by ${SCHEMA_CONST} but ${DISPATCH_FN} has no case for it (hollow schema)`
    out.push({ rule: 'undispatched_tool', file, line: 0, detail })
  }
  const shellDoc = schema.get(SHELL_TOOL) ?? ''
  for (const [builtin, line] of builtins) {
    if (shellDoc.includes(builtin)) continue
    const where = `dispatched by ${BUILTIN_DISPATCH_FN} but the '${SHELL_TOOL}' schema never documents it`
    out.push({ rule: 'unregistered_tool', file, line, detail: `builtin '${builtin}' is ${where} (the model can never call it)` })
  }
  const verdict = (detail: string): void => { out.push({ rule: 'verdict_tool_orphan', file, line: 0, detail }) }
  if (!builtins.has(VERDICT_BUILTIN)) verdict(`verdict builtin '${VERDICT_BUILTIN}' is not dispatched by ${BUILTIN_DISPATCH_FN}`)
  if (!shellDoc.includes(VERDICT_BUILTIN)) verdict(`verdict builtin '${VERDICT_BUILTIN}' is not documented in the '${SHELL_TOOL}' schema`)
  else if (!shellDoc.includes(VERDICT_PROVE_FLAG)) {
    verdict(`verdict mode '${VERDICT_BUILTIN} ${VERDICT_PROVE_FLAG}' is not documented in the '${SHELL_TOOL}' schema`)
  }
  for (const retired of RETIRED_BUILTINS) {
    const site = builtins.get(retired) ?? dispatched.get(retired)
    const resurrected = (detail: string, line: number): void => { out.push({ rule: 'retired_builtin', file, line, detail }) }
    if (site !== undefined) resurrected(`retired builtin '${retired}' is dispatched again (route it through '${VERDICT_BUILTIN}')`, site)
    if (shellDoc.includes(retired)) resurrected(`retired builtin '${retired}' is still documented in the '${SHELL_TOOL}' schema`, 0)
  }
  return out
}

/** C3b: skill files referenced by no source (orphans) and bare tool calls no seam offers or dispatches (phantoms). */
function scanSkills(root: string, sourceTexts: readonly string[], knownTools: ReadonlySet<string>): { skills: string[]; orphans: string[]; phantoms: string[] } {
  const dir = join(root, SKILLS_DIR)
  const skills = existsSync(dir) ? readdirSync(dir).filter(f => f.endsWith('.md')).sort().map(f => `${SKILLS_DIR}/${f}`) : []
  const dirLoader = sourceTexts.some(t => t.includes(SKILLS_DIR))
  const orphans: string[] = [], phantoms: string[] = []
  for (const rel of skills) {
    const base = rel.slice(SKILLS_DIR.length + 1)
    if (!dirLoader && !sourceTexts.some(t => t.includes(base))) orphans.push(rel)
    for (const m of readFileSync(join(root, rel), 'utf8').matchAll(SKILL_TOOL_CALL_RE)) if (!knownTools.has(m[1]!)) phantoms.push(`${rel}#${m[1]}`)
  }
  return { skills, orphans, phantoms: sortedUnique(phantoms) }
}

export function readBaseline(path: string): SeamBaseline {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<Record<keyof SeamBaseline, unknown>>
  const list = (k: keyof SeamBaseline): string[] => {
    const v = raw[k]
    if (!Array.isArray(v) || v.some(x => typeof x !== 'string')) throw new Error(`${path}: '${k}' must be a string array`)
    return v as string[]
  }
  return { pipelineFlags: list('pipelineFlags'), orphanSkills: list('orphanSkills'), phantomSkillToolRefs: list('phantomSkillToolRefs') }
}

/** Run every seam check against `root` with the given baseline (pure w.r.t. the filesystem: read-only). */
export function checkSeamReachability(root: string = REPO_ROOT, baseline: SeamBaseline = readBaseline(join(root, BASELINE_REL))): SeamReport {
  const ctx = makeCtx(root), violations: SeamViolation[] = []
  const completeRoot = existsSync(join(root, 'package.json')) // --root also supports sparse source fixtures.
  violations.push(...checkInvariantCalls(ctx, completeRoot), ...checkExperimentTools(ctx, completeRoot))
  const files = listScanFiles(root), texts: string[] = []
  const flagSites = new Map<string, { file: string; line: number }>()
  for (const rel of files) {
    const text = readFileSync(join(root, rel), 'utf8')
    texts.push(text)
    for (const hit of scanPipelineFlags(rel, text)) if (!flagSites.has(hit.flag)) flagSites.set(hit.flag, hit)
  }
  const allowedFlags = new Set(baseline.pipelineFlags)
  for (const [flag, site] of [...flagSites].sort(([a], [b]) => a.localeCompare(b))) {
    if (!allowedFlags.has(flag)) violations.push({ rule: 'pipeline_flag', file: site.file, line: site.line, detail: `new pipeline feature flag '${flag}' (Zero Pipeline Feature Flags: certify on an integration branch, never ship a default-OFF flag on main)` })
  }
  const schema = collectSchemaTools(root, ctx), dispatched = collectDispatchedTools(root, ctx)
  const builtins = collectCaseLiterals(ctx, BUILTIN_DISPATCH_FN), driver = collectDriverTools(root, ctx)
  const coordinator = collectCoordinatorTools(root, ctx, completeRoot)
  const surfaceMissing = [...schema.violations, ...dispatched.violations, ...builtins.violations, ...coordinator.violations]
  const driverMissing = driver.violations.filter(v => v.rule === 'missing_seam_file')
  violations.push(...surfaceMissing, ...driverMissing)
  // A missing declaration is the root cause: cross-checks against an empty side would only add noise.
  if (!surfaceMissing.some(v => v.rule === 'missing_seam_file')) {
    violations.push(...checkToolSurface(schema.names, dispatched.tools, builtins.tools))
    if (driverMissing.length === 0) violations.push(...driver.violations, ...checkDriverTools(schema.names, coordinator, driver))
  }
  const known = new Set([...schema.names.keys(), ...coordinator.names.keys(), ...dispatched.tools.keys(), ...builtins.tools.keys()])
  const skills = scanSkills(root, texts, known)
  const allowedOrphans = new Set(baseline.orphanSkills), allowedPhantoms = new Set(baseline.phantomSkillToolRefs)
  for (const rel of skills.orphans) if (!allowedOrphans.has(rel)) violations.push({ rule: 'orphan_skill', file: rel, line: 0, detail: 'skill file is referenced by no src/server or worker source (wire a loader or delete it)' })
  for (const ref of skills.phantoms) if (!allowedPhantoms.has(ref)) violations.push({ rule: 'phantom_skill_tool', file: ref.split('#')[0]!, line: 0, detail: `skill calls '${ref.split('#')[1]}(' which no seam offers or dispatches` })
  const current: SeamBaseline = { pipelineFlags: sortedUnique(flagSites.keys()), orphanSkills: skills.orphans, phantomSkillToolRefs: skills.phantoms }
  const gone = (base: readonly string[], now: readonly string[]): string[] => base.filter(x => !now.includes(x))
  const lowerable: SeamBaseline = { pipelineFlags: gone(baseline.pipelineFlags, current.pipelineFlags), orphanSkills: gone(baseline.orphanSkills, current.orphanSkills), phantomSkillToolRefs: gone(baseline.phantomSkillToolRefs, current.phantomSkillToolRefs) }
  const stats = {
    flagFilesScanned: files.length, schemaTools: schema.names.size, dispatchedTools: dispatched.tools.size,
    driverTools: driver.names.size, coordinatorTools: coordinator.names.size, builtins: builtins.tools.size,
    skills: skills.skills.length,
  }
  return { ok: violations.length === 0, violations, current, lowerable, stats }
}

const countOf = (b: SeamBaseline): number => b.pipelineFlags.length + b.orphanSkills.length + b.phantomSkillToolRefs.length

/** Serialize a (lowered) baseline; the description documents the ratchet for readers of the JSON. */
export function renderBaseline(b: SeamBaseline): string {
  return `${JSON.stringify({
    version: 1,
    description: `Generated by scripts/${TAG}.ts --update-baseline. Monotone DOWNWARD ratchet: entries may only be removed (Plan M3 drives pipelineFlags to []); any token not listed fails CI.`,
    pipelineFlags: sortedUnique(b.pipelineFlags), orphanSkills: sortedUnique(b.orphanSkills), phantomSkillToolRefs: sortedUnique(b.phantomSkillToolRefs),
  }, null, 2)}\n`
}

function argValue(argv: readonly string[], flag: string): string | undefined {
  const i = argv.indexOf(flag)
  return i >= 0 ? argv[i + 1] : undefined
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export function main(argv: string[] = process.argv.slice(2)): number {
  if (argv.includes('--help')) { console.log(`usage: node scripts/${TAG}.ts [--json] [--root <repo>] [--baseline <file>] [--update-baseline]`); return 0 }
  const root = resolve(argValue(argv, '--root') ?? REPO_ROOT)
  const baselinePath = resolve(root, argValue(argv, '--baseline') ?? BASELINE_REL)
  if (!existsSync(baselinePath)) { console.error(`${TAG}: FAIL — baseline ${baselinePath} missing`); return 1 }
  const report = checkSeamReachability(root, readBaseline(baselinePath))
  if (argv.includes('--update-baseline')) {
    const raises = report.violations.filter(v => v.rule === 'pipeline_flag' || v.rule === 'orphan_skill' || v.rule === 'phantom_skill_tool')
    if (raises.length > 0) {
      console.error(`${TAG}: REFUSED — --update-baseline only lowers the baseline; ${raises.length} entr${raises.length === 1 ? 'y is' : 'ies are'} new:`)
      for (const v of raises) console.error(`  ${v.file}:${v.line} [${v.rule}] ${v.detail}`)
      return 1
    }
    writeFileSync(baselinePath, renderBaseline(report.current))
    console.log(`${TAG}: baseline lowered by ${countOf(report.lowerable)} entr${countOf(report.lowerable) === 1 ? 'y' : 'ies'} (${report.current.pipelineFlags.length} pipeline flag(s) remain)`)
    return 0
  }
  if (argv.includes('--json')) console.log(JSON.stringify(report, null, 2))
  else if (report.ok) {
    const lower = countOf(report.lowerable) > 0 ? `; ${countOf(report.lowerable)} baseline entr${countOf(report.lowerable) === 1 ? 'y' : 'ies'} lowerable (run --update-baseline): ${[...report.lowerable.pipelineFlags, ...report.lowerable.orphanSkills, ...report.lowerable.phantomSkillToolRefs].join(', ')}` : ''
    const { stats } = report
    const flags = `${report.current.pipelineFlags.length} baselined pipeline flag(s) ratcheting to 0`
    const tools = `${stats.dispatchedTools} dispatched tools = ${stats.schemaTools} schemas`
      + ` (+ ${stats.coordinatorTools} coordinator) ⊇ ${stats.driverTools} live-driver schema(s); ${stats.builtins} documented builtins`
    console.log(`${TAG}: PASS (${stats.flagFilesScanned} files; ${flags}; ${tools}; ${stats.skills} skill file(s))${lower}`)
  } else {
    console.error(`${TAG}: FAIL — ${report.violations.length} violation(s)`)
    for (const v of report.violations) console.error(`  ${v.file}:${v.line} [${v.rule}] ${v.detail}`)
  }
  return report.ok ? 0 : 1
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) process.exitCode = main()
