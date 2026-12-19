/**
 * v10 TypeScript / JavaScript ORM obligation adapter: Prisma (`schema.prisma` + `prisma.<model>.<op>()`), TypeORM
 * (`@Entity` classes + `Repository<T>` / `getRepository(T)` calls), and Drizzle (`pgTable` / `mysqlTable` /
 * `sqliteTable` + `.where()` chains), plus Zod loose-schema (`z.looseObject`, `.passthrough()`, `.catchall()`) and
 * raw request-body mass-assignment into ORM writes. One `typescript-v6` AST pass per file (no eval, no typechecker,
 * no regex scraping).
 */
import ts from 'typescript-v6'
import type { DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import {
  clipFileObligations, enclosingJsDeclaration, enclosingSymbolAt, fieldStem, identifiersIn, hasIdPredicate,
  isFkLikeField, isRawRequestPayload, isSecondaryFkStem, identifierAt, lineIndexer, obligationId, tenantFieldNames,
  tenantStemOf, tenantStemsOfNames, type AdapterObligationResult, type DataAccessObligation, type OrmAccessSite,
  type OrmObligationAdapter, type RepoSourceFile, type RepoSourceIndex, type SchemaTenantKeys, type TenantModelInfo
} from '../data-access-obligations.ts'
import { hasPostFetchTenantCheck, verifiedSecondaryReference } from '../post-fetch-guard-shape.ts'
import { callerParamNames, isCallerInputRef } from '../privilege-tier-lattice.ts'

const JS_EXTS: ReadonlySet<string> = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'])
const PRISMA_SCALARS: ReadonlySet<string> = new Set(['String', 'Int', 'BigInt', 'Float', 'Decimal', 'Boolean', 'DateTime', 'Json', 'Bytes', 'Unsupported'])
type Op = OrmAccessSite['op']
const PRISMA_OPS: Readonly<Record<string, Op>> = {
  findUnique: 'read', findUniqueOrThrow: 'read', findFirst: 'read', findFirstOrThrow: 'read', findMany: 'read', count: 'read', aggregate: 'read',
  update: 'write', updateMany: 'write', upsert: 'write', create: 'write', createMany: 'write', delete: 'delete', deleteMany: 'delete',
}
const PK_OPS: ReadonlySet<string> = new Set(['findUnique', 'findUniqueOrThrow', 'findFirst', 'findFirstOrThrow', 'update', 'upsert', 'delete', 'findOne', 'findOneBy', 'findOneOrFail', 'findOneByOrFail', 'softDelete', 'remove'])
const WRITE_OPS: ReadonlySet<string> = new Set(['create', 'createMany', 'update', 'updateMany', 'upsert'])
const TYPEORM_OPS: Readonly<Record<string, Op>> = {
  findOne: 'read', findOneBy: 'read', findOneOrFail: 'read', findOneByOrFail: 'read', findBy: 'read', find: 'read',
  update: 'write', save: 'write', delete: 'delete', softDelete: 'delete', remove: 'delete',
}

// ---- AST primitives ------------------------------------------------------------------------------------------------

/** `.ts` / `.mts` / `.cts` parse as TS (angle-bracket casts); every other JS-family file as TSX (JSX allowed). */
function parseJs(f: RepoSourceFile): ts.SourceFile {
  const kind = f.ext === '.ts' || f.ext === '.mts' || f.ext === '.cts' ? ts.ScriptKind.TS : ts.ScriptKind.TSX
  return ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, true, kind)
}
function walk(n: ts.Node, fn: (n: ts.Node) => void): void {
  fn(n)
  ts.forEachChild(n, c => walk(c, fn))
}
/** Strip `await` / parentheses / non-null / `as` / `satisfies` wrappers. */
function unwrap(e: ts.Expression): ts.Expression {
  while (ts.isAwaitExpression(e) || ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e) || ts.isAsExpression(e)
    || ts.isSatisfiesExpression(e))
    e = e.expression
  return e
}
/** Called function / member name (`a.b.c(` -> `c`, `f(` -> `f`). */
function calleeName(c: ts.CallExpression): string | undefined {
  const e = c.expression
  return ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : undefined
}
/** Identifier key of an object-literal member (`key: v` / shorthand `key`); quoted, computed and spread members have none. */
function memberKey(p: ts.ObjectLiteralElementLike): string | undefined {
  return (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && ts.isIdentifier(p.name) ? p.name.text : undefined
}
/** Value expression of a member (`key: v` -> v, shorthand `key` -> the identifier itself). */
function memberValue(p: ts.ObjectLiteralElementLike): ts.Expression | undefined {
  return ts.isPropertyAssignment(p) ? p.initializer : ts.isShorthandPropertyAssignment(p) ? p.name : undefined
}
/** Value of the top-level `key` member of an object-literal expression. */
function propOf(obj: ts.Expression | undefined, key: string): ts.Expression | undefined {
  if (!obj || !ts.isObjectLiteralExpression(obj)) return undefined
  const p = obj.properties.find(m => memberKey(m) === key)
  return p ? memberValue(p) : undefined
}
/** Object-literal keys at any depth in source order (`{ id, orgId: x, env: { projectId } }` -> id, orgId, env, projectId). */
function literalKeys(root: ts.Node): string[] {
  const out: string[] = []
  walk(root, n => {
    if (!ts.isObjectLiteralExpression(n)) return
    for (const p of n.properties) { const k = memberKey(p); if (k) out.push(k) }
  })
  return out
}
/** Identifiers in value positions (`key:` names dropped; shorthand `{ id }` and member chains `input.id` kept). */
function valueIdentifiers(root: ts.Node): string[] {
  const out: string[] = []
  walk(root, n => { if (ts.isIdentifier(n) && !(ts.isPropertyAssignment(n.parent) && n.parent.name === n)) out.push(n.text) })
  return out
}
/** `const [row] = await <call>` / `const row = await <call>` -> names bound to the fetched rows. */
function rowNamesOf(call: ts.CallExpression): string[] {
  let n: ts.Node = call
  while (ts.isAwaitExpression(n.parent) || ts.isParenthesizedExpression(n.parent)) n = n.parent
  return ts.isVariableDeclaration(n.parent) && n.parent.initializer === n ? valueIdentifiers(n.parent.name) : []
}
/** `const row = await <call>` -> `row` (the fetched row a post-fetch check may consume). */
function rowVarOf(call: ts.CallExpression): string | undefined {
  let n: ts.Node = call
  const wraps = (p: ts.Node): boolean =>
    ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p)
  while (wraps(n.parent)) n = n.parent
  return ts.isVariableDeclaration(n.parent) && n.parent.initializer === n && ts.isIdentifier(n.parent.name) ? n.parent.name.text : undefined
}
const argsText = (c: ts.CallExpression): string => c.arguments.map(a => a.getText()).join(', ')
/** Receiver member name of a call (`this.repo.find(` / `repo.find(` -> `repo` node). */
function receiverName(c: ts.CallExpression): ts.Identifier | undefined {
  if (!ts.isPropertyAccessExpression(c.expression)) return undefined
  const r = c.expression.expression
  return ts.isIdentifier(r) ? r : ts.isPropertyAccessExpression(r) && ts.isIdentifier(r.name) ? r.name : undefined
}
const isStringish = (e: ts.Expression | undefined): e is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral =>
  !!e && (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e))

// ---- schema inference ----------------------------------------------------------------------------------------------

function tenantModel(model: string, file: string, line: number, fields: readonly string[]): TenantModelInfo {
  const tenantKeys = [...new Set(fields.map(f => (isFkLikeField(f) || TENANT_RELATION(f)) ? tenantStemOf(f) : undefined).filter((s): s is string => !!s))]
  return { model, language: 'typescript', file, line, tenantKeys, fkFields: fields.filter(isFkLikeField) }
}
const TENANT_RELATION = (f: string): boolean => tenantStemOf(f) === f.toLowerCase()

/** `schema.prisma` model blocks (Prisma schema DSL, not JS: whitespace-tokenized field lines). */
function prismaModels(f: RepoSourceFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = [], lines = f.text.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const t = lines[i]!.trim()
    if (!t.startsWith('model ') || !t.endsWith('{')) continue
    const name = t.slice(6, -1).trim(), fields: string[] = []
    for (let j = i + 1; j < lines.length && !lines[j]!.trim().startsWith('}'); j += 1) {
      const parts = lines[j]!.replaceAll('\t', ' ').split(' ').filter(Boolean)
      if (parts.length < 2 || parts[0]!.startsWith('@@') || parts[0]!.startsWith('//')) continue
      const type = parts[1]!.replace('?', '').replace('[]', '')
      // Relation fields (`organization Organization @relation(...)`) count as tenant relations; scalars by name.
      if (PRISMA_SCALARS.has(type) || TENANT_RELATION(parts[0]!)) fields.push(parts[0]!)
    }
    out.push(tenantModel(name, f.rel, i + 1, fields))
  }
  return out
}

/** `@Entity(...)` classes (their property declarations) and `const t = pgTable|mysqlTable|sqliteTable('name', {...})` tables. */
function jsSchemaModels(f: RepoSourceFile, at: (i: number) => number): TenantModelInfo[] {
  const out: TenantModelInfo[] = [], sf = parseJs(f)
  walk(sf, n => {
    const isEntity = (d: ts.Decorator): boolean => ts.isCallExpression(d.expression) && calleeName(d.expression) === 'Entity'
    if (ts.isClassDeclaration(n) && n.name && (ts.getDecorators(n) ?? []).some(isEntity)) {
      const fields = n.members.flatMap(m => (ts.isPropertyDeclaration(m) && ts.isIdentifier(m.name) ? [m.name.text] : []))
      out.push(tenantModel(n.name.text, f.rel, at(n.name.getStart(sf)), fields))
    }
    if (!ts.isVariableDeclaration(n) || !ts.isIdentifier(n.name) || !n.initializer || !ts.isCallExpression(n.initializer)) return
    const call = n.initializer, fn = ts.isIdentifier(call.expression) ? call.expression.text : ''
    const [tableName, columns] = call.arguments
    if (fn !== 'pgTable' && fn !== 'mysqlTable' && fn !== 'sqliteTable') return
    if (!isStringish(tableName) || !columns || !ts.isObjectLiteralExpression(columns)) return
    const keys = literalKeys(columns).filter(k => k !== k.toUpperCase())
    const line = at((ts.isVariableStatement(n.parent.parent) ? n.parent.parent : n).getStart(sf))
    out.push(tenantModel(n.name.text, f.rel, line, keys))
    if (tableName.text !== n.name.text) out.push(tenantModel(tableName.text, f.rel, line, keys))
  })
  return out
}

// ---- usage scanning ------------------------------------------------------------------------------------------------

interface FileCtx {
  readonly f: RepoSourceFile; readonly sf: ts.SourceFile; readonly lines: readonly string[]; readonly at: (i: number) => number
  readonly keys: SchemaTenantKeys; readonly tainted: ReadonlySet<string>
  readonly obligations: DataAccessObligation[]; readonly sites: OrmAccessSite[]; readonly budgets: DataAccessObligationScanBudgets
}
/** Query filter: its key names (tenant predicates / id predicate) and the identifiers its values consume. */
interface Filter { readonly keys: readonly string[]; readonly values: readonly string[] }
const filterOf = (n: ts.Node, scope: string | undefined): Filter =>
  ({ keys: [...literalKeys(n), ...(scope ? [scope] : [])], values: [...valueIdentifiers(n), ...(scope ? [scope] : [])] })
type DataArg = { readonly kind: 'object'; readonly node: ts.ObjectLiteralExpression } | { readonly kind: 'expr'; readonly text: string }
const dataArg = (e: ts.Expression): DataArg =>
  ts.isObjectLiteralExpression(e) ? { kind: 'object', node: e } : { kind: 'expr', text: e.getText() }
interface Access {
  readonly model: string; readonly op: string; readonly opKind: Op; readonly pos: number; readonly rowVar: string | undefined
  readonly filter: Filter | undefined; readonly data: DataArg | undefined
}

/**
 * Zod chain that keeps unknown keys: `z.looseObject(...)`, or `z.object(...)` / `z.strictObject(...)` followed by
 * `.passthrough()` / `.catchall()` anywhere up the builder chain.
 */
function isLooseZod(e: ts.Expression): boolean {
  let cur = unwrap(e), loosened = false
  while (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
    const name = cur.expression.name.text, recv = cur.expression.expression
    if (name === 'passthrough' || name === 'catchall') loosened = true
    if (ts.isIdentifier(recv) && recv.text === 'z')
      return name === 'looseObject' || (loosened && (name === 'object' || name === 'strictObject'))
    cur = recv
  }
  return false
}
const PARSE_METHODS = ['parse', 'parseAsync', 'safeParse', 'safeParseAsync'] as const
/** Loose-schema taint: values parsed through a loose Zod schema, plus tRPC `input` when `.input(<loose schema>)`. */
function looseSchemaTaint(sf: ts.SourceFile): Set<string> {
  const looseNames = new Set<string>(), tainted = new Set<string>()
  walk(sf, n => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && isLooseZod(n.initializer)) looseNames.add(n.name.text)
  })
  const isLoose = (e: ts.Expression): boolean => {
    const u = unwrap(e)
    return isLooseZod(u) || (ts.isIdentifier(u) && looseNames.has(u.text))
  }
  walk(sf, n => {
    const inputCall = ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && calleeName(n) === 'input'
    const schema = inputCall ? n.arguments[0] : undefined
    if (schema && isLoose(schema)) tainted.add('input')
    if (!ts.isVariableDeclaration(n) || !n.initializer) return
    const call = unwrap(n.initializer)
    if (!ts.isCallExpression(call) || !ts.isPropertyAccessExpression(call.expression)) return
    if (!PARSE_METHODS.some(m => m === calleeName(call))) return
    if (!ts.isIdentifier(call.expression.expression) || !looseNames.has(call.expression.expression.text)) return
    if (ts.isIdentifier(n.name)) tainted.add(n.name.text)
    else if (ts.isObjectBindingPattern(n.name)) {
      for (const el of n.name.elements) {
        const key = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text
          : ts.isIdentifier(el.name) ? el.name.text : ''
        if (key === 'data' && ts.isIdentifier(el.name)) tainted.add(el.name.text)
      }
    }
  })
  return tainted
}

/** Spread sources at any depth of a write payload object (`{ ...input, nested: { ...req.body } }`). */
function spreadSources(obj: ts.ObjectLiteralExpression): string[] {
  const out: string[] = []
  walk(obj, n => { if (ts.isSpreadAssignment(n)) out.push(n.expression.getText()) })
  return out
}

function emitAccess(ctx: FileCtx, a: Access): void {
  if (ctx.sites.length >= ctx.budgets.maxSitesPerFile * 50) return
  const { op, opKind } = a
  const info = ctx.keys.models.get(a.model.toLowerCase()), line = ctx.at(a.pos), sym = enclosingSymbolAt(ctx.lines, line, 'js')
  const model = info?.model ?? a.model
  if (a.filter) {
    const stems = tenantStemsOfNames(a.filter.keys)
    ctx.sites.push({ model, file: ctx.f.rel, line, enclosingSymbol: sym.name, op: opKind, language: 'typescript', tenantPredicates: stems })
    // Parameter-bound dominance: only a check consuming the looked-up id value(s) or the fetched row satisfies the access.
    const bound = new Set([...a.filter.values, ...(a.rowVar ? [a.rowVar] : [])])
    if (info && info.tenantKeys.length > 0 && PK_OPS.has(op) && stems.length === 0 && hasIdPredicate(a.filter.keys)
      && !hasPostFetchTenantCheck(ctx.lines, 'typescript', sym.line, line, undefined, bound)) {
      ctx.obligations.push({
        id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model), language: 'typescript', kind: 'unscoped_entity_lookup', model: info.model,
        file: ctx.f.rel, line, enclosingSymbol: sym.name, missingPredicates: tenantFieldNames(info), secondaryFkFields: [], severityHint: opKind === 'read' ? 'medium' : 'high',
        summary: `${op} on tenant-scoped ${info.model} by id in ${sym.name} without a ${info.tenantKeys.slice(0, 2).join('/')} predicate`.slice(0, 220),
      })
    }
  }
  const data = a.data
  if ((!WRITE_OPS.has(op) && op !== 'save') || !data) return
  const windowText = ctx.lines.slice(Math.max(0, sym.line - 1), line).join('\n')
  const spread = data.kind === 'object' ? spreadSources(data.node) : [data.text.trim()]
  // Variable-held DTOs (`...parsedInput`, `data: updatedObj`) carry every caller key of the handler's input schema.
  const dtoKeys = spread.some(s => callerValue(s, windowText)) ? (enclosingJsDeclaration(ctx.lines, line)?.inputKeys ?? []) : []
  secondaryFkBindings(ctx, model, data.kind === 'object' ? data.node : undefined, line, sym.name, windowText, dtoKeys)
  const raw = data.kind === 'expr' ? isRawRequestPayload(data.text) : spread.some(isRawRequestPayload)
  const loose = spread.some(s => ctx.tainted.has(s.split('.')[0]!))
  if (!raw && !loose) return
  const secondary = (info?.fkFields ?? []).filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys))
  ctx.obligations.push({
    id: obligationId('permissive_schema_mass_assignment', ctx.f.rel, line, model), language: 'typescript',
    kind: 'permissive_schema_mass_assignment', model, file: ctx.f.rel, line, enclosingSymbol: sym.name, missingPredicates: [],
    secondaryFkFields: secondary.slice(0, 6), severityHint: raw ? 'high' : 'medium',
    summary: `${raw ? 'raw request body' : 'loose (unstripped) schema payload'} flows into ${op} on ${model} in ${sym.name}${
      secondary.length ? ` (bindable FKs: ${secondary.slice(0, 3).join(', ')})` : ''}`.slice(0, 220),
  })
}
/** Every binding name a pattern introduces (`x`, `{ a, b: { c } }`, `[d, ...e]`). */
function bindingNames(n: ts.BindingName, out: Set<string>): void {
  if (ts.isIdentifier(n)) out.add(n.text)
  else for (const el of n.elements) if (!ts.isOmittedExpression(el)) bindingNames(el.name, out)
}
/**
 * Caller-supplied value (AST caller taint, no name vocabulary): `expr` is evaluated at the end of the handler window, where
 * the window's entry parameters bind caller data per the shared {@link callerParamNames} (a destructured `{ ctx, input }`
 * taints only its input containers) and locals initialized from a tainted name or a raw request payload inherit it, in
 * declaration order. The value is caller input per the shared {@link isCallerInputRef} (a principal / context reference
 * such as `ctx.session.user.orgId` or an envelope's server-populated `req.user.orgId` never is).
 */
function callerValue(expr: string, windowText: string): boolean {
  if (isRawRequestPayload(expr)) return true
  const sf = ts.createSourceFile('window.tsx', `${windowText}\n;(${expr});`, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const tainted = new Set<string>()
  let target: ts.Expression | undefined
  const refsTainted = (n: ts.Node): boolean => (ts.isIdentifier(n) && tainted.has(n.text)) || ts.forEachChild(n, refsTainted) === true
  const visit = (n: ts.Node): void => {
    if (ts.isParameter(n)) for (const name of callerParamNames(n)) tainted.add(name)
    else if (ts.isVariableDeclaration(n) && n.initializer
      && (refsTainted(n.initializer) || isRawRequestPayload(n.initializer.getText(sf)))) bindingNames(n.name, tainted)
    if (ts.isExpressionStatement(n) && n.getStart(sf) > windowText.length) target = n.expression
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return target !== undefined && isCallerInputRef(target, tainted)
}


/** Nested relation-write target object: `rel: { connect: {...} | [{...}] }`, `set: ...`, `connectOrCreate: { where: {...} }`. */
function relationWriteTarget(rel: ts.ObjectLiteralExpression): ts.ObjectLiteralExpression | undefined {
  for (const p of rel.properties) {
    const k = memberKey(p), v = memberValue(p)
    if (!v || (k !== 'connect' && k !== 'set' && k !== 'connectOrCreate')) continue
    const target = ts.isArrayLiteralExpression(v) ? v.elements.find(ts.isObjectLiteralExpression) : v
    if (!target || !ts.isObjectLiteralExpression(target)) continue
    const where = k === 'connectOrCreate' ? propOf(target, 'where') : undefined
    return where && ts.isObjectLiteralExpression(where) ? where : target
  }
  return undefined
}

function secondaryFkBindings(
  ctx: FileCtx, model: string, data: ts.ObjectLiteralExpression | undefined, line: number, symbol: string, windowText: string,
  dtoKeys: readonly string[] = [],
): void {
  const flagged: string[] = []
  for (const key of dtoKeys) {
    const stem = fieldStem(key)
    if (isFkLikeField(key) && isSecondaryFkStem(stem, ctx.keys) && !verifiedSecondaryReference(windowText, stem, key)) flagged.push(key)
  }
  const members: ts.ObjectLiteralElementLike[] = []
  if (data) walk(data, n => { if (ts.isObjectLiteralExpression(n)) members.push(...n.properties) })
  // Nested relation writes: `rel: { connect: { id } }` plus `connect: [{ id }]`, `set: [...]`, `connectOrCreate: {...}`.
  for (const p of members) {
    const rel = memberKey(p), v = memberValue(p)
    const target = rel && v && ts.isObjectLiteralExpression(v) ? relationWriteTarget(v) : undefined
    if (!rel || !target || !isSecondaryFkStem(fieldStem(rel), ctx.keys)) continue
    const values = target.properties.flatMap(m => { const e = memberValue(m); return e ? [e.getText()] : [] })
    if (!values.some(t => callerValue(t, windowText))) continue
    if (!flagged.includes(rel) && !verifiedSecondaryReference(windowText, fieldStem(rel), `${rel}Id`)) flagged.push(rel)
  }
  for (const p of members) {
    const key = memberKey(p), v = memberValue(p)
    if (!key || !v || ts.isObjectLiteralExpression(v) || !isFkLikeField(key) || flagged.includes(key)) continue
    const stem = fieldStem(key)
    if (!isSecondaryFkStem(stem, ctx.keys)) continue
    if (callerValue(v.getText(), windowText) && !verifiedSecondaryReference(windowText, stem, key)) flagged.push(key)
  }
  if (flagged.length === 0) return
  ctx.obligations.push({
    id: obligationId('unverified_secondary_fk_binding', ctx.f.rel, line, model), language: 'typescript', kind: 'unverified_secondary_fk_binding', model,
    file: ctx.f.rel, line, enclosingSymbol: symbol, missingPredicates: [], secondaryFkFields: flagged.slice(0, 6), severityHint: 'high',
    summary: `${model} write in ${symbol} binds caller-supplied ${flagged.slice(0, 3).join(', ')} without verifying the referenced object belongs to the caller's tenant`.slice(0, 220),
  })
}

/** `prisma.<model>.<op>({ where, data })` (any client receiver: `tx.<model>.<op>`, `this.db.<model>.<op>`). */
function prismaAccess(ctx: FileCtx, c: ts.CallExpression): void {
  const callee = c.expression
  if (!ts.isPropertyAccessExpression(callee) || !Object.hasOwn(PRISMA_OPS, callee.name.text)) return
  const recv = callee.expression
  if (!ts.isPropertyAccessExpression(recv) || !ctx.keys.models.has(recv.name.text.toLowerCase())) return
  const op = callee.name.text, first = c.arguments[0], where = propOf(first, 'where'), data = propOf(first, 'data')
  emitAccess(ctx, {
    model: recv.name.text, op, opKind: PRISMA_OPS[op]!, pos: callee.name.getStart(ctx.sf), rowVar: rowVarOf(c),
    filter: where && ts.isObjectLiteralExpression(where) ? filterOf(where, undefined) : undefined,
    data: data ? dataArg(data) : op === 'update' ? { kind: 'expr', text: argsText(c) } : undefined,
  })
}

/** TypeORM repository variable -> entity bindings, plus the tenant scope key of scoped manager wrappers. */
interface TypeormRepos { readonly entityOf: Map<string, string>; readonly scopeOf: Map<string, string> }
function typeormRepos(sf: ts.SourceFile): TypeormRepos {
  const typed = new Map<string, string>(), fromGetter = new Map<string, string>()
  const injected = new Map<string, string>(), scoped = new Map<string, string>()
  const scopeOf = new Map<string, string>()
  walk(sf, n => {
    // `repo: Repository<Entity>` (property, parameter, variable or signature).
    const typedSlot = ts.isPropertyDeclaration(n) || ts.isParameter(n) || ts.isVariableDeclaration(n) || ts.isPropertySignature(n)
    if (typedSlot && ts.isIdentifier(n.name)) {
      const t = n.type
      const isRepo = t && ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) && t.typeName.text === 'Repository'
      if (isRepo && t.typeArguments?.length === 1) {
        const arg = t.typeArguments[0]!
        if (ts.isTypeReferenceNode(arg) && ts.isIdentifier(arg.typeName)) typed.set(n.name.text, arg.typeName.text)
      }
      // `@InjectRepository(Entity) private readonly repo: CustomRepo` binds the variable to the entity.
      if (!ts.isPropertySignature(n) && !ts.isVariableDeclaration(n)) {
        for (const d of ts.getDecorators(n) ?? []) {
          const e = d.expression
          const entity = ts.isCallExpression(e) && calleeName(e) === 'InjectRepository' ? e.arguments[0] : undefined
          if (entity && ts.isIdentifier(entity)) injected.set(n.name.text, entity.text)
        }
      }
    }
    // `repo = [x.]getRepository(Entity)` and wrappers `repo = await mgr.getRepository[ForWorkspace](workspaceId, 'entity' | Entity)`:
    // the latter are scoped by their tenant argument at the source (the scope key joins the filter), unscoped without one.
    const assign = ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer ? { name: n.name.text, rhs: n.initializer }
      : ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && (ts.isIdentifier(n.left) || ts.isPropertyAccessExpression(n.left))
        ? { name: ts.isIdentifier(n.left) ? n.left.text : n.left.name.text, rhs: n.right } : undefined
    const call = assign ? unwrap(assign.rhs) : undefined
    if (!assign || !call || !ts.isCallExpression(call)) return
    const fn = calleeName(call) ?? '', [a0, a1] = call.arguments
    if (fn === 'getRepository' && call.arguments.length === 1 && a0 && ts.isIdentifier(a0)) fromGetter.set(assign.name, a0.text)
    else if (fn.startsWith('getRepository') && ts.isPropertyAccessExpression(call.expression) && call.arguments.length === 2 && a0 && a1
      && (ts.isIdentifier(a1) || isStringish(a1))) {
      scoped.set(assign.name, a1.text)
      const scopeKey = identifiersIn(a0.getText(sf)).reverse().find(id => tenantStemOf(id) !== undefined)
      if (scopeKey) scopeOf.set(assign.name, scopeKey)
    }
  })
  return { entityOf: new Map([...typed, ...fromGetter, ...injected, ...scoped]), scopeOf }
}

/** `repo.<op>(...)`: `findOneBy({...})` / `update({...}, patch)` take the filter; `findOne({ where })`; `delete(id)` is id-only. */
function typeormAccess(ctx: FileCtx, repos: TypeormRepos, c: ts.CallExpression): void {
  const callee = c.expression, recv = receiverName(c)
  if (!ts.isPropertyAccessExpression(callee) || !recv || !Object.hasOwn(TYPEORM_OPS, callee.name.text)) return
  const entity = repos.entityOf.get(recv.text)
  if (!entity) return
  const op = callee.name.text, [first, second] = c.arguments, scope = repos.scopeOf.get(recv.text)
  const whereWrapped = op === 'findOne' || op === 'findOneOrFail' || op === 'find'
  const where = whereWrapped ? propOf(first, 'where') : first && ts.isObjectLiteralExpression(first) ? first : undefined
  const filter = where && ts.isObjectLiteralExpression(where) ? filterOf(where, scope)
    : op === 'save' || whereWrapped ? undefined
      : { keys: ['id', ...(scope ? [scope] : [])], values: ['id', ...(scope ? [scope] : [])] }
  const saved = propOf(first, 'data')
  const data = op === 'update' ? (second ?? first) : op === 'save' ? saved : undefined
  emitAccess(ctx, {
    model: entity, op, opKind: TYPEORM_OPS[op]!, pos: recv.getStart(ctx.sf), rowVar: rowVarOf(c), filter,
    data: data ? dataArg(data) : op === 'save' ? { kind: 'expr', text: argsText(c) } : undefined,
  })
}

/** `repo.createQueryBuilder('a').where('a.id = :id', { id }).andWhere(...)` -> one PK-read site over the filtered columns. */
function queryBuilderAccess(ctx: FileCtx, repos: TypeormRepos, c: ts.CallExpression): void {
  const recv = receiverName(c), entity = recv ? repos.entityOf.get(recv.text) : undefined
  if (!recv || !entity || calleeName(c) !== 'createQueryBuilder') return
  const cols: string[] = [], methods: string[] = []
  // Climb the fluent chain `<qb>.m(...)` built on this call.
  const chained = (e: ts.Expression): ts.CallExpression | undefined => {
    const m = e.parent, call = m.parent
    return ts.isPropertyAccessExpression(m) && ts.isCallExpression(call) && call.expression === m ? call : undefined
  }
  for (let top: ts.Expression = c, call = chained(c); call; top = call, call = chained(call)) {
    const name = (top.parent as ts.PropertyAccessExpression).name.text, sql = call.arguments[0]
    methods.push(name)
    // Columns are the `alias.column` operands of the SQL predicate string (`'a.id = :id'` -> id).
    if ((name === 'where' || name === 'andWhere') && isStringish(sql))
      for (let i = sql.text.indexOf('.'); i >= 0; i = sql.text.indexOf('.', i + 1)) {
        const id = identifierAt(sql.text, i + 1)
        if (id) cols.push(id)
      }
  }
  if (cols.length === 0) return
  const op = methods.includes('delete') ? 'delete' : methods.includes('update') ? 'update' : 'findOne'
  const scope = repos.scopeOf.get(recv.text), keys = [...cols, ...(scope ? [scope] : [])]
  const pos = recv.getStart(ctx.sf)
  emitAccess(ctx, { model: entity, op, opKind: TYPEORM_OPS[op]!, pos, rowVar: undefined, filter: { keys, values: keys }, data: undefined })
}

/** Drizzle `db.select().from(t).where(...)` / `db.update(t).set(...).where(...)` / `db.delete(t).where(...)` over a tenant table. */
function drizzleAccess(ctx: FileCtx, c: ts.CallExpression): void {
  const callee = c.expression
  if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'where') return
  let table: string | undefined, op: Op = 'read'
  for (let cur: ts.Expression = callee.expression; ;) {
    cur = unwrap(cur)
    if (ts.isCallExpression(cur)) {
      const fn = calleeName(cur), arg = cur.arguments[0]
      if ((fn === 'from' || fn === 'update' || fn === 'delete') && cur.arguments.length === 1 && arg && ts.isIdentifier(arg)) {
        table = arg.text
        op = fn === 'delete' ? 'delete' : fn === 'update' ? 'write' : 'read'
      }
      cur = cur.expression
    } else if (ts.isPropertyAccessExpression(cur)) cur = cur.expression
    else break
  }
  const info = table ? ctx.keys.models.get(table.toLowerCase()) : undefined
  if (!table || !info) return
  const cols: string[] = []
  for (const a of c.arguments) {
    walk(a, n => {
      if (ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === table) cols.push(n.name.text)
    })
  }
  const line = ctx.at(callee.name.getStart(ctx.sf)), sym = enclosingSymbolAt(ctx.lines, line, 'js'), stems = tenantStemsOfNames(cols)
  ctx.sites.push({ model: info.model, file: ctx.f.rel, line, enclosingSymbol: sym.name, op, language: 'typescript',
    tenantPredicates: stems })
  // Parameter-bound: only a check consuming a `.where(...)` value or the fetched row (`const [row] = await ...`) counts.
  const bound = new Set([...c.arguments.flatMap(valueIdentifiers), ...rowNamesOf(c)].filter(id => id !== table))
  if (info.tenantKeys.length > 0 && stems.length === 0 && hasIdPredicate(cols)
    && !hasPostFetchTenantCheck(ctx.lines, 'typescript', sym.line, line, undefined, bound)) {
    ctx.obligations.push({
      id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model), language: 'typescript', kind: 'unscoped_entity_lookup',
      model: info.model, file: ctx.f.rel, line, enclosingSymbol: sym.name, missingPredicates: tenantFieldNames(info), secondaryFkFields: [],
      severityHint: op === 'read' ? 'medium' : 'high',
      summary: `drizzle ${op} on tenant-scoped ${info.model} by id in ${sym.name} without a ${
        info.tenantKeys.slice(0, 2).join('/')} predicate`.slice(0, 220),
    })
  }
}

/** Cheap text prefilter: only files that can hold a Prisma / TypeORM / Drizzle access are parsed. */
const mayAccessOrm = (text: string): boolean =>
  text.includes('Repository') || text.includes('.where(') || Object.keys(PRISMA_OPS).some(op => text.includes(`.${op}(`))

function scanFile(ctx: FileCtx): void {
  const repos = typeormRepos(ctx.sf)
  walk(ctx.sf, n => {
    if (!ts.isCallExpression(n)) return
    prismaAccess(ctx, n)
    if (repos.entityOf.size > 0) { queryBuilderAccess(ctx, repos, n); typeormAccess(ctx, repos, n) }
    drizzleAccess(ctx, n)
  })
}

export const tsPrismaTypeormAdapter: OrmObligationAdapter = {
  id: 'ts-prisma-typeorm-drizzle',
  language: 'typescript',
  sourceExts: [...JS_EXTS, '.prisma'],
  inferSchemaTenantKeys(_repoRoot: string, index: RepoSourceIndex): readonly TenantModelInfo[] {
    const out: TenantModelInfo[] = []
    for (const f of index.files) {
      if (f.ext === '.prisma') { out.push(...prismaModels(f)); continue }
      if (!JS_EXTS.has(f.ext) || (!f.text.includes('@Entity(') && !f.text.includes('Table('))) continue
      out.push(...jsSchemaModels(f, lineIndexer(f.text)))
    }
    return out
  },
  collectObligations(_repoRoot: string, keys: SchemaTenantKeys, index: RepoSourceIndex, budgets: DataAccessObligationScanBudgets): AdapterObligationResult {
    const obligations: DataAccessObligation[] = [], sites: OrmAccessSite[] = []
    let dropped = 0
    if (keys.models.size === 0) return { obligations, sites, obligationsDropped: dropped }
    for (const f of index.files) {
      if (!JS_EXTS.has(f.ext) || !mayAccessOrm(f.text)) continue
      const before = obligations.length, sf = parseJs(f)
      const ctx: FileCtx = {
        f, sf, lines: f.text.split('\n'), at: lineIndexer(f.text), keys, tainted: looseSchemaTaint(sf), obligations, sites, budgets,
      }
      scanFile(ctx)
      dropped += clipFileObligations(obligations, before, budgets.maxSitesPerFile)
    }
    return { obligations, sites, obligationsDropped: dropped }
  },
}
