/**
 * v10 polyglot ORM obligation adapters (Day-1 parity beyond TS / Python), read from the shared polyglot syntax IR
 * (the session's one grammar parse per file):
 *   - Ruby / ActiveRecord: `create_table` blocks + record-class `belongs_to`, bare-constant `Model.find` / `find_by` /
 *     `where` lookups, strong-params `permit!` and permitted secondary FK attributes;
 *   - Go / GORM: model structs, `db.First(&x, id)` / `Where(...).First` / `Delete` / `Updates` chains, request binding
 *     (`ShouldBindJSON` / `Decode`) straight into a persisted model;
 *   - Java / JPA (Spring Data): `@Entity` classes, `Repository<T, ID>` interfaces, `findById` / `deleteById` and derived
 *     `findBy...And...` queries, `@RequestBody <Entity>` binding.
 * Comments and string literals never carry structure; files that did not lower (including Kotlin, which has no grammar)
 * contribute nothing and are counted unparsed by the pass (fail closed). No execution.
 */
import type { DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import type { Arg, Expr, ParsedSyntaxFile } from '../../syntax/polyglot-ir.ts'
import {
  clipFileObligations,
  enclosingSymbolAt,
  fieldStem,
  hasIdPredicate,
  identifierAt,
  isFkLikeField,
  isSecondaryFkStem,
  lineIndexer,
  obligationId,
  tenantFieldNames,
  tenantStemOf,
  tenantStemsOfNames,
  type AdapterObligationResult,
  type DataAccessObligation,
  type ObligationLanguage,
  type ObligationSyntaxOf,
  type OrmAccessSite,
  type OrmObligationAdapter,
  type RepoSourceFile,
  type RepoSourceIndex,
  type SchemaTenantKeys,
  type SymbolStyle,
  type TenantModelInfo,
} from '../data-access-obligations.ts'
import { hasPostFetchTenantCheck, irLookupBoundNames } from '../post-fetch-guard-shape.ts'
import { exprsIn } from '../../syntax/taint.ts'
import {
  ormIrChain,
  ormIrExprs,
  ormIrFunctions,
  ormIrIsTypeName,
  ormIrLiteralName,
  ormIrPath,
  ormIrReceiverName,
  ormIrSourceOf,
  ormIrStatements,
  ormIrTypeDecls,
  ormIrCalleeName,
  ormIrLastDotted,
} from './php-eloquent-syntax.ts'
import { phpLaravelEloquentAdapter } from './php-laravel-eloquent.ts'

type Op = OrmAccessSite['op']
type CallExpr = Extract<Expr, { kind: 'call' }>

function modelInfo(
  model: string,
  language: ObligationLanguage,
  file: string,
  line: number,
  fields: readonly string[],
): TenantModelInfo {
  const tenantKeys = [
    ...new Set(
      fields
        .map(f =>
          isFkLikeField(f) || fieldStem(f) === f.toLowerCase() ? tenantStemOf(f) : undefined,
        )
        .filter((s): s is string => !!s),
    ),
  ]
  return { model, language, file, line, tenantKeys, fkFields: fields.filter(isFkLikeField) }
}

interface ScanCtx {
  readonly f: RepoSourceFile
  readonly sf: ParsedSyntaxFile
  readonly lines: readonly string[]
  readonly at: (i: number) => number
  readonly keys: SchemaTenantKeys
  readonly language: ObligationLanguage
  readonly style: SymbolStyle
  readonly obligations: DataAccessObligation[]
  readonly sites: OrmAccessSite[]
}

/** Record one access site and, when a tenant-scoped model is pinned by id with no tenant predicate, an obligation. */
function access(
  ctx: ScanCtx,
  model: string,
  op: string,
  opKind: Op,
  idx: number,
  names: readonly string[],
  pkOnly: boolean,
  calls: readonly CallExpr[],
): void {
  const info = ctx.keys.models.get(model.toLowerCase())
  if (!info) return
  const line = ctx.at(idx),
    sym = enclosingSymbolAt(ctx.lines, line, ctx.style),
    stems = tenantStemsOfNames(names)
  ctx.sites.push({
    model: info.model,
    file: ctx.f.rel,
    line,
    enclosingSymbol: sym.name,
    op: opKind,
    language: ctx.language,
    tenantPredicates: stems,
  })
  if (
    info.tenantKeys.length === 0 ||
    stems.length > 0 ||
    !(pkOnly || hasIdPredicate(names)) ||
    hasPostFetchTenantCheck(
      ctx.lines,
      ctx.sf,
      sym.line,
      line,
      undefined,
      irLookupBoundNames(ctx.sf, calls),
    )
  )
    return
  ctx.obligations.push({
    id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model),
    language: ctx.language,
    kind: 'unscoped_entity_lookup',
    model: info.model,
    file: ctx.f.rel,
    line,
    enclosingSymbol: sym.name,
    missingPredicates: tenantFieldNames(info),
    secondaryFkFields: [],
    severityHint: opKind === 'read' ? 'medium' : 'high',
    summary:
      `${op} on tenant-scoped ${info.model} by id in ${sym.name} without a ${tenantFieldNames(info).slice(0, 2).join('/')} predicate`.slice(
        0,
        220,
      ),
  })
}

function emit(
  ctx: ScanCtx,
  kind: DataAccessObligation['kind'],
  model: string,
  idx: number,
  severity: DataAccessObligation['severityHint'],
  fks: readonly string[],
  what: string,
): void {
  const line = ctx.at(idx),
    sym = enclosingSymbolAt(ctx.lines, line, ctx.style),
    label = ctx.keys.models.get(model.toLowerCase())?.model ?? model
  ctx.obligations.push({
    id: obligationId(kind, ctx.f.rel, line, label),
    language: ctx.language,
    kind,
    model: label,
    file: ctx.f.rel,
    line,
    enclosingSymbol: sym.name,
    missingPredicates: [],
    secondaryFkFields: fks.slice(0, 6),
    severityHint: severity,
    summary: `${what} (${label}) in ${sym.name}`.slice(0, 220),
  })
}

const capitalize = (s: string): string => (s ? s[0]!.toUpperCase() + s.slice(1) : s)
const singular = (s: string): string => {
  if (s.endsWith('ies')) return `${s.slice(0, -3)}y`
  return s.endsWith('ses') ? s.slice(0, -2) : s.endsWith('s') ? s.slice(0, -1) : s
}
const camelModel = (snake: string): string => snake.split('_').map(capitalize).join('')
const isIdentifier = (s: string): boolean => s.length > 0 && identifierAt(s, 0) === s
/** Offset of a call's method-name token (its line is the access-site line). */
const callNameOffset = (c: CallExpr): number =>
  ormIrChain(c).hops.at(-1)?.offset ?? c.span.startOffset

// ---- Ruby / ActiveRecord ---------------------------------------------------------------------------------------------

const RUBY_RECORD_BASES: readonly string[] = ['ApplicationRecord', 'ActiveRecord.Base']

/** Columns of a `create_table ... do |t|` block: `t.references :x` / `t.belongs_to :x` -> `x_id`, `t.<type> "col"` -> `col`. */
function rubyColumns(block: Expr): string[] {
  const t = block.kind === 'func' ? block.params[0]?.name : undefined,
    fields: string[] = []
  if (!t) return fields
  for (const e of exprsIn(block)) {
    if (
      e.kind !== 'call' ||
      e.callee.kind !== 'member' ||
      e.callee.object.kind !== 'ident' ||
      e.callee.object.name !== t
    )
      continue
    const col = ormIrLiteralName(e.args[0]?.value)
    if (!col || e.args[0]?.value.kind === 'ident') continue
    fields.push(
      e.callee.property === 'references' || e.callee.property === 'belongs_to' ? `${col}_id` : col,
    )
  }
  return fields
}

/** `belongs_to :x` in a record-class body (the IR keeps class-body calls opaque; read from the node's own span). */
function rubyBelongsTo(f: RepoSourceFile, m: ParsedSyntaxFile['decls'][number]): string[] {
  if (m.kind !== 'opaque' || m.grammarType !== 'call') return []
  const text = ormIrSourceOf(f, m.span).trim()
  if (!text.startsWith('belongs_to')) return []
  let rest = text.slice('belongs_to'.length).trimStart()
  if (rest.startsWith('(')) rest = rest.slice(1).trimStart()
  const name = rest.startsWith(':') ? identifierAt(rest, 1) : ''
  return name ? [`${name}_id`] : []
}

function rubyModels(f: RepoSourceFile, sf: ParsedSyntaxFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = []
  for (const e of ormIrExprs(sf)) {
    if (e.kind !== 'call' || e.callee.kind !== 'ident' || e.callee.name !== 'create_table') continue
    const table = e.args[0]?.value.kind === 'ident' ? undefined : ormIrLiteralName(e.args[0]?.value)
    if (!table) continue
    const block = e.args.map(a => a.value).find(v => v.kind === 'func')
    out.push(
      modelInfo(
        camelModel(singular(table)),
        'ruby',
        f.rel,
        e.span.startLine,
        block ? rubyColumns(block) : [],
      ),
    )
  }
  for (const d of ormIrTypeDecls(sf)) {
    if (
      d.form !== 'class' ||
      !d.bases.some(b => RUBY_RECORD_BASES.includes(ormIrPath(b)?.join('.') ?? ''))
    )
      continue
    out.push(
      modelInfo(
        d.name,
        'ruby',
        f.rel,
        d.span.startLine,
        d.members.flatMap(m => rubyBelongsTo(f, m)),
      ),
    )
  }
  return out
}

const RUBY_FINDERS: Readonly<Record<string, Op>> = {
  find: 'read',
  find_by: 'read',
  'find_by!': 'read',
  find_sole_by: 'read',
  where: 'read',
  destroy: 'delete',
  delete: 'delete',
  update: 'write',
}
const RUBY_PK_FINDERS: readonly string[] = ['find', 'destroy', 'delete', 'update']

/** Hash keys of finder arguments: `key: v` and `:key => v`, any depth. */
function rubyKeyNames(args: readonly Arg[]): string[] {
  const names: string[] = []
  for (const e of args.flatMap(a => exprsIn(a.value))) {
    if (e.kind !== 'binary') continue
    if (e.op === ':' && e.left.kind === 'string') names.push(e.left.value)
    else if (e.op === '=>' && e.left.kind === 'symbol') names.push(e.left.name)
  }
  return names
}

/** Model of `params.require(:model)`, else `undefined`. */
function requiredParamsModel(e: Expr): string | undefined {
  if (e.kind !== 'call' || e.callee.kind !== 'member' || e.callee.property !== 'require')
    return undefined
  const recv = e.callee.object
  if (recv.kind !== 'ident' || recv.name !== 'params') return undefined
  const name = e.args[0]?.value.kind === 'ident' ? undefined : ormIrLiteralName(e.args[0]?.value)
  return name ? camelModel(name) : undefined
}

function scanRuby(ctx: ScanCtx): void {
  for (const e of ormIrExprs(ctx.sf)) {
    if (e.kind === 'member' && e.property === 'permit!') {
      const model = requiredParamsModel(e.object)
      if (model)
        emit(
          ctx,
          'permissive_schema_mass_assignment',
          model,
          e.span.startOffset,
          'high',
          [],
          'strong params permit! accepts every request attribute',
        )
      else if (e.object.kind === 'ident' && e.object.name === 'params')
        emit(
          ctx,
          'permissive_schema_mass_assignment',
          'Model',
          e.span.startOffset,
          'high',
          [],
          'params.permit! accepts every request attribute',
        )
      continue
    }
    if (e.kind !== 'call' || e.callee.kind !== 'member') continue
    const { object, property } = e.callee
    if (
      object.kind === 'ident' &&
      ormIrIsTypeName(object.name) &&
      Object.hasOwn(RUBY_FINDERS, property)
    ) {
      access(
        ctx,
        object.name,
        property,
        RUBY_FINDERS[property]!,
        e.span.startOffset,
        rubyKeyNames(e.args),
        RUBY_PK_FINDERS.includes(property),
        [e],
      )
      continue
    }
    const model = property === 'permit' ? requiredParamsModel(object) : undefined
    if (!model) continue
    const permitted = e.args
      .flatMap(a => exprsIn(a.value))
      .flatMap(x => (x.kind === 'symbol' ? [x.name] : []))
    const fks = permitted.filter(p => isFkLikeField(p) && isSecondaryFkStem(fieldStem(p), ctx.keys))
    if (fks.length > 0)
      emit(
        ctx,
        'unverified_secondary_fk_binding',
        model,
        e.span.startOffset,
        'medium',
        fks,
        `strong params permit caller-supplied ${fks.join(', ')} without a tenant ownership check`,
      )
  }
}

// ---- Go / GORM -------------------------------------------------------------------------------------------------------

/** Named type of a Go type expression as written (`*pkg.T` -> `T`), else `undefined` (slices, maps, generics). */
function goTypeName(typeText: string): string | undefined {
  const name = ormIrLastDotted(typeText.startsWith('*') ? typeText.slice(1) : typeText)
  return isIdentifier(name) && ormIrIsTypeName(name) ? name : undefined
}

function goModels(f: RepoSourceFile, sf: ParsedSyntaxFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = []
  for (const d of ormIrTypeDecls(sf)) {
    if (d.form !== 'struct') continue
    const fields = d.members.flatMap(m =>
      m.kind === 'variable' && ormIrIsTypeName(m.name) ? [m.name] : [],
    )
    if (!ormIrSourceOf(f, d.span).includes('gorm') && !fields.some(isFkLikeField)) continue
    out.push(modelInfo(d.name, 'go', f.rel, d.span.startLine, fields))
  }
  return out
}

const GO_OPS: Readonly<Record<string, Op>> = {
  First: 'read',
  Take: 'read',
  Last: 'read',
  Find: 'read',
  Delete: 'delete',
  Updates: 'write',
  Update: 'write',
  Save: 'write',
}
const GO_PK_OPS: readonly string[] = ['First', 'Take', 'Last', 'Delete', 'Find']
const GO_BINDERS: readonly string[] = ['ShouldBindJSON', 'ShouldBind', 'BindJSON', 'Bind', 'Decode']
const GO_PERSISTERS: readonly string[] = ['Save', 'Create', 'Updates']
/** Bind-to-persist window after a request bind (source characters). */
const GO_BIND_PERSIST_WINDOW_CHARS = 4_000

/** Model type of a constructed value: `&T{}`, `T{}`, `new(T)`. */
function goConstructed(e: Expr): string | undefined {
  const v = e.kind === 'unary' && e.op === '&' ? e.operand : e
  if (v.kind === 'new') return goTypeName(v.typeText)
  if (v.kind === 'call' && v.callee.kind === 'ident' && v.callee.name === 'new' && v.args[0]) {
    const t = ormIrPath(v.args[0].value)
    return t ? goTypeName(t.join('.')) : undefined
  }
  return undefined
}

/** Local / package variable -> model type (`var x T`, `x := &T{}`, `x := new(T)`). */
function goVarTypes(sf: ParsedSyntaxFile): Map<string, string> {
  const out = new Map<string, string>()
  const bodies = [
    sf.topLevel,
    ...ormIrFunctions(sf).map(fn => fn.body ?? []),
    ...ormIrExprs(sf).flatMap(e => (e.kind === 'func' ? [e.body] : [])),
  ]
  const stmts = bodies.flatMap(b => ormIrStatements(b))
  const vars = [...sf.decls, ...stmts.flatMap(s => (s.kind === 'decl' ? [s.decl] : []))]
  for (const d of vars) {
    if (d.kind !== 'variable') continue
    const t =
      d.typeText !== null ? goTypeName(d.typeText) : d.value ? goConstructed(d.value) : undefined
    if (t) out.set(d.name, t)
  }
  for (const s of stmts) {
    const target = s.kind === 'assign' ? s.targets[0] : undefined
    const t = s.kind === 'assign' ? goConstructed(s.value) : undefined
    if (target?.kind === 'ident' && t) out.set(target.name, t)
  }
  return out
}

/** Capitalized keys of a keyed composite literal (`T{TeamID: x}`; the IR keeps the elements opaque). */
function goCompositeKeys(f: RepoSourceFile, e: Extract<Expr, { kind: 'new' }>): string[] {
  const text = ormIrSourceOf(f, e.span),
    open = text.indexOf('{'),
    close = text.lastIndexOf('}')
  if (open < 0 || close <= open) return []
  return text
    .slice(open + 1, close)
    .split(',')
    .flatMap(part => {
      const key = part.slice(0, Math.max(0, part.indexOf(':'))).trim()
      return isIdentifier(key) && ormIrIsTypeName(key) ? [key] : []
    })
}

/** Word tokens of a column / condition string (`"team_id = ? AND id = ?"` -> `team_id`, `AND`, `id`). */
function wordsOf(text: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of text) {
    if (
      (ch >= 'a' && ch <= 'z') ||
      (ch >= 'A' && ch <= 'Z') ||
      (ch >= '0' && ch <= '9') ||
      ch === '_'
    )
      cur += ch
    else if (cur) {
      out.push(cur)
      cur = ''
    }
  }
  if (cur) out.push(cur)
  return out
}

function scanGo(ctx: ScanCtx): void {
  const vars = goVarTypes(ctx.sf),
    exprs = ormIrExprs(ctx.sf)
  const modelOf = (e: Expr | undefined): string | undefined => {
    if (!e) return undefined
    const built = goConstructed(e)
    if (built) return built
    const root = ormIrPath(e)?.[0]
    return root ? vars.get(root) : undefined
  }
  const persists = exprs.flatMap(e =>
    e.kind === 'call' &&
    GO_PERSISTERS.includes(ormIrCalleeName(e) ?? '') &&
    e.args[0]?.value.kind === 'ident'
      ? [{ at: e.span.startOffset, v: e.args[0].value.name }]
      : [],
  )
  for (const e of exprs) {
    if (e.kind !== 'call') continue
    const op = ormIrCalleeName(e) ?? ''
    if (e.callee.kind === 'member' && Object.hasOwn(GO_OPS, op)) {
      const chain = ormIrChain(e).hops.flatMap(h => (h.call ? [h.call] : []))
      const modelCall = chain.find(c => ormIrCalleeName(c) === 'Model')?.args[0]?.value
      const model =
        modelOf(e.args[0]?.value) ??
        (modelCall ? (modelOf(modelCall) ?? ormIrPath(modelCall)?.[0]) : undefined)
      if (!model) continue
      const argExprs = chain.flatMap(c => c.args.flatMap(a => exprsIn(a.value)))
      const cols = argExprs.flatMap(x => (x.kind === 'string' ? wordsOf(x.value) : []))
      const keysLit = argExprs.flatMap(x => (x.kind === 'new' ? goCompositeKeys(ctx.f, x) : []))
      access(
        ctx,
        model,
        op,
        GO_OPS[op]!,
        callNameOffset(e),
        [...cols, ...keysLit],
        GO_PK_OPS.includes(op) && e.args.length >= 2,
        chain,
      )
      continue
    }
    const bound =
      GO_BINDERS.includes(op) && e.args.length === 1 && e.args[0]!.value.kind === 'ident'
        ? e.args[0]!.value.name
        : undefined
    const model = bound ? vars.get(bound) : undefined
    if (!bound || !model || !ctx.keys.models.has(model.toLowerCase())) continue
    const at = e.span.startOffset
    if (
      !persists.some(p => p.v === bound && p.at > at && p.at - at <= GO_BIND_PERSIST_WINDOW_CHARS)
    )
      continue
    const fks = (ctx.keys.models.get(model.toLowerCase())?.fkFields ?? []).filter(fk =>
      isSecondaryFkStem(fieldStem(fk), ctx.keys),
    )
    emit(
      ctx,
      'permissive_schema_mass_assignment',
      model,
      callNameOffset(e),
      'high',
      fks,
      'request body bound directly into a persisted GORM model',
    )
  }
}

// ---- Java / JPA -------------------------------------------------------------------------------------------------------

const JPA_REPOSITORY_BASES: readonly string[] = [
  'JpaRepository',
  'CrudRepository',
  'PagingAndSortingRepository',
  'MongoRepository',
  'ReactiveCrudRepository',
  'ListCrudRepository',
]
const JAVA_ID_METHODS: readonly string[] = [
  'findById',
  'getById',
  'getReferenceById',
  'getOne',
  'deleteById',
  'existsById',
]
const DERIVED_SUFFIX_WORDS: readonly (readonly string[])[] = [
  ['Ignore', 'Case'],
  ['In'],
  ['Equals'],
]

/** `@JoinColumn(name = "x")` column of one field, else `undefined`. */
function joinColumnOf(
  m: Extract<ParsedSyntaxFile['decls'][number], { kind: 'variable' }>,
): string | undefined {
  for (const a of m.annotations) {
    if (ormIrLastDotted(a.name) !== 'JoinColumn') continue
    for (const arg of a.args) {
      const v = arg.value
      if (arg.name === 'name' && v.kind === 'string') return v.value
      if (
        v.kind === 'binary' &&
        v.op === '=' &&
        v.left.kind === 'ident' &&
        v.left.name === 'name' &&
        v.right.kind === 'string'
      )
        return v.right.value
    }
  }
  return undefined
}

function javaEntities(f: RepoSourceFile, sf: ParsedSyntaxFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = []
  for (const d of ormIrTypeDecls(sf)) {
    if (d.form !== 'class' || !d.annotations.some(a => ormIrLastDotted(a.name) === 'Entity'))
      continue
    const fields = d.members.flatMap(m => {
      if (m.kind !== 'variable') return []
      const join = joinColumnOf(m)
      return join ? [m.name, join] : [m.name]
    })
    out.push(modelInfo(d.name, 'java', f.rel, d.span.startLine, fields))
  }
  return out
}

/** `interface XRepository extends JpaRepository<Entity, ID>` -> `XRepository` -> `Entity` (generic bases stay opaque). */
function javaRepositoryEntities(
  f: RepoSourceFile,
  sf: ParsedSyntaxFile,
  out: Map<string, string>,
): void {
  for (const d of ormIrTypeDecls(sf)) {
    if (d.form !== 'interface') continue
    for (const b of d.bases) {
      const text = ormIrSourceOf(f, b.span),
        lt = text.indexOf('<')
      if (lt < 0 || !JPA_REPOSITORY_BASES.includes(ormIrLastDotted(text.slice(0, lt).trim())))
        continue
      const entity = ormIrLastDotted(
        text
          .slice(lt + 1)
          .split(',')[0]!
          .trim(),
      )
      if (isIdentifier(entity)) out.set(d.name, entity)
    }
  }
}

/** Camel-case words of an identifier (`IdAndTenantId` -> `Id`, `And`, `Tenant`, `Id`). */
function camelWords(name: string): string[] {
  const out: string[] = []
  for (const ch of name) {
    if (ormIrIsTypeName(ch) || out.length === 0) out.push(ch)
    else out[out.length - 1] += ch
  }
  return out
}

/** Property names of a Spring Data derived query (`findByIdAndTenantIdIgnoreCase` -> `Id`, `TenantId`). */
function derivedQueryProperties(method: string): string[] {
  const rest = method.slice(method.indexOf('By') + 2),
    groups: string[][] = [[]]
  for (const w of camelWords(rest)) {
    if (w === 'And' || w === 'Or') groups.push([])
    else groups[groups.length - 1]!.push(w)
  }
  return groups.map(g => {
    const suffix = DERIVED_SUFFIX_WORDS.find(
      s => s.length < g.length && s.every((w, i) => g[g.length - s.length + i] === w),
    )
    return (suffix ? g.slice(0, g.length - suffix.length) : g).join('')
  })
}

const isRepositoryType = (t: string): boolean =>
  isIdentifier(t) && (t.endsWith('Repository') || t.endsWith('Repo'))
const stripRepoSuffix = (t: string): string =>
  t.slice(0, t.length - (t.endsWith('Repository') ? 'Repository'.length : 'Repo'.length))

function scanJava(ctx: ScanCtx, repoEntity: ReadonlyMap<string, string>): void {
  const vars = new Map<string, string>()
  const typed = [
    ...ormIrTypeDecls(ctx.sf).flatMap(d =>
      d.members.flatMap(m => (m.kind === 'variable' ? [{ name: m.name, type: m.typeText }] : [])),
    ),
    ...ormIrFunctions(ctx.sf).flatMap(fn =>
      fn.params.map(p => ({ name: p.name, type: p.typeText })),
    ),
  ]
  for (const { name, type } of typed)
    if (type !== null && isRepositoryType(type))
      vars.set(name, repoEntity.get(type) ?? stripRepoSuffix(type))
  for (const e of ormIrExprs(ctx.sf)) {
    if (e.kind !== 'call' || e.callee.kind !== 'member') continue
    const method = e.callee.property,
      recv = ormIrReceiverName(e.callee.object) ?? ''
    const derived =
      (method.startsWith('findBy') || method.startsWith('deleteBy')) &&
      method.length > method.indexOf('By') + 2
    if (!derived && !JAVA_ID_METHODS.includes(method)) continue
    const entity =
      vars.get(recv) ??
      (recv.endsWith('Repository') ? capitalize(stripRepoSuffix(recv)) : undefined)
    if (!entity) continue
    access(
      ctx,
      entity,
      method,
      method.startsWith('delete') ? 'delete' : 'read',
      e.span.startOffset,
      derived ? derivedQueryProperties(method) : ['id'],
      !derived,
      [e],
    )
  }
  for (const fn of ormIrFunctions(ctx.sf)) {
    for (const p of fn.params) {
      const body = p.annotations.find(a => ormIrLastDotted(a.name) === 'RequestBody')
      const info =
        body && p.typeText !== null ? ctx.keys.models.get(p.typeText.toLowerCase()) : undefined
      if (!body || !info || info.language !== 'java') continue
      emit(
        ctx,
        'permissive_schema_mass_assignment',
        info.model,
        body.span.startOffset,
        'high',
        info.fkFields.filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys)),
        'JPA @Entity bound directly from @RequestBody',
      )
    }
  }
}

// ---- adapters ---------------------------------------------------------------------------------------------------------

/** Parsed IR of each indexed file with one of `exts` (files that did not lower contribute nothing: fail closed). */
function parsedFiles(
  index: RepoSourceIndex,
  exts: readonly string[],
  syntaxOf: ObligationSyntaxOf,
  admit: (f: RepoSourceFile) => boolean = () => true,
): Array<{ f: RepoSourceFile; sf: ParsedSyntaxFile }> {
  return index.files.flatMap(f => {
    if (!exts.includes(f.ext) || !admit(f)) return []
    const sf = syntaxOf(f)
    return sf.kind === 'parsed' ? [{ f, sf }] : []
  })
}

function collectFor(
  index: RepoSourceIndex,
  keys: SchemaTenantKeys,
  budgets: DataAccessObligationScanBudgets,
  syntaxOf: ObligationSyntaxOf,
  exts: readonly string[],
  scan: (ctx: ScanCtx) => void,
  language: ObligationLanguage,
  style: SymbolStyle,
): AdapterObligationResult {
  const obligations: DataAccessObligation[] = [],
    sites: OrmAccessSite[] = []
  let dropped = 0
  if (keys.models.size === 0) return { obligations, sites, obligationsDropped: dropped }
  for (const { f, sf } of parsedFiles(index, exts, syntaxOf)) {
    const before = obligations.length
    scan({
      f,
      sf,
      lines: f.text.split('\n'),
      at: lineIndexer(f.text),
      keys,
      language,
      style,
      obligations,
      sites,
    })
    dropped += clipFileObligations(obligations, before, budgets.maxSitesPerFile)
  }
  return { obligations, sites, obligationsDropped: dropped }
}

export const rubyActiveRecordAdapter: OrmObligationAdapter = {
  id: 'ruby-activerecord',
  language: 'ruby',
  sourceExts: ['.rb'],
  inferSchemaTenantKeys: (_repoRoot, index, syntaxOf) =>
    parsedFiles(index, ['.rb'], syntaxOf).flatMap(({ f, sf }) => rubyModels(f, sf)),
  collectObligations: (_repoRoot, keys, index, budgets, syntaxOf) =>
    collectFor(index, keys, budgets, syntaxOf, ['.rb'], scanRuby, 'ruby', 'rb'),
}

export const goGormAdapter: OrmObligationAdapter = {
  id: 'go-gorm',
  language: 'go',
  sourceExts: ['.go'],
  inferSchemaTenantKeys: (_repoRoot, index, syntaxOf) =>
    parsedFiles(index, ['.go'], syntaxOf, f => f.text.includes('struct')).flatMap(({ f, sf }) =>
      goModels(f, sf),
    ),
  collectObligations: (_repoRoot, keys, index, budgets, syntaxOf) =>
    collectFor(index, keys, budgets, syntaxOf, ['.go'], scanGo, 'go', 'go'),
}

const JPA_EXTS: readonly string[] = ['.java', '.kt']

export const javaJpaAdapter: OrmObligationAdapter = {
  id: 'java-jpa',
  language: 'java',
  sourceExts: JPA_EXTS,
  inferSchemaTenantKeys: (_repoRoot, index, syntaxOf) =>
    parsedFiles(index, JPA_EXTS, syntaxOf, f => f.text.includes('@Entity')).flatMap(({ f, sf }) =>
      javaEntities(f, sf),
    ),
  collectObligations: (_repoRoot, keys, index, budgets, syntaxOf) => {
    const repoEntity = new Map<string, string>()
    for (const { f, sf } of parsedFiles(index, JPA_EXTS, syntaxOf, x =>
      x.text.includes('Repository<'),
    ))
      javaRepositoryEntities(f, sf, repoEntity)
    return collectFor(
      index,
      keys,
      budgets,
      syntaxOf,
      JPA_EXTS,
      ctx => scanJava(ctx, repoEntity),
      'java',
      'java',
    )
  },
}

/** Every non-TS / non-Python polyglot adapter (Ruby, Go, Java, plus PHP / Laravel Eloquent from its own module), in registration order. */
export const POLYGLOT_ORM_ADAPTERS: readonly OrmObligationAdapter[] = [
  rubyActiveRecordAdapter,
  goGormAdapter,
  javaJpaAdapter,
  phpLaravelEloquentAdapter,
]
