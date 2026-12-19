/**
 * v10 Python ORM obligation adapter, read from the shared polyglot syntax IR (the session's one grammar parse per
 * file): Django (`models.Model`, `Model.objects.get/filter/...` chains, `get_object_or_404`, DRF / ModelForm
 * `fields = "__all__"`), SQLAlchemy / SQLModel / Flask-SQLAlchemy (`Column` / `mapped_column` / `ForeignKey`,
 * `session.get`, `query(...).filter_by/filter`, `select(...).where`), and Pydantic permissive models (`extra="allow"`)
 * spread into ORM writes. Comments and string literals never carry structure; files that did not lower contribute
 * nothing and are counted unparsed by the pass (fail closed). No import, no eval.
 */
import type { DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import type { Arg, Decl, Expr, ParsedSyntaxFile } from '../../syntax/polyglot-ir.ts'
import {
  clipFileObligations,
  enclosingSymbolAt,
  fieldStem,
  hasIdPredicate,
  isFkLikeField,
  isRawRequestPayload,
  isSecondaryFkStem,
  lineIndexer,
  obligationId,
  tenantFieldNames,
  tenantStemOf,
  tenantStemsOfNames,
  type AdapterObligationResult,
  type DataAccessObligation,
  type ObligationSyntaxOf,
  type OrmAccessSite,
  type OrmObligationAdapter,
  type RepoSourceFile,
  type RepoSourceIndex,
  type SchemaTenantKeys,
  type TenantModelInfo,
} from '../data-access-obligations.ts'
import {
  hasPostFetchTenantCheck,
  irLookupBoundNames,
  verifiedSecondaryReference,
} from '../post-fetch-guard-shape.ts'
import { exprsIn } from '../../syntax/taint.ts'
import {
  ormIrChain,
  ormIrExprs,
  ormIrFunctionAt,
  ormIrFunctions,
  ormIrIsTypeName,
  ormIrOutermostChains,
  ormIrPath,
  ormIrReceiverName,
  ormIrSourceOf,
  ormIrStatements,
  ormIrTypeDecls,
  type OrmIrChain,
  ormIrCalleeName,
  ormIrLastDotted,
} from './php-eloquent-syntax.ts'

type Op = OrmAccessSite['op']
type TypeDecl = Extract<Decl, { kind: 'type' }>
type CallExpr = Extract<Expr, { kind: 'call' }>
const MODEL_PARENT_TOKENS: readonly string[] = [
  'models.Model',
  'Model',
  'Base',
  'DeclarativeBase',
  'SQLModel',
  'db.Model',
  'TimeStampedModel',
  'AbstractBaseUser',
]
const FK_CALLS: readonly string[] = ['ForeignKey', 'OneToOneField', 'ParentalKey']
const FIELD_CALLS: readonly string[] = [
  'Column',
  'db.Column',
  'mapped_column',
  'Field',
  'relationship',
  'db.relationship',
  'ForeignKey',
  'OneToOneField',
  'ManyToManyField',
]
const DJANGO_OPS: Readonly<Record<string, Op>> = {
  get: 'read',
  filter: 'read',
  exclude: 'read',
  first: 'read',
  update: 'write',
  delete: 'delete',
  get_or_create: 'write',
  update_or_create: 'write',
  create: 'write',
}
const DJANGO_WRITES: readonly string[] = ['create', 'get_or_create', 'update_or_create']
const SQLA_STATEMENTS: readonly string[] = ['query', 'select', 'update', 'delete']
const PYDANTIC_DUMPS: readonly string[] = ['dict', 'model_dump']

const dottedOf = (e: Expr): string => ormIrPath(e.kind === 'index' ? e.object : e)?.join('.') ?? ''
const typeIdent = (e: Expr | undefined): string | undefined =>
  e?.kind === 'ident' && ormIrIsTypeName(e.name) ? e.name : undefined
const calleePath = (c: CallExpr): string => ormIrPath(c.callee)?.join('.') ?? ''
/** A `**mapping` argument (the IR flags `*` and `**` alike as spread; the source decides). */
const isMappingSpread = (f: RepoSourceFile, a: Arg): boolean =>
  a.spread &&
  f.text
    .slice(Math.max(0, a.value.span.startOffset - 8), a.value.span.startOffset)
    .trimEnd()
    .endsWith('**')

/** Keyword-argument names of a call, any depth (`filter(pk=1, q=Q(org=x))` -> `pk`, `q`, `org`). */
function pyKwargNames(args: readonly Arg[]): string[] {
  const out: string[] = []
  for (const a of args) {
    if (a.name !== null) out.push(a.name)
    for (const x of exprsIn(a.value))
      if (x.kind === 'call')
        for (const inner of x.args) if (inner.name !== null) out.push(inner.name)
  }
  return out
}

/**
 * Caller-supplied Python value by provenance (the IR mirror of the TS `isCallerInputRef` taint, no name vocabulary):
 * a raw request payload, or a reference path rooted at a caller-tainted name with at most one member hop
 * (`payload.env_id`, `data.get(..)`, `kwargs[..]`). Deeper paths off a tainted envelope (`request.user.org_id`) are
 * server-populated principal / context state, and untainted roots (`self`, imports, module globals) are never caller data.
 */
function pyCallerValue(f: RepoSourceFile, value: Expr, tainted: ReadonlySet<string>): boolean {
  if (isRawRequestPayload(ormIrSourceOf(f, value.span))) return true
  const inner = new Set<Expr>()
  for (const x of exprsIn(value)) {
    if ((x.kind !== 'ident' && x.kind !== 'member') || inner.has(x)) continue
    const parts = ormIrPath(x)
    if (!parts) continue
    for (let cur: Expr = x; cur.kind === 'member'; cur = cur.object) inner.add(cur.object)
    if (tainted.has(parts[0]!) && parts.length <= 2) return true
  }
  return false
}

/** Caller-tainted names at `offset`: enclosing `def` parameters (minus `self` / `cls`), then caller-fed locals before it. */
function pyCallerTaint(f: RepoSourceFile, sf: ParsedSyntaxFile, offset: number): Set<string> {
  const fn = ormIrFunctionAt(sf, offset),
    tainted = new Set<string>()
  for (const p of fn?.params ?? []) if (p.name !== 'self' && p.name !== 'cls') tainted.add(p.name)
  for (const s of ormIrStatements(fn ? (fn.body ?? []) : sf.topLevel)) {
    if (s.kind !== 'assign' || s.span.startOffset >= offset || !pyCallerValue(f, s.value, tainted))
      continue
    for (const t of s.targets.flatMap(x => (x.kind === 'list' ? x.items : [x])))
      if (t.kind === 'ident') tainted.add(t.name)
  }
  return tainted
}

function pythonModels(f: RepoSourceFile, sf: ParsedSyntaxFile): TenantModelInfo[] {
  const out: TenantModelInfo[] = []
  for (const d of ormIrTypeDecls(sf)) {
    const parents = d.bases.map(dottedOf)
    if (
      d.form !== 'class' ||
      !parents.some(p => MODEL_PARENT_TOKENS.includes(p)) ||
      parents.some(p => ormIrLastDotted(p) === 'BaseModel')
    )
      continue
    const fields: string[] = []
    for (const m of d.members) {
      if (m.kind !== 'variable' || m.value === null) continue
      const calls = exprsIn(m.value).filter((x): x is CallExpr => x.kind === 'call')
      if (
        !calls.some(c => calleePath(c).startsWith('models.') || FIELD_CALLS.includes(calleePath(c)))
      )
        continue
      const isFk = calls.some(
        c =>
          FK_CALLS.includes(ormIrLastDotted(calleePath(c))) ||
          c.args.some(a => a.name === 'foreign_key'),
      )
      fields.push(isFk && !isFkLikeField(m.name) ? `${m.name}_id` : m.name)
    }
    const tenantKeys = [
      ...new Set(
        fields
          .map(x => (isFkLikeField(x) ? tenantStemOf(x) : undefined))
          .filter((s): s is string => !!s),
      ),
    ]
    out.push({
      model: d.name,
      language: 'python',
      file: f.rel,
      line: d.span.startLine,
      tenantKeys,
      fkFields: fields.filter(isFkLikeField),
    })
  }
  return out
}

interface PyCtx {
  readonly f: RepoSourceFile
  readonly sf: ParsedSyntaxFile
  readonly lines: readonly string[]
  readonly at: (i: number) => number
  readonly keys: SchemaTenantKeys
  readonly obligations: DataAccessObligation[]
  readonly sites: OrmAccessSite[]
}

function lookupObligation(
  ctx: PyCtx,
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
    sym = enclosingSymbolAt(ctx.lines, line, 'py'),
    stems = tenantStemsOfNames(names)
  ctx.sites.push({
    model: info.model,
    file: ctx.f.rel,
    line,
    enclosingSymbol: sym.name,
    op: opKind,
    language: 'python',
    tenantPredicates: stems,
  })
  const pinned = pkOnly || hasIdPredicate(names)
  if (
    info.tenantKeys.length === 0 ||
    stems.length > 0 ||
    !pinned ||
    (opKind === 'read' && op !== 'get' && op !== 'first' && !pkOnly)
  )
    return
  if (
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
    language: 'python',
    kind: 'unscoped_entity_lookup',
    model: info.model,
    file: ctx.f.rel,
    line,
    enclosingSymbol: sym.name,
    missingPredicates: tenantFieldNames(info),
    secondaryFkFields: [],
    severityHint: opKind === 'read' ? 'medium' : 'high',
    summary:
      `${op} on tenant-scoped ${info.model} by primary key in ${sym.name} without a ${tenantFieldNames(info).slice(0, 2).join('/')} filter`.slice(
        0,
        220,
      ),
  })
}

/** `Model.objects.<op>(...)[.<op>(...)]*` chains + `get_object_or_404(Model, ...)`. */
function scanDjango(ctx: PyCtx, chains: readonly OrmIrChain[], exprs: readonly Expr[]): void {
  for (const ch of chains) {
    const model = typeIdent(ch.root ?? undefined)
    if (!model || ch.hops[0]?.name !== 'objects' || ch.hops[0].call !== null) continue
    const hops: CallExpr[] = []
    for (const h of ch.hops.slice(1)) {
      if (!h.call) break
      hops.push(h.call)
    }
    const lastOp = hops.length > 0 ? ch.hops[hops.length]!.name : 'filter',
      idx = ch.root!.span.startOffset
    if (DJANGO_WRITES.includes(lastOp)) writeBindings(ctx, model, lastOp, idx, hops[0]!.args)
    else
      lookupObligation(
        ctx,
        model,
        lastOp,
        DJANGO_OPS[lastOp] ?? 'read',
        idx,
        hops.flatMap(c => pyKwargNames(c.args)),
        false,
        hops,
      )
  }
  for (const e of exprs) {
    if (
      e.kind !== 'call' ||
      e.callee.kind !== 'ident' ||
      e.callee.name !== 'get_object_or_404' ||
      e.args.length < 2
    )
      continue
    const model = typeIdent(e.args[0]!.value)
    if (model)
      lookupObligation(ctx, model, 'get', 'read', e.span.startOffset, pyKwargNames(e.args), false, [
        e,
      ])
  }
}

/** SQLAlchemy `session.get(Model, id)`, `query(Model)...filter_by/filter`, `select(Model).where(...)`. */
function scanSqlAlchemy(ctx: PyCtx, chains: readonly OrmIrChain[]): void {
  for (const ch of chains) {
    ch.hops.forEach((hop, i) => {
      const call = hop.call
      if (!call) return
      const first = call.args[0]
      if (hop.name === 'get' && call.callee.kind === 'member' && call.args.length >= 2) {
        const model = typeIdent(first?.value)
        if (model && first?.name === null)
          lookupObligation(ctx, model, 'session.get', 'read', hop.offset, [], true, [call])
        return
      }
      const model =
        call.args.length === 1 && first?.name === null && !first.spread
          ? typeIdent(first.value)
          : undefined
      if (!model || !SQLA_STATEMENTS.includes(hop.name)) return
      const rest = ch.hops
        .slice(i + 1)
        .flatMap(h => (h.call ? [{ name: h.name, call: h.call }] : []))
      const attrs = rest
        .flatMap(h => h.call.args.flatMap(a => exprsIn(a.value)))
        .flatMap(x =>
          x.kind === 'member' && x.object.kind === 'ident' && x.object.name === model
            ? [x.property]
            : [],
        )
      const names = [...rest.flatMap(h => pyKwargNames(h.call.args)), ...attrs],
        hasGet = rest.some(h => h.name === 'get')
      const opKind: Op =
        hop.name === 'delete' || rest.some(h => h.name === 'delete')
          ? 'delete'
          : hop.name === 'update' || rest.some(h => h.name === 'update')
            ? 'write'
            : 'read'
      if (names.length === 0 && !hasGet) return
      lookupObligation(
        ctx,
        model,
        hasGet ? 'query.get' : opKind === 'read' ? 'first' : opKind,
        opKind,
        hop.offset,
        names,
        hasGet,
        [call, ...rest.map(h => h.call)],
      )
    })
  }
}

function writeBindings(
  ctx: PyCtx,
  model: string,
  op: string,
  idx: number,
  args: readonly Arg[],
): void {
  const info = ctx.keys.models.get(model.toLowerCase())
  const line = ctx.at(idx),
    sym = enclosingSymbolAt(ctx.lines, line, 'py')
  const windowText = ctx.lines.slice(Math.max(0, sym.line - 1), line).join('\n')
  const flagged: string[] = [],
    tainted = pyCallerTaint(ctx.f, ctx.sf, idx)
  for (const a of args) {
    if (a.name === null) continue
    const stem = fieldStem(a.name)
    if (!isSecondaryFkStem(stem, ctx.keys) || !pyCallerValue(ctx.f, a.value, tainted)) continue
    if (!verifiedSecondaryReference(windowText, stem, a.name)) flagged.push(a.name)
  }
  const label = info?.model ?? model
  if (flagged.length > 0) {
    ctx.obligations.push({
      id: obligationId('unverified_secondary_fk_binding', ctx.f.rel, line, label),
      language: 'python',
      kind: 'unverified_secondary_fk_binding',
      model: label,
      file: ctx.f.rel,
      line,
      enclosingSymbol: sym.name,
      missingPredicates: [],
      secondaryFkFields: flagged.slice(0, 6),
      severityHint: 'high',
      summary:
        `${label}.${op} in ${sym.name} binds caller-supplied ${flagged.slice(0, 3).join(', ')} without verifying tenant ownership`.slice(
          0,
          220,
        ),
    })
  }
  const spread = args.find(a => isMappingSpread(ctx.f, a))
  const spreadText = spread ? ormIrSourceOf(ctx.f, spread.value.span) : ''
  if (spread && (isRawRequestPayload(spreadText) || spreadText.startsWith('request.')))
    massAssignment(ctx, label, line, sym.name, 'raw request payload', 'high', info)
}

function massAssignment(
  ctx: PyCtx,
  model: string,
  line: number,
  symbol: string,
  what: string,
  severity: DataAccessObligation['severityHint'],
  info?: TenantModelInfo,
): void {
  const secondary = (info?.fkFields ?? []).filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys))
  ctx.obligations.push({
    id: obligationId('permissive_schema_mass_assignment', ctx.f.rel, line, model),
    language: 'python',
    kind: 'permissive_schema_mass_assignment',
    model,
    file: ctx.f.rel,
    line,
    enclosingSymbol: symbol,
    missingPredicates: [],
    secondaryFkFields: secondary.slice(0, 6),
    severityHint: severity,
    summary:
      `${what} flows into a ${model} write in ${symbol}${secondary.length ? ` (bindable FKs: ${secondary.slice(0, 3).join(', ')})` : ''}`.slice(
        0,
        220,
      ),
  })
}

const isExtraAllow = (e: Expr): boolean =>
  (e.kind === 'string' && e.value === 'allow') || ormIrPath(e)?.join('.') === 'Extra.allow'

/** Pydantic `extra="allow"`: class keyword, `model_config = ConfigDict(extra=...)`, or a nested `Config.extra`. */
function allowsExtra(d: TypeDecl): boolean {
  if (
    d.bases.some(
      (b, i) =>
        b.kind === 'ident' &&
        b.name === 'extra' &&
        d.bases[i + 1] !== undefined &&
        isExtraAllow(d.bases[i + 1]!),
    )
  )
    return true
  return d.members.some(m => {
    if (m.kind === 'type') return allowsExtra(m)
    if (m.kind !== 'variable' || m.value === null) return false
    if (m.name === 'extra' && isExtraAllow(m.value)) return true
    return exprsIn(m.value).some(
      x => x.kind === 'call' && x.args.some(a => a.name === 'extra' && isExtraAllow(a.value)),
    )
  })
}

/** Model a spread argument writes into: `Model(**x)`, `Model.objects.<op>(...)(**x)`, else `Model`. */
function writtenModel(call: CallExpr): string {
  const ch = ormIrChain(call),
    root = typeIdent(ch.root ?? undefined)
  if (root && ch.hops[0]?.name === 'objects') return root
  return ch.root === null && ch.hops[0] && ormIrIsTypeName(ch.hops[0].name)
    ? ch.hops[0].name
    : 'Model'
}

/** Pydantic `extra="allow"` payloads spread into ORM writes, DRF / ModelForm `fields = "__all__"`, model constructors. */
function scanPermissive(ctx: PyCtx, exprs: readonly Expr[]): void {
  const { lines, sf } = ctx,
    loose = new Set<string>(),
    types = ormIrTypeDecls(sf)
  for (const d of types) {
    const parents = d.bases.map(dottedOf)
    if (
      d.form === 'class' &&
      parents.some(p => ormIrLastDotted(p) === 'BaseModel' || p.endsWith('Schema')) &&
      allowsExtra(d)
    )
      loose.add(d.name)
    for (const m of d.members) {
      if (
        m.kind !== 'variable' ||
        m.name !== 'fields' ||
        m.value?.kind !== 'string' ||
        m.value.value !== '__all__'
      )
        continue
      const modelVar = d.members.find(x => x.kind === 'variable' && x.name === 'model')
      const model =
        modelVar?.kind === 'variable' && modelVar.value
          ? (typeIdent(modelVar.value) ?? 'Model')
          : 'Model'
      const line = m.span.startLine,
        sym = enclosingSymbolAt(lines, line, 'py').name
      massAssignment(
        ctx,
        model,
        line,
        sym === '(module)' ? 'Meta' : sym,
        'serializer / form exposing fields="__all__"',
        'medium',
        ctx.keys.models.get(model.toLowerCase()),
      )
    }
  }
  if (loose.size === 0) return
  const tainted = new Set<string>()
  const typedNames = [
    ...ormIrFunctions(sf).flatMap(fn => fn.params.map(p => ({ name: p.name, type: p.typeText }))),
    ...[...sf.decls, ...types.flatMap(d => d.members)].flatMap(m =>
      m.kind === 'variable' ? [{ name: m.name, type: m.typeText }] : [],
    ),
  ]
  for (const { name, type } of typedNames) if (type !== null && loose.has(type)) tainted.add(name)
  if (tainted.size === 0) return
  const dumpOf = (e: Expr): string | undefined => {
    const recv =
      e.kind === 'call' &&
      e.args.length === 0 &&
      e.callee.kind === 'member' &&
      PYDANTIC_DUMPS.includes(e.callee.property)
        ? ormIrReceiverName(e.callee.object)
        : undefined
    return recv !== undefined && tainted.has(recv) ? recv : undefined
  }
  for (const e of exprs) {
    if (e.kind !== 'call') continue
    for (const a of e.args) {
      if (!isMappingSpread(ctx.f, a) || !dumpOf(a.value)) continue
      const model = writtenModel(e),
        info = ctx.keys.models.get(model.toLowerCase()),
        line = ctx.at(a.span.startOffset)
      massAssignment(
        ctx,
        info?.model ?? model,
        line,
        enclosingSymbolAt(lines, line, 'py').name,
        'extra="allow" Pydantic payload',
        'medium',
        info,
      )
    }
  }
  const bodies = [sf.topLevel, ...ormIrFunctions(sf).map(fn => fn.body ?? [])]
  for (const s of bodies.flatMap(b => ormIrStatements(b))) {
    if (
      s.kind !== 'loop' ||
      s.head?.kind !== 'call' ||
      s.head.callee.kind !== 'member' ||
      s.head.callee.property !== 'items' ||
      !dumpOf(s.head.callee.object)
    )
      continue
    const set = s.body[0]
    const target =
      set?.kind === 'expr' && set.expr.kind === 'call' && calleePath(set.expr) === 'setattr'
        ? set.expr.args[0]?.value
        : undefined
    if (target?.kind !== 'ident') continue
    const line = s.span.startLine
    massAssignment(
      ctx,
      target.name,
      line,
      enclosingSymbolAt(lines, line, 'py').name,
      'extra="allow" Pydantic payload (setattr loop)',
      'medium',
    )
  }
}

export const pythonDjangoSqlaAdapter: OrmObligationAdapter = {
  id: 'python-django-sqlalchemy',
  language: 'python',
  sourceExts: ['.py'],
  inferSchemaTenantKeys(
    _repoRoot: string,
    index: RepoSourceIndex,
    syntaxOf: ObligationSyntaxOf,
  ): readonly TenantModelInfo[] {
    return index.files
      .filter(f => f.ext === '.py' && f.text.includes('class '))
      .flatMap(f => {
        const sf = syntaxOf(f)
        return sf.kind === 'parsed' ? pythonModels(f, sf) : []
      })
  },
  collectObligations(
    _repoRoot: string,
    keys: SchemaTenantKeys,
    index: RepoSourceIndex,
    budgets: DataAccessObligationScanBudgets,
    syntaxOf: ObligationSyntaxOf,
  ): AdapterObligationResult {
    const obligations: DataAccessObligation[] = [],
      sites: OrmAccessSite[] = []
    let dropped = 0
    for (const f of index.files) {
      if (f.ext !== '.py') continue
      const sf = syntaxOf(f)
      if (sf.kind !== 'parsed') continue
      const before = obligations.length,
        ctx: PyCtx = {
          f,
          sf,
          lines: f.text.split('\n'),
          at: lineIndexer(f.text),
          keys,
          obligations,
          sites,
        }
      const exprs = ormIrExprs(sf),
        chains = ormIrOutermostChains(sf)
      if (keys.models.size > 0) {
        scanDjango(ctx, chains, exprs)
        scanSqlAlchemy(ctx, chains)
        for (const e of exprs) {
          const model =
            e.kind === 'call' && e.callee.kind === 'ident' ? typeIdent(e.callee) : undefined
          if (
            model &&
            keys.models.has(model.toLowerCase()) &&
            e.kind === 'call' &&
            e.args.some(a => isMappingSpread(f, a))
          )
            writeBindings(ctx, model, 'construct', e.span.startOffset, e.args)
        }
      }
      scanPermissive(ctx, exprs)
      dropped += clipFileObligations(obligations, before, budgets.maxSitesPerFile)
    }
    return { obligations, sites, obligationsDropped: dropped }
  },
}
