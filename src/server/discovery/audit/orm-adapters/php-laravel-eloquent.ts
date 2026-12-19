/**
 * v10 PHP ORM obligation adapter (Laravel Eloquent, with Symfony / Doctrine lookups). Schema: Laravel migrations, Eloquent
 *   `belongsTo` / `$fillable`, Doctrine `#[ORM\Entity]` properties. Obligations:
 *   - `unscoped_entity_lookup`: `Model::find($id)` / `findOrFail` / `where('id', $id)->first()` / `destroy`, Doctrine
 *     `getRepository(X::class)->find` / `$em->find(X::class, $id)` with no tenant predicate, no tenant local scope, no
 *     tenant global scope on the model, and no post-fetch tenant compare / `authorize` / `Gate` / `->can(` check;
 *   - `permissive_schema_mass_assignment`: raw request payloads (`$request->all()`, bare `->input()`, `->except(...)`,
 *     tainted locals) flowing into `create` / `fill` / `update` / `new Model(...)`, plus `$guarded = []` / `unguard()`;
 *   - `unverified_secondary_fk_binding`: caller-supplied tenant-owned FKs (`$m->inbox_id = $request->input(...)`,
 *     `'team_id' => $request->...`, `only([...])` / `validate([...])` keys, `->teams()->attach($request->...)`) with no
 *     tenant-scoped load of the referenced object in the enclosing method.
 * Model classes, global scopes, `$guarded = []` and `unguard()` come from the shared polyglot syntax IR
 * (`php-eloquent-syntax.ts`); migrations and query chains stay comment-masked lexical analysis. No execution.
 */
import type { DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import {
  clipFileObligations, balancedSlice, enclosingSymbolAt, fieldStem, hasIdPredicate, isFkLikeField, isSecondaryFkStem,
  lineIndexer, obligationId, tenantFieldNames, tenantStemOf, tenantStemsIn, tenantStemsOfNames, type AdapterObligationResult,
  type DataAccessObligation, type ObligationSyntaxOf, type OrmAccessSite, type OrmObligationAdapter, type RepoSourceFile,
  type SchemaTenantKeys, type TenantModelInfo
} from '../data-access-obligations.ts'
import { hasPostFetchTenantCheck, irLookupBoundNames, verifiedSecondaryReference } from '../post-fetch-guard-shape.ts'
import type { CallExpr } from '../../syntax/flow.ts'
import type { ParsedSyntaxFile } from '../../syntax/polyglot-ir.ts'
import { exprsIn } from '../../syntax/taint.ts'
import {
  ormIrChain, ormIrExprs, ormIrFunctionAt, ormIrFunctions, ormIrIsTypeName, ormIrOutermostChains, phpClassConstName,
  phpGloballyScopedModels, phpLastSegment, phpSnakeOf as snakeOf, phpSyntaxModelFacts, type OrmIrHop,
  type PhpSyntaxModelFacts, type PhpUnguardFact
} from './php-eloquent-syntax.ts'

type Op = OrmAccessSite['op']

const studly = (snake: string): string => snake.split('_').filter(Boolean).map(s => s[0]!.toUpperCase() + s.slice(1)).join('')
const SIBILANT_ES = ['xes', 'ches', 'shes', 'sses', 'zes']
const singular = (s: string): string =>
  s.endsWith('ies') ? `${s.slice(0, -3)}y`
    : SIBILANT_ES.some(e => s.endsWith(e)) ? s.slice(0, -2)
      : s.endsWith('s') && !s.endsWith('ss') ? s.slice(0, -1) : s

function modelInfo(model: string, file: string, line: number, fields: readonly string[]): TenantModelInfo {
  const uniq = [...new Set(fields)]
  const tenantKeys = [...new Set(uniq.map(f => (isFkLikeField(f) || fieldStem(f) === f.toLowerCase() ? tenantStemOf(f) : undefined)).filter((s): s is string => !!s))]
  return { model, language: 'php', file, line, tenantKeys, fkFields: uniq.filter(isFkLikeField) }
}

/** Replace `//`, `#` (not `#[`), and block comments with spaces, preserving offsets and newlines (string-literal aware). */
function maskComments(text: string): string {
  const out = text.split('')
  let quote: string | undefined
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!
    if (quote) { if (ch === '\\') i += 1; else if (ch === quote) quote = undefined; continue }
    if (ch === '"' || ch === "'") { quote = ch; continue }
    const block = ch === '/' && text[i + 1] === '*', line = (ch === '/' && text[i + 1] === '/') || (ch === '#' && text[i + 1] !== '[')
    if (!block && !line) continue
    const end = block ? text.indexOf('*/', i + 2) : text.indexOf('\n', i), stop = end < 0 ? text.length : block ? end + 2 : end
    for (let j = i; j < stop; j += 1) if (out[j] !== '\n') out[j] = ' '
    i = stop - 1
  }
  return out.join('')
}

const lineOf = (text: string, idx: number): number => text.slice(0, idx).split('\n').length

/** Migration tables (lexical: anonymous migration classes carry no IR structure yet) + IR model classes of one file. */
function phpModels(f: RepoSourceFile, facts: PhpSyntaxModelFacts): TenantModelInfo[] {
  const text = maskComments(f.text), out: TenantModelInfo[] = []
  for (const m of text.matchAll(/Schema::(?:create|table)\(\s*['"](\w+)['"]/g)) {
    const body = balancedSlice(text, text.indexOf('{', m.index ?? 0), 40_000)
    const fields = [...body.matchAll(/\$table->\w+\(\s*['"](\w+)['"]/g)].map(c => c[1]!)
    for (const c of body.matchAll(/\$table->foreignIdFor\(\s*\\?(?:\w+\\)*(\w+)::class/g)) fields.push(`${snakeOf(c[1]!)}_id`)
    out.push(modelInfo(studly(singular(m[1]!)), f.rel, lineOf(text, m.index ?? 0), fields))
  }
  for (const m of facts.models) out.push(modelInfo(m.name, f.rel, m.line, m.fields))
  return out
}

/** Per-model facts gathered from model classes: tenant global scope (all lookups scoped) and unguarded mass assignment. */
interface ModelFacts { readonly globallyScoped: ReadonlySet<string>; readonly unguarded: ReadonlySet<string> }

function modelFacts(perFile: ReadonlyMap<RepoSourceFile, PhpSyntaxModelFacts>): ModelFacts {
  const globallyScoped = phpGloballyScopedModels(perFile.values()), unguarded = new Set<string>()
  for (const facts of perFile.values()) {
    for (const u of facts.unguard) if (u.kind === 'empty_guarded') unguarded.add(u.model.toLowerCase())
  }
  return { globallyScoped, unguarded }
}

/** IR facts of every lowered PHP file (files without IR contribute none: fail closed, counted by the pass). */
function syntaxFactsOf(files: readonly RepoSourceFile[], syntaxOf: ObligationSyntaxOf): Map<RepoSourceFile, PhpSyntaxModelFacts> {
  const out = new Map<RepoSourceFile, PhpSyntaxModelFacts>()
  for (const f of files) { const sf = syntaxOf(f); if (sf.kind === 'parsed') out.set(f, phpSyntaxModelFacts(f, sf)) }
  return out
}

interface Ctx {
  readonly f: RepoSourceFile; readonly text: string; readonly lines: readonly string[]; readonly at: (i: number) => number; readonly keys: SchemaTenantKeys
  readonly facts: ModelFacts; readonly symLines: readonly number[]; readonly obligations: DataAccessObligation[]; readonly sites: OrmAccessSite[]
  readonly unguard: readonly PhpUnguardFact[]; readonly sf: ParsedSyntaxFile; readonly calls: readonly CallExpr[]
}

/** Enclosing method symbol + the 1-based line where the next method starts (bounds post-fetch / verification windows). */
function scope(ctx: Ctx, line: number): { name: string; line: number; next: number | undefined; window: string } {
  const sym = enclosingSymbolAt(ctx.lines, line, 'php'), next = ctx.symLines.find(l => l > line)
  return { ...sym, next, window: ctx.lines.slice(Math.max(0, sym.line - 1), next !== undefined ? next - 1 : line + 40).join('\n') }
}

const DYNAMIC_WHERE_SKIP: readonly string[] = [
  'In', 'Not', 'Null', 'Key', 'Has', 'Belongs', 'Relation', 'Raw', 'Column', 'Between', 'Date', 'Exists',
]
const FILTER_HOPS: readonly string[] = ['firstWhere', 'findOneBy', 'findBy']
const LOCAL_SCOPE_PREFIXES: readonly string[] = ['for', 'of', 'in', 'by', 'scope']
const PK_HOPS: readonly string[] = ['find', 'findOrFail', 'findMany', 'findOrNew', 'whereKey', 'destroy']
const STATIC_LOOKUPS: readonly string[] = ['find', 'findOrFail', 'findMany', 'findOrNew', 'firstWhere', 'query', 'destroy']
const DOCTRINE_FINDS: readonly string[] = ['find', 'findOneBy']

/** Filter column names of a query chain's hops: `where('col', ...)`, `['col' => ...]` keys, `whereOrganizationId`, local scopes. */
function filterNames(f: RepoSourceFile, hops: readonly OrmIrHop[]): string[] {
  const names: string[] = []
  for (const { name, call } of hops) {
    if (!call) continue
    if (name.startsWith('where') || FILTER_HOPS.includes(name)) {
      const dyn = name.startsWith('where') ? name.slice('where'.length) : ''
      if (dyn && ormIrIsTypeName(dyn) && !DYNAMIC_WHERE_SKIP.some(p => dyn.startsWith(p))) names.push(snakeOf(dyn))
      const first = call.args[0]?.value
      if (first?.kind === 'string') names.push(first.value)
      for (const e of call.args.flatMap(a => exprsIn(a.value)))
        if (e.kind === 'binary' && e.op === '=>' && e.left.kind === 'string') names.push(e.left.value)
      if ((name === 'whereBelongsTo' || name === 'whereRelation') && call.args.length > 0)
        names.push(...tenantStemsIn(f.text.slice(call.args[0]!.span.startOffset, call.args.at(-1)!.span.endOffset)))
    }
    const scope = LOCAL_SCOPE_PREFIXES.find(p => name.startsWith(p) && ormIrIsTypeName(name.slice(p.length)))
    if (scope) names.push(...snakeOf(name.slice(scope.length)).split('_'))
  }
  return names
}

function access(
  ctx: Ctx, model: string, op: string, opKind: Op, idx: number, names: readonly string[], pkOnly: boolean, bound: () => ReadonlySet<string>,
): void {
  const info = ctx.keys.models.get(model.toLowerCase())
  if (!info) return
  const line = ctx.at(idx), sym = scope(ctx, line), scoped = ctx.facts.globallyScoped.has(info.model.toLowerCase())
  const stems = scoped ? [...info.tenantKeys] : tenantStemsOfNames(names)
  ctx.sites.push({ model: info.model, file: ctx.f.rel, line, enclosingSymbol: sym.name, op: opKind, language: 'php', tenantPredicates: stems })
  if (info.tenantKeys.length === 0 || stems.length > 0 || !(pkOnly || hasIdPredicate(names))) return
  if (hasPostFetchTenantCheck(ctx.lines, ctx.sf, sym.line, line, sym.next, bound())) return
  if (authorizesBound(ctx, idx, bound())) return
  ctx.obligations.push({
    id: obligationId('unscoped_entity_lookup', ctx.f.rel, line, info.model), language: 'php', kind: 'unscoped_entity_lookup', model: info.model, file: ctx.f.rel, line,
    enclosingSymbol: sym.name, missingPredicates: tenantFieldNames(info), secondaryFkFields: [], severityHint: opKind === 'read' ? 'medium' : 'high',
    summary: `${op} on tenant-scoped ${info.model} by id in ${sym.name} without a ${tenantFieldNames(info).slice(0, 2).join('/')} predicate`.slice(0, 220),
  })
}

/** Framework authorization calls: `$user->can(` / `->cannot(` / `->denies(` and any `Gate::` chain. */
const AUTHZ_METHOD = /^(?:can|cannot|denies)$/

/**
 * A framework authorization call AFTER the lookup (offset `idx`) in the same IR function that takes the looked-up id
 * or the fetched row (`bound`) as an argument: `$user->can('update', $project)`, `Gate::allows('view', [$project])`.
 * An unrelated check (`->can('create', Project::class)`, `Gate::allows('admin')`) or one before the lookup authorizes
 * nothing about this row; module-level code has no enclosing function and gets no credit (fail closed).
 */
const unsigil = (name: string): string => (name.startsWith('$') ? name.slice(1) : name)

function authorizesBound(ctx: Ctx, idx: number, bound: ReadonlySet<string>): boolean {
  const fn = ormIrFunctionAt(ctx.sf, idx), names = new Set([...bound].map(unsigil))
  if (!fn || names.size === 0) return false
  return ctx.calls.some(c => {
    if (c.span.startOffset <= idx || c.span.endOffset > fn.span.endOffset) return false
    if (ormIrFunctionAt(ctx.sf, c.span.startOffset) !== fn) return false
    const root = ormIrChain(c).root
    const gate = root?.kind === 'ident' && phpLastSegment(root.name) === 'Gate'
    if (!gate && !(c.callee.kind === 'member' && AUTHZ_METHOD.test(c.callee.property))) return false
    return c.args.some(a => exprsIn(a.value).some(e => e.kind === 'ident' && names.has(unsigil(e.name))))
  })
}

function emit(ctx: Ctx, kind: DataAccessObligation['kind'], model: string, idx: number, severity: DataAccessObligation['severityHint'], fks: readonly string[], what: string): void {
  const line = ctx.at(idx), sym = scope(ctx, line), label = ctx.keys.models.get(model.toLowerCase())?.model ?? model
  ctx.obligations.push({
    id: obligationId(kind, ctx.f.rel, line, label), language: 'php', kind, model: label, file: ctx.f.rel, line, enclosingSymbol: sym.name,
    missingPredicates: [], secondaryFkFields: fks.slice(0, 6), severityHint: severity, summary: `${what} (${label}) in ${sym.name}`.slice(0, 220),
  })
}

const RAW_PAYLOAD = /(?:\$request|request\(\)|Request|->request|->query)\s*(?:->|::)\s*(?:all\(\s*\)|input\(\s*\)|post\(\s*\)|collect\(\s*\)|except\(|json\(\s*\)\s*->\s*all\(\s*\))/
const REQUEST_VALUE = /\$request\b|\brequest\(|Request::|\$_(?:POST|GET|REQUEST)\b/
const RECEIVER_SKIP: ReadonlySet<string> = new Set(['request', 'this', 'validator', 'cache', 'session', 'response', 'query', 'builder', 'db'])

/** Did the enclosing method load the referenced secondary object under a tenant / relation scope (or authorize it)? */
function verified(window: string, stem: string, fk: string): boolean {
  const sibilant = ['x', 'ch', 'sh', 's', 'z'].some(e => stem.endsWith(e))
  const model = studly(stem), plural = sibilant ? `${stem}es` : stem.endsWith('y') ? `${stem.slice(0, -1)}ies` : `${stem}s`
  for (const l of window.split('\n')) {
    if ((l.includes(`${model}::`) || l.includes(`getRepository(${model}::class)`)) && tenantStemsIn(l).some(s => s !== stem)) return true
    const ll = l.toLowerCase().split('_').join(''), rel = ll.indexOf(`->${plural}()->`) // lookup THROUGH the relation, not `->teams()->attach(`
    if ((rel >= 0 && /^(?:find|where|first|pluck)/.test(ll.slice(rel + plural.length + 6))) || (l.includes('Rule::exists(') && l.includes('->where'))) return true
  }
  return verifiedSecondaryReference(window, stem, fk)
}

function writeModel(ctx: Ctx, receiverChain: string): string {
  const ids = receiverChain.match(/\w+/g) ?? []
  const last = [...ids].reverse().find(id => !RECEIVER_SKIP.has(id.toLowerCase())) ?? 'Model'
  return ctx.keys.models.get(last.toLowerCase())?.model ?? ctx.keys.models.get(singular(snakeOf(last)))?.model ?? studly(singular(snakeOf(last)))
}

/**
 * Eloquent `Model::find(...)` / `Model::where(...)->first()` chains and Doctrine `getRepository(X::class)->find` /
 * `->find(X::class, $id)`.
 */
function scanLookups(ctx: Ctx, sf: ParsedSyntaxFile): void {
  for (const { root, hops } of ormIrOutermostChains(sf)) {
    const bound = (): ReadonlySet<string> => irLookupBoundNames(sf, hops.flatMap(h => (h.call ? [h.call] : [])))
    const cls = root?.kind === 'ident' && !root.name.startsWith('$') ? phpLastSegment(root.name) : '', entry = hops[0]
    if (root && entry?.call && ormIrIsTypeName(cls) && (STATIC_LOOKUPS.includes(entry.name) || entry.name.startsWith('where'))) {
      const called = hops.filter(h => h.call !== null), has = (...names: string[]) => called.some(h => names.includes(h.name))
      const op = has('delete', 'forceDelete') || entry.name === 'destroy' ? 'delete' : has('update') ? 'write' : 'read'
      const pk = called.some(h => PK_HOPS.includes(h.name) && (h.call?.args.length ?? 0) > 0)
      access(ctx, cls, entry.name, op, root.span.startOffset, filterNames(ctx.f, hops), pk, bound)
    }
    hops.forEach((hop, i) => {
      const next = hops[i + 1], arg = hop.call?.args[0]?.value
      const repoFind = hop.name === 'getRepository' && next?.call && DOCTRINE_FINDS.includes(next.name)
      const repo = repoFind && arg ? phpClassConstName(ctx.f, arg) : undefined
      const managedFind = hop.name === 'find' && hop.call !== null && hop.call.args.length >= 2 && hop.call.callee.kind === 'member'
      const managed = !repo && managedFind && arg ? phpClassConstName(ctx.f, arg) : undefined
      if (repo)
        access(ctx, repo, next!.name, 'read', hop.offset, filterNames(ctx.f, hops.slice(i + 1)), next!.name !== 'findOneBy', bound)
      else if (managed) access(ctx, managed, 'find', 'read', hop.offset, filterNames(ctx.f, hops.slice(i)), true, bound)
    })
  }
}

function scanPhp(ctx: Ctx, sf: ParsedSyntaxFile): void {
  const { text } = ctx
  scanLookups(ctx, sf)
  const tainted = (window: string): string[] => [...window.matchAll(/\$(\w+)\s*=\s*([^;]+);/g)].filter(t => RAW_PAYLOAD.test(t[2]!)).map(t => t[1]!)
  const sinks = [
    ...[...text.matchAll(/(?<![\w\\])([A-Z]\w*)::(create|forceCreate|insert|upsert|updateOrCreate|firstOrCreate|firstOrNew|make)\s*\(|new\s+([A-Z]\w*)\s*\(/g)].map(m => ({ m, model: m[1] ?? m[3]! })),
    ...[...text.matchAll(/(\$\w+(?:\s*->\s*\w+(?:\(\s*\))?)*)\s*->\s*(fill|forceFill|update|create|updateOrCreate|firstOrCreate)\s*\(/g)].filter(m => !/^\$(?:request|this|validator)$/.test(m[1]!.trim())).map(m => ({ m, model: writeModel(ctx, m[1]!) })),
  ]
  for (const { m, model } of sinks) {
    const open = (m.index ?? 0) + m[0].length - 1, args = balancedSlice(text, open), sym = scope(ctx, ctx.at(m.index ?? 0))
    if (!ctx.keys.models.has(model.toLowerCase())) continue // only schema models are ORM sinks (`Validator::make(...)` is not)
    const raw = RAW_PAYLOAD.test(args) || tainted(sym.window).some(v => new Set<string>(args.match(/\$\w+/g) ?? []).has(`$${v}`))
    if (raw) {
      const fks = (ctx.keys.models.get(model.toLowerCase())?.fkFields ?? []).filter(fk => isSecondaryFkStem(fieldStem(fk), ctx.keys))
      const unguarded = ctx.facts.unguarded.has(model.toLowerCase())
      emit(ctx, 'permissive_schema_mass_assignment', model, m.index ?? 0, unguarded ? 'high' : 'medium', fks, `raw request payload mass-assigned into an Eloquent ${m[2] ?? 'constructor'}${unguarded ? ' on an unguarded model' : ''}`)
      continue
    }
    for (const k of args.matchAll(/['"](\w+_ids?)['"]\s*=>\s*([^,\]\n]+)/g)) bindFk(ctx, model, m.index ?? 0, k[1]!, REQUEST_VALUE.test(k[2]!), sym.window)
  }
  // Allow-listed request keys (`only([...])` / `validate([...])`) that carry a secondary FK into a write in the same method.
  for (const m of text.matchAll(/->\s*(only|validate)\(\s*\[/g)) {
    const list = balancedSlice(text, (m.index ?? 0) + m[0].length - 1), sym = scope(ctx, ctx.at(m.index ?? 0))
    const sink = /([A-Z]\w*)::(?:create|forceCreate|updateOrCreate|firstOrCreate)\s*\(|(\$\w+(?:\s*->\s*\w+(?:\(\s*\))?)*)\s*->\s*(?:fill|update|create)\s*\(/.exec(sym.window)
    if (!sink || /^\$(?:request|this)$/.test(sink[2] ?? '')) continue
    const model = sink[1] ?? writeModel(ctx, sink[2]!)
    for (const k of list.matchAll(/['"](\w+_ids?)['"]/g)) bindFk(ctx, model, m.index ?? 0, k[1]!, true, sym.window, m[1])
  }
  for (const m of text.matchAll(/(\$\w+)\s*->\s*(\w+_ids?)\s*=(?!=)\s*([^;]+);/g)) bindFk(ctx, writeModel(ctx, m[1]!), m.index ?? 0, m[2]!, REQUEST_VALUE.test(m[3]!), scope(ctx, ctx.at(m.index ?? 0)).window)
  for (const m of text.matchAll(/(\$\w+)\s*->\s*(\w+)\(\s*\)\s*->\s*(attach|sync|syncWithoutDetaching|toggle|associate)\s*\(/g)) {
    const args = balancedSlice(text, (m.index ?? 0) + m[0].length - 1)
    bindFk(ctx, writeModel(ctx, m[1]!), m.index ?? 0, `${singular(snakeOf(m[2]!))}_id`, REQUEST_VALUE.test(args), scope(ctx, ctx.at(m.index ?? 0)).window, `${m[2]}()->${m[3]}`)
  }
  for (const u of ctx.unguard) {
    const empty = u.kind === 'empty_guarded'
    const what = empty ? 'empty $guarded leaves every column mass-assignable' : 'unguard() disables mass-assignment protection'
    emit(ctx, 'permissive_schema_mass_assignment', u.model, u.offset, empty ? 'medium' : 'high', [], what)
  }
}

function bindFk(ctx: Ctx, model: string, idx: number, fk: string, fromRequest: boolean, window: string, via?: string): void {
  const stem = fieldStem(fk)
  if (!fromRequest || !isSecondaryFkStem(stem, ctx.keys) || verified(window, stem, fk)) return
  const line = ctx.at(idx) // one obligation per (line, fk), whichever pattern saw it first
  if (ctx.obligations.some(o => o.kind === 'unverified_secondary_fk_binding' && o.file === ctx.f.rel && o.line === line && o.secondaryFkFields.includes(fk))) return
  emit(ctx, 'unverified_secondary_fk_binding', model, idx, 'high', [fk], `caller-supplied ${fk}${via ? ` via ${via}` : ''} bound without a tenant-scoped load`)
}

const NO_FACTS: PhpSyntaxModelFacts = { models: [], scopeDecls: [], unguard: [] }

export const phpLaravelEloquentAdapter: OrmObligationAdapter = {
  id: 'php-laravel-eloquent', language: 'php', sourceExts: ['.php'],
  inferSchemaTenantKeys: (_repoRoot, index, syntaxOf) => {
    const php = index.files.filter(f => f.ext === '.php'), facts = syntaxFactsOf(php, syntaxOf)
    return php.flatMap(f => phpModels(f, facts.get(f) ?? NO_FACTS))
  },
  collectObligations: (_repoRoot, keys, index, budgets: DataAccessObligationScanBudgets, syntaxOf): AdapterObligationResult => {
    const obligations: DataAccessObligation[] = [], sites: OrmAccessSite[] = []
    const php = index.files.filter(f => f.ext === '.php')
    let dropped = 0
    if (keys.models.size === 0 || php.length === 0) return { obligations, sites, obligationsDropped: dropped }
    const perFile = syntaxFactsOf(php, syntaxOf), facts = modelFacts(perFile)
    for (const f of php) {
      const sf = syntaxOf(f)
      if (sf.kind !== 'parsed') continue
      const text = maskComments(f.text), lines = text.split('\n'), before = obligations.length
      const symLines = [...new Set(ormIrFunctions(sf).map(fn => fn.nameSpan.startLine))].sort((a, b) => a - b)
      const unguard = perFile.get(f)?.unguard ?? []
      const calls = ormIrExprs(sf).filter((e): e is CallExpr => e.kind === 'call')
      scanPhp({ f, text, lines, at: lineIndexer(text), keys, facts, symLines, obligations, sites, unguard, sf, calls }, sf)
      dropped += clipFileObligations(obligations, before, budgets.maxSitesPerFile)
    }
    return { obligations, sites, obligationsDropped: dropped }
  },
}
