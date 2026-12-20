/**
 * Shared scan core of the polyglot (Ruby / Go / Java) ORM obligation adapters: the per-file scan context, the
 * access-site / obligation recorders, small identifier helpers, and the parsed-file collection loop.
 */
import type { DataAccessObligationScanBudgets } from '../../../run-safety-budgets.ts'
import type { Expr, ParsedSyntaxFile } from '../../syntax/polyglot-ir.ts'
import {
  clipFileObligations,
  enclosingSymbolAt,
  fieldStem,
  hasIdPredicate,
  identifierAt,
  isFkLikeField,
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
  type RepoSourceFile,
  type RepoSourceIndex,
  type SchemaTenantKeys,
  type SymbolStyle,
  type TenantModelInfo,
} from '../data-access-obligations.ts'
import { hasPostFetchTenantCheck, irLookupBoundNames } from '../post-fetch-guard-shape.ts'
import { ormIrChain } from './php-eloquent-syntax.ts'

export type Op = OrmAccessSite['op']
export type CallExpr = Extract<Expr, { kind: 'call' }>

export function modelInfo(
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

export interface ScanCtx {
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
export function access(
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

export function emit(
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

export const capitalize = (s: string): string => (s ? s[0]!.toUpperCase() + s.slice(1) : s)
export const singular = (s: string): string => {
  if (s.endsWith('ies')) return `${s.slice(0, -3)}y`
  return s.endsWith('ses') ? s.slice(0, -2) : s.endsWith('s') ? s.slice(0, -1) : s
}
export const camelModel = (snake: string): string => snake.split('_').map(capitalize).join('')
export const isIdentifier = (s: string): boolean => s.length > 0 && identifierAt(s, 0) === s
/** Offset of a call's method-name token (its line is the access-site line). */
export const callNameOffset = (c: CallExpr): number =>
  ormIrChain(c).hops.at(-1)?.offset ?? c.span.startOffset

/** Parsed IR of each indexed file with one of `exts` (files that did not lower contribute nothing: fail closed). */
export function parsedFiles(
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

export function collectFor(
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
