/**
 * Deterministic ORM query-scoping sibling diff (v10, data-access sites, any language):
 *
 *   - `unscoped_query_vs_siblings`  ({@link diffOrmQueryScoping}) ORM site on model M with no tenant predicate while
 *                                   its sibling sites on M constrain by a tenant / owner key.
 *
 * Precision first: cohorts need >= {@link MIN_SIBLINGS} scoped siblings. Pure function over structured records; no
 * I/O; no prose parsing.
 */
import type { OrmAccessSite, OrmScopingFinding } from '../discovery/audit/data-access-obligations.ts'

const MIN_SIBLINGS = 2, MAJORITY = 0.5, MAX_EXAMPLES = 5, MAX_ANOMALIES = 400

function fnv1a(s: string): string {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i += 1) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0 }
  return h.toString(16).padStart(8, '0')
}

/** One ORM data-access site on model `model`; `tenantPredicates` are the tenant stems its filter constrains on. */
export type { OrmAccessSite } from '../discovery/audit/data-access-obligations.ts'

/** ORM query-scoping anomaly (the obligation graph's {@link OrmScopingFinding} plus a stable id and anomaly type). */
export interface OrmScopingAnomaly extends OrmScopingFinding { readonly id: string; readonly type: 'unscoped_query_vs_siblings' }

/**
 * Generalized sibling diff over ORM query scoping: flag a data-access site on model `M` whose filter carries no tenant
 * predicate while >= {@link MIN_SIBLINGS} sibling sites on `M` (and >= 50% of them) constrain by a tenant / owner key.
 * Pure function; stable ids; precision first (a model nobody scopes is treated as intentionally global).
 */
export function diffOrmQueryScoping(sites: readonly OrmAccessSite[]): OrmScopingAnomaly[] {
  const byModel = new Map<string, OrmAccessSite[]>()
  for (const s of sites) { const k = s.model.toLowerCase(); const arr = byModel.get(k); if (arr) arr.push(s); else byModel.set(k, [s]) }
  const out: OrmScopingAnomaly[] = []
  for (const group of byModel.values()) {
    for (const s of group) {
      if (s.tenantPredicates.length > 0) continue
      const siblings = group.filter(o => o !== s && !(o.file === s.file && o.line === s.line))
      const scoped = siblings.filter(o => o.tenantPredicates.length > 0)
      if (scoped.length < MIN_SIBLINGS || scoped.length / Math.max(1, siblings.length) < MAJORITY) continue
      const freq = new Map<string, number>()
      for (const o of scoped) for (const p of new Set(o.tenantPredicates)) freq.set(p, (freq.get(p) ?? 0) + 1)
      const missing = [...freq.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([p]) => p).slice(0, 3)
      out.push({
        id: `osd_${fnv1a(`${s.model}|${s.file}|${s.line}`)}`, type: 'unscoped_query_vs_siblings', model: s.model, file: s.file, line: s.line,
        enclosingSymbol: s.enclosingSymbol, op: s.op, language: s.language, missingPredicates: missing,
        cohort: { withScope: scoped.length, total: siblings.length },
        siblingExamples: scoped.slice(0, MAX_EXAMPLES).map(o => ({ file: o.file, line: o.line, tenantPredicates: o.tenantPredicates })),
      })
    }
  }
  return out.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line)).slice(0, MAX_ANOMALIES)
}
