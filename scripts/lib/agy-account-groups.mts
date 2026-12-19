/**
 * agy-account-groups: Gemini quota groups (`accountGroup`) over agy-nodes.json records. Nodes sharing an opaque
 * `account` label OR the same masked Google account (`accountMasked`, e.g. two hosts signed into `s***@example.com`)
 * draw on ONE upstream Gemini quota pool, so they form one group (connected components over both keys) and are never
 * double-counted as independent pools. A group's shared quota is its freshest reading; readings tied at that instant
 * resolve to the minimum (conservative: a shared pool is only as full as its emptiest same-instant snapshot).
 */
import type { AgyNodeRecord } from './agy-node-registry.mts'

type GroupedRecord = Pick<AgyNodeRecord, 'node' | 'account' | 'accountMasked'>

/** node -> accountGroup id (the lexicographically smallest opaque account label of the node's group). */
export function agyAccountGroups(records: readonly GroupedRecord[]): Map<string, string> {
  const parent = new Map<string, string>()
  const find = (k: string): string => {
    let root = k
    for (let up = parent.get(root); up !== undefined && up !== root; up = parent.get(root))
      root = up
    parent.set(k, root)
    return root
  }
  const union = (a: string, b: string) => {
    const [ra, rb] = [find(a), find(b)]
    if (ra !== rb) parent.set(ra < rb ? rb : ra, ra < rb ? ra : rb)
  }
  const keys = (r: GroupedRecord) => [
    `a:${r.account}`,
    ...(r.accountMasked ? [`m:${r.accountMasked}`] : []),
  ]
  for (const r of records) for (const k of keys(r)) if (!parent.has(k)) parent.set(k, k)
  for (const r of records) for (const k of keys(r).slice(1)) union(`a:${r.account}`, k)
  // Name each component by its smallest account label (masked keys never name a group: display-only).
  const label = new Map<string, string>()
  for (const r of records) {
    const root = find(`a:${r.account}`)
    const prev = label.get(root)
    if (prev === undefined || r.account < prev) label.set(root, r.account)
  }
  return new Map(records.map(r => [r.node, label.get(find(`a:${r.account}`)) ?? r.account]))
}

/** accountGroup id -> shared Gemini remaining % (freshest reading; same-instant readings take the minimum). */
function accountGroupQuota(
  records: readonly AgyNodeRecord[],
  groups: ReadonlyMap<string, string> = agyAccountGroups(records),
): Map<string, number> {
  const best = new Map<string, { at: string; pct: number }>()
  for (const r of records) {
    if (r.geminiRemainingPct === null) continue
    const group = groups.get(r.node) ?? r.account
    const prev = best.get(group)
    const pct = r.geminiRemainingPct
    if (!prev || r.updatedAt > prev.at) best.set(group, { at: r.updatedAt, pct })
    else if (r.updatedAt === prev.at && pct < prev.pct) best.set(group, { at: prev.at, pct })
  }
  return new Map([...best].map(([k, v]) => [k, v.pct]))
}

/** Gemini remaining % per opaque account: its accountGroup's shared quota (accountGroupQuota). */
export function accountQuota(records: readonly AgyNodeRecord[]): Map<string, number> {
  const groups = agyAccountGroups(records)
  const shared = accountGroupQuota(records, groups)
  const out = new Map<string, number>()
  for (const r of records) {
    const pct = shared.get(groups.get(r.node) ?? r.account)
    if (pct !== undefined) out.set(r.account, pct)
  }
  return out
}
