/**
 * agy-gemini-spend: GEMINI-SPEND placement order for qualified agy nodes (quota-spend `rankBySpend`).
 *
 * Each node's spend comes from the host's `pino-quota-history.json` (`$KOVO_STATE_DIR`, default
 * `~/.config/kovo/pino-quota-history.json`): `readings[]` rows attributed to a node through `nodeAccounts[].node`,
 * pooled across the node's accountGroup (siblings draw on one upstream quota) and limited to Gemini quota groups.
 * A node with no reading there (history missing, unreadable, malformed, or silent on that node) falls back to its
 * registry snapshot (`spendFromLeft`), so with no history the order is "most Gemini % left" as before.
 *
 * Privacy: `nodeAccounts[].account` values only join readings to nodes; they never reach a return value, a reason,
 * a log line or an error.
 */
import { accountQuota, agyAccountGroups } from './agy-account-groups.mts'
import type { AgyNodeRecord } from './agy-node-registry.mts'
import { isGeminiGroup } from './pool-capabilities.mts'
import {
  accountSpend,
  compareSpend,
  rankBySpend,
  spendFromLeft,
  spendSummary,
} from './quota-spend.mts'
import type { SpendReading, SpendSummary } from './quota-spend.mts'

const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object'

/** node -> its readings from a pino-quota-history.json doc (empty for a missing / malformed doc). */
function pinoReadingsByNode(doc: unknown): Map<string, SpendReading[]> {
  const out = new Map<string, SpendReading[]>()
  if (!isObj(doc) || !Array.isArray(doc.readings) || !Array.isArray(doc.nodeAccounts)) return out
  const nodeOf = new Map<unknown, string>()
  for (const e of doc.nodeAccounts as unknown[])
    if (isObj(e) && typeof e.node === 'string' && e.account !== undefined)
      nodeOf.set(e.account, e.node)
  for (const r of doc.readings as unknown[]) {
    if (!isObj(r) || typeof r.window !== 'string') continue
    if (r.group !== undefined && !isGeminiGroup(r.group)) continue
    const node = nodeOf.get(r.account)
    if (node === undefined) continue
    const reading: SpendReading = {
      at: r.at as SpendReading['at'],
      window: r.window,
      ...(typeof r.group === 'string' ? { group: r.group } : {}),
      remainingPct: r.remainingPct as number,
      resetAt: (r.resetAt ?? null) as SpendReading['resetAt'],
    }
    const list = out.get(node) ?? []
    list.push(reading)
    out.set(node, list)
  }
  return out
}

export type SpendRanked = { record: AgyNodeRecord; spend: SpendSummary }

/**
 * The GEMINI-SPEND leaders of `ready` (already coordinator- and eligibility-filtered): every node `compareSpend` cannot
 * separate from the first in `rankBySpend` order (live headroom decides among them at job start), by node name.
 */
export function rankAgyNodesBySpend(
  ready: readonly AgyNodeRecord[],
  records: readonly AgyNodeRecord[],
  history: unknown,
  now: number,
): SpendRanked[] {
  const byNode = pinoReadingsByNode(history)
  const groups = agyAccountGroups(records)
  const quota = accountQuota(records)
  const groupOf = (node: string, account: string) => groups.get(node) ?? account
  const spendOf = (r: AgyNodeRecord): SpendSummary => {
    const group = groupOf(r.node, r.account)
    const readings = records
      .filter(s => groupOf(s.node, s.account) === group)
      .flatMap(s => byNode.get(s.node) ?? [])
    return readings.length
      ? spendSummary(accountSpend(readings, now))
      : spendFromLeft(quota.get(r.account) ?? null)
  }
  const byName = [...ready].sort((a, b) => a.node.localeCompare(b.node))
  const ranked = rankBySpend(byName.map(record => ({ record, spend: spendOf(record) })))
  const first = ranked[0]
  return first ? ranked.filter(c => compareSpend(c, first) === 0) : []
}
