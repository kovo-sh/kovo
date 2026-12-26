// @closed-union
/**
 * C68 W1-LEDGER custody-anchored 2-read HTML `memberAlive` (`layer: engine`, run-scoped) for the live role-denial ledger.
 *
 * An id-free HTML / SSR `GET 2xx` self read of principal B is a `memberAlive` candidate ONLY when:
 *   1. a markup leaf of it carries one of B's host-attested canonical custody anchors (whole folded leaf value; values
 *      the request echoes and the tenant never anchor — `markupCustodyLeaves`);
 *   2. that anchored leaf is DIFFERENTIAL: a distinct principal read the same page and none of its leaves carries the
 *      value (a member list / shared chrome showing every principal never anchors; no peer read = unproven);
 *   3. it is STABLE across >= 2 of B's reads of the same page under the same session generation: same leaf path, same
 *      value. A CSRF / CSP nonce-only diff never anchors (a nonce is no custody value and never repeats across reads).
 * Admission is re-evaluated when any principal reads the page (a later peer read back-fills B's pending reads); the
 * ledger's generation windows then decide whether a read bridges a denial. Budgets: `LIVE_ROLE_DENIAL_LEDGER_BUDGETS`
 * (pages = `maxIndexedKeys`, reads per page = `maxEntriesPerKey`; overflow counts truncation, never a silent drop).
 */
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import { markupCustodyLeaves } from '../verify/inline/markup-custody-leaves.ts'
import type { AliveEvent } from './live-role-denial-alive.ts'

const B = LIVE_ROLE_DENIAL_LEDGER_BUDGETS

/** One id-free GET 2xx non-JSON self read as the ledger observed it (body dropped after projection). */
export interface MarkupSelfRead {
  readonly credKey: string
  readonly tenant: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly body: string
  readonly event: AliveEvent
}

/** A read admitted as a custody-anchored `memberAlive` candidate of `credKey` (fed to the ledger's `admitAlive`). */
export interface MarkupAliveAdmission {
  readonly credKey: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly event: AliveEvent
}

interface PageRead {
  readonly credKey: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly event: AliveEvent
  readonly values: ReadonlySet<string>
  readonly anchored: ReadonlyMap<string, string>
}

/** Per-page markup self reads and the exchange ids already admitted (run-scoped; disposed with the ledger). */
export class MarkupAliveObserver {
  private readonly pages = new Map<string, PageRead[]>()
  private readonly admitted = new Set<string>()
  private readonly custodyOf: (credKey: string) => readonly string[]
  private readonly truncated: () => void

  constructor(custodyOf: (credKey: string) => readonly string[], truncated: () => void) {
    this.custodyOf = custodyOf
    this.truncated = truncated
  }

  /** Record one markup self read; returns every newly admitted read on its page in host order (back-fill included). */
  observe(read: MarkupSelfRead): readonly MarkupAliveAdmission[] {
    // A custody-less principal is still recorded: it is a peer (differential side) for every other reader.
    const leaves = markupCustodyLeaves({
      body: read.body,
      pathAndQuery: read.pathAndQuery,
      custody: this.custodyOf(read.credKey),
      excluded: read.tenant ? [read.tenant] : [],
    })
    if (leaves.kind === 'truncated') this.truncated()
    if (leaves.kind !== 'markup') return []
    const pageKey = `${read.origin}|${read.pathAndQuery}`
    const page = this.pages.get(pageKey) ?? []
    const full =
      (page.length === 0 && this.pages.size >= B.maxIndexedKeys) ||
      page.length >= B.maxEntriesPerKey
    if (full) {
      this.truncated()
      return []
    }
    const { credKey, origin, pathAndQuery, event } = read
    const own: PageRead = {
      credKey,
      origin,
      pathAndQuery,
      event,
      values: leaves.values,
      anchored: leaves.anchored,
    }
    const next = [...page, own]
    this.pages.set(pageKey, next)
    const out: MarkupAliveAdmission[] = []
    for (const r of next) {
      if (this.admitted.has(r.event.exchangeId) || !stableDifferentialAnchor(r, next)) continue
      this.admitted.add(r.event.exchangeId)
      out.push({
        credKey: r.credKey,
        origin: r.origin,
        pathAndQuery: r.pathAndQuery,
        event: r.event,
      })
    }
    return out.sort((a, b) => a.event.seq - b.event.seq)
  }

  dispose(): void {
    this.pages.clear()
    this.admitted.clear()
  }
}

/**
 * `r` carries an anchored leaf (path + value) that another read of the same principal and generation repeats, and no
 * distinct principal's read of the page shows that value; at least one such peer read must exist.
 */
function stableDifferentialAnchor(r: PageRead, page: readonly PageRead[]): boolean {
  if (r.anchored.size === 0) return false
  const peers = page.filter(p => p.credKey !== r.credKey)
  if (peers.length === 0) return false
  const twins = page.filter(
    p => p !== r && p.credKey === r.credKey && p.event.generation === r.event.generation,
  )
  for (const [path, value] of r.anchored) {
    if (peers.some(p => p.values.has(value))) continue
    if (twins.some(t => t.anchored.get(path) === value)) return true
  }
  return false
}
