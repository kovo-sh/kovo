/**
 * Live-page entry custody (split from `scoped-browser-live-page.ts`): the host-only {@link LiveNavCustody} of one lease
 * and the sealed-entry router a host-rendered arm lease decorates the WireTap's context route with.
 *
 * A `sealed` lease answers exactly ONE request itself: the root page's first main-frame `GET` document navigation to the
 * sealed URL, fulfilled with the sealed status, header fields and body bytes (a plain-HTTP lab page without its
 * `upgrade-insecure-requests`, like every page the WireTap hands over), so Chromium runs the exact bytes the kernel judges and the arm binds to the sealed exchange (`entryExchangeRef`). Every other request (subresources,
 * popups, frames, later navigations) falls through to the WireTap unchanged: brokered under the lease's forked jar or
 * refused and stamped on the lease's nav ledger. The entry is the arm's own document (sequence 1), never a host
 * intervention before a navigation.
 *
 * A `navigate` lease (script pages) serves nothing itself: its entry is the first root document the WireTap brokered
 * and Chromium may commit, bound once under the run recorder's exchange id (`noteBrokeredEntry`).
 */
import { loadLabPagesOverHttp } from '../auth/lab-secure-cookie.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type {
  BrokeredLiveEntry,
  LiveNavCustody,
  LivePageEntry,
  SealedEntryDocument,
} from './scoped-browser-live-page-types.ts'
import type { LiveExecWitness } from './scoped-browser-live-attest.ts'
import type { WireTapRoute } from './wire-tap.ts'
import { tappedNavigationOf } from './browser-session-hydration.ts'
import { wireHref, type RootNavAttempt, type SubmitResponseFact } from './wire-tap-nav-ledger.ts'

/**
 * Message-framing fields of the sealed response: the entry is fulfilled with the decoded body whole, so a recorded
 * length, content coding or transfer coding would mis-frame it (RFC 9110 §8.4 / §8.6, RFC 9112 §6.1, §7.6.1).
 */
// @syntactic-regex: rfc RFC 9110 / RFC 9112 message-framing field names — wire syntax, never a semantic classifier
const FRAMING_FIELDS: ReadonlySet<string> = new Set([
  'content-length',
  'content-encoding',
  'transfer-encoding',
  'connection',
  'keep-alive',
])

/**
 * Sealed header fields as one Playwright header record (repeated `Set-Cookie` newline-joined, others comma-joined).
 * Accumulated in a `Map` so wire names like `__proto__` / `constructor` never touch `Object.prototype`;
 * `Object.fromEntries` defines own data properties, so every field round-trips byte-exact.
 */
function fulfillHeaders(fields: SealedEntryDocument['headers']): Record<string, string> {
  const out = new Map<string, string>()
  for (const [rawName, value] of fields) {
    const name = rawName.toLowerCase()
    if (FRAMING_FIELDS.has(name)) continue
    const prior = out.get(name)
    out.set(
      name,
      prior === undefined ? value : `${prior}${name === 'set-cookie' ? '\n' : ', '}${value}`,
    )
  }
  return Object.fromEntries(out)
}

/** The lease's custody record plus the router that serves its sealed entry. */
export interface LiveEntryCustody {
  readonly custody: LiveNavCustody
  /** Record one refused request (already stamped by the lease's nav ledger). */
  readonly recordAttempt: (attempt: RootNavAttempt) => void
  /**
   * A brokered root document Chromium may commit, recorded under `exchangeRef` (`null` = no run recorder): the FIRST
   * one is a `navigate` lease's entry; a `sealed` lease and every later document ignore it.
   */
  readonly noteBrokeredEntry: (exchangeRef: string | null, exchange: BrokerExchangeResult) => void
  /** Record one round exchange id the round committed for a hop this lease brokered. */
  readonly noteLeaseExchange: (exchangeId: string) => void
  /**
   * Route `route` through the sealed entry first: answered here when it is the lease's sealed entry document (then
   * `onEntryServed` runs before the fulfill), else handed to `next` (the WireTap).
   */
  readonly route: (
    route: WireTapRoute,
    next: (route: WireTapRoute) => Promise<void> | void,
  ) => Promise<void> | void
}

export function openLiveEntryCustody(
  jarRef: string,
  entry: LivePageEntry,
  onEntryServed: () => void,
  submitResponses: () => readonly SubmitResponseFact[],
  execWitness: () => LiveExecWitness,
  isLabOrigin: (origin: string) => boolean,
): LiveEntryCustody {
  const attempts: RootNavAttempt[] = []
  const actions: string[] = []
  const leaseRefs: string[] = []
  let served: string | null = null
  let brokered: BrokeredLiveEntry | null = null
  // A navigate lease binds its entry once: the first brokered root document, recorded or not.
  let entryBound = false
  const sealedHref = entry.kind === 'sealed' ? wireHref(entry.document.url) : null
  const custody: LiveNavCustody = Object.freeze({
    jarRef,
    entryExchangeRef: () => served,
    brokeredEntry: () => brokered,
    leaseExchangeRefs: () => Object.freeze([...leaseRefs]),
    rootNavAttempts: () => Object.freeze([...attempts]),
    submitResponses: () => Object.freeze([...submitResponses()]),
    actions: () => Object.freeze([...actions]),
    recordAction: (action: string) => void actions.push(action),
    execWitness,
  })
  return {
    custody,
    recordAttempt: attempt => void attempts.push(attempt),
    noteLeaseExchange: exchangeId => void leaseRefs.push(exchangeId),
    noteBrokeredEntry: (exchangeRef, exchange) => {
      if (entry.kind !== 'navigate' || entryBound) return
      entryBound = true
      if (exchangeRef === null) return
      served = exchangeRef
      brokered = Object.freeze({ exchangeRef, exchange })
    },
    route: (route, next) => {
      if (entry.kind !== 'sealed' || served !== null || sealedHref === null) return next(route)
      const req = route.request()
      const method = req.method().toUpperCase()
      if (
        method !== 'GET' ||
        tappedNavigationOf(req, method).kind !== 'top_level_document' ||
        wireHref(req.url()) !== sealedHref
      )
        return next(route)
      const doc = entry.document
      served = doc.exchangeRef
      onEntryServed()
      return route.fulfill({
        status: doc.status,
        headers: loadLabPagesOverHttp(isLabOrigin)(new URL(doc.url), fulfillHeaders(doc.headers)),
        body: doc.body,
      })
    },
  }
}
