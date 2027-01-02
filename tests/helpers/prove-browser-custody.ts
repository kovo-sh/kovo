/**
 * Test factories for `kovo.browser` rounds: a live-page write seal that admits every request, and the trace custody
 * (`BrowserTraceCustody`) of `roundBrowserCustody`, bound to a fresh recording `HostFactLog` or explicitly unbound.
 */
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import type { ProveBrowserCustody } from '../../src/server/verify/coding-prove/prove-browser.ts'
import type { BrowserTraceCustody } from '../../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import type { LivePageWriteSeal } from '../../src/server/verify/coding-prove/prove-live-page-write-seal.ts'

const ADMIT_ALL: LivePageWriteSeal['requestGuard'] = {
  kind: 'admitted',
  admit: async () => undefined,
  admitTunnel: async () => undefined,
  admitClientMessage: async () => undefined,
}

/** A seal that admits every request (no fork, no attested principal). */
export const openTestWriteSeal: ProveBrowserCustody['openWriteSeal'] = () => ({
  requestGuard: ADMIT_ALL,
  refused: () => null,
})

/** Trace custody bound to a fresh recording fact log; every projection outcome counter lands in `counters`. */
export function recordedBrowserTraces(): BrowserTraceCustody & {
  readonly factLog: HostFactLog
  readonly counters: string[]
} {
  const factLog = new HostFactLog()
  const counters: string[] = []
  return {
    factLog,
    counters,
    evidence: { kind: 'recorded', factLog, recordedIds: new Set() },
    emitCounter: name => void counters.push(name),
  }
}

/** Trace custody with no bound fact log (projections report `unbound`). */
export const unboundBrowserTraces = (): BrowserTraceCustody => ({
  evidence: { kind: 'unbound', reason: 'test: no run fact log bound' },
  emitCounter: () => undefined,
})
