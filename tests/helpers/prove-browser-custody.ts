/**
 * Canonical test factory for the `kovo.browser` round custody port (`ProveBrowserCustody`): identity handle
 * resolution, an empty exchange ledger, and every recorded armed navigation collected in `navigations`.
 */
import type { ProveBrowserCustody } from '../../src/server/verify/coding-prove/prove-browser.ts'
import type { BrowserAttestationRecord } from '../../src/server/verify/coding-prove/prove-round-state.ts'

export function testBrowserCustody(): ProveBrowserCustody & {
  readonly navigations: Omit<BrowserAttestationRecord, 'navigationId'>[]
} {
  const navigations: Omit<BrowserAttestationRecord, 'navigationId'>[] = []
  return {
    navigations,
    resolveUrl: href => href,
    resolveText: text => text,
    exchangeCount: () => 0,
    recordNavigation: nav => void navigations.push(nav),
  }
}
