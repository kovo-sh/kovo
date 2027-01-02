/** Which WireTap document a recorded navigation loaded, compared between a probe and its clean-twin candidates. */
import type { BrowserAttestationRecord } from './prove-round-state.ts'

/** A navigation by the document it loaded, all a comparison reads of it. */
export interface LoadedNavigation {
  readonly documentLoad?: Pick<
    NonNullable<BrowserAttestationRecord['documentLoad']>,
    'finalUrl'
  > | null
}

export const withoutFragment = (href: string): string => {
  const u = new URL(href)
  u.hash = ''
  return u.href
}

/** Both navigations loaded the same WireTap document (fragment dropped); an unrecorded load never matches. */
export function sameWireDocument(a: LoadedNavigation, b: LoadedNavigation): boolean {
  if (a.documentLoad == null || b.documentLoad == null) return false
  return withoutFragment(a.documentLoad.finalUrl) === withoutFragment(b.documentLoad.finalUrl)
}
