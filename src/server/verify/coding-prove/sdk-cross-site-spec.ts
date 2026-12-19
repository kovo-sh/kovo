/**
 * `kovo.crossSite` SDK surface (`layer: verify`, documentation only): the member doc + type and the support types the
 * rendered `kovo.d.ts` carries for the host cross-site forgery primitive (`prove-cross-site.ts`). Kept terse: the
 * `kovo.d.ts` byte budget is shared by every member.
 */
import type { SdkMemberSpec } from './sdk-surface-spec.ts'

export const CROSS_SITE_MEMBER: SdkMemberSpec = {
  type: '(opts: KovoCrossSiteOptions) => Promise<KovoCrossSiteResult>',
  doc: [
    'Cross-site forgery (`--prove browser_csrf`): a real page on a host cross-site origin sends ONE form POST or',
    'top-level GET to `url`, cookie-less, then with only `victim` cookies; a victim GET of `read` brackets each.',
  ],
  optional: false,
}

export const CROSS_SITE_DECLARATIONS = `
interface KovoCrossSiteOptions {
  victim: KovoUser | KovoPersonaId; method: 'GET' | 'POST'; url: string; read: string
  form?: Record<string, string | number | boolean> | URLSearchParams
}
interface KovoCrossSiteResult {
  readonly confirmed: boolean; readonly reasonCode: string; readonly reason: string
  readonly status: number; readonly twinStatus: number
}
`
