/**
 * `kovo.crossSite` SDK surface (`layer: verify`, documentation only): the member doc + inline type the rendered
 * `kovo.d.ts` carries for the host cross-site forgery primitive (`prove-cross-site.ts`; `victim` also accepts a persona
 * id, `form` also `URLSearchParams`, and the result also carries `reason`, `status`, `twinStatus`). Kept terse: the
 * `kovo.d.ts` byte budget is shared by every member.
 */
import type { SdkMemberSpec } from './sdk-surface-spec.ts'

export const CROSS_SITE_MEMBER: SdkMemberSpec = {
  type:
    "(o: { victim: KovoUser; method: 'GET' | 'POST'; url: string; read: string; " +
    'form?: Record<string, string> }) => Promise<{ confirmed: boolean; reasonCode: string }>',
  doc: ['`browser_csrf` forgery: twin, then `victim`; `read` brackets each.'],
  optional: false,
}
