/**
 * `kovo.crossSite` SDK surface (`layer: verify`, documentation only): the member doc, type, and supporting
 * `KovoCrossSite*` declarations rendered into `kovo.d.ts` for the host virtual cross-site origin primitive
 * (`prove-cross-site.ts`).
 */
import type { SdkMemberSpec } from './sdk-surface-types.ts'

export const CROSS_SITE_MEMBER: SdkMemberSpec = {
  type: '(routes?: KovoCrossSiteRoutes | ((origin: string) => KovoCrossSiteRoutes)) => Promise<KovoCrossSiteOrigin>',
  doc: [
    'Host-owned virtual cross-site origin (`kovo-xs-<hex>.invalid` on the target scheme) with isolated Mode 2 ' +
      'Chromium pages (`newPage`), replay-aware `waitForRequest`, and default `200 OK` capture for served routes.',
  ],
  optional: false,
}

export const KOVO_CROSS_SITE_DECLARATIONS = `
/** One static route served by a virtual cross-site origin (\`string\` = \`200 OK\` HTML). */
type KovoCrossSiteRoute =
  | string
  | {
      status?: number
      headers?: Record<string, string>
      body?: string
      contentType?: string
    }
type KovoCrossSiteRoutes = Record<string, KovoCrossSiteRoute>
/** One request captured by the host virtual cross-site origin server (masked). */
interface KovoCrossSiteRequest {
  /** A string property: read \`r.method\`, not \`r.method()\` (only \`KovoPageRequest\` has the Playwright method). */
  readonly method: string
  readonly url: string
  readonly path: string
  readonly query: Readonly<Record<string, string>>
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  readonly bodyTruncated: boolean
}
type KovoCrossSiteRequestMatcher =
  | string
  | RegExp
  | ((request: KovoCrossSiteRequest) => boolean | Promise<boolean>)
/** Host-owned virtual cross-site origin returned by \`kovo.crossSite(routes?)\` (closed on round exit). */
interface KovoCrossSiteOrigin {
  readonly origin: string
  /** Isolated Mode 2 Chromium page seeded with \`user\`'s own cookies (or anonymous when omitted / \`anon\`). */
  newPage(user?: KovoUser | KovoPersonaId): Promise<KovoPage>
  /**
   * Replay-aware wait: returns an already-captured matching request first, else waits for the next one.
   * \`options\` is \`{ timeout?: number }\` in ms (not \`timeoutMs\`); on the result \`r.method\` is a property.
   */
  waitForRequest(
    matcher?: KovoCrossSiteRequestMatcher,
    options?: KovoPageTimeout,
  ): Promise<KovoCrossSiteRequest>
  /** Every request captured on this origin so far (masked). */
  requests(): readonly KovoCrossSiteRequest[]
  close(): Promise<void>
}
`
