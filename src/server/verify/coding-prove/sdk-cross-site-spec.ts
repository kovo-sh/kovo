/**
 * `kovo.crossSite` SDK surface (`layer: verify`, documentation only): the member doc, type, and supporting
 * `KovoCrossSite*` declarations rendered into `kovo.d.ts` for the host virtual cross-site origin primitive
 * (`prove-cross-site.ts`).
 */
import type { SdkMemberSpec } from './sdk-surface-types.ts'

export const CROSS_SITE_MEMBER: SdkMemberSpec = {
  type: 'KovoCrossSiteApi',
  doc: [
    'Host-owned virtual cross-site origin (`kovo-xs-<hex>.invalid` on the target scheme) with isolated Mode 2 ' +
      'Chromium pages (`newPage`), replay-aware `waitForRequest`, and default `200 OK` capture for served routes.',
    '`kovo.crossSite.submitForm(user, { action, fields })` and `kovo.crossSite.ws(user, { url })` send one cross-site ' +
      'form or open one cross-site WebSocket as `user`, with no HTML to write.',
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
/** A form as a foreign page would send it. Mint handles work in every string. */
interface KovoCrossSiteForm {
  /** Target url, absolute or relative to \`kovo.origin\`. */
  action: string
  /** Default \`'POST'\`. */
  method?: 'POST' | 'GET'
  /** Default urlencoded, or multipart when there are \`files\`. */
  enctype?: 'application/x-www-form-urlencoded' | 'multipart/form-data' | 'text/plain'
  /** Default: an empty form. A number or boolean is sent as its text. */
  fields?: Readonly<Record<string, string | number | boolean>>
  /** Chromium reports no file bytes, so a \`browser_csrf\` proof confirms only on a form without \`files\`. */
  files?: readonly { name: string; filename: string; contentType?: string; content: string }[]
  /** Longest wait for the target's answer, in ms above 0 (default 30000). */
  timeout?: number
}
interface KovoCrossSiteWsRequest {
  /** Target url (\`ws(s):\`, \`http(s):\` or relative to \`kovo.origin\`). */
  url: string
  protocol?: string | readonly string[]
  /** Text frames sent once the socket opens. */
  messages?: readonly string[]
  /** Close after this many received frames (default: when the server closes or \`timeout\` is up). */
  waitMessages?: number
  /** Longest the socket stays open, in ms above 0 (default 10000). */
  timeout?: number
}
/** \`kovo.crossSite\`: call it for an origin of your own, or use a one-call transport. */
interface KovoCrossSiteApi {
  (
    routes?: KovoCrossSiteRoutes | ((origin: string) => KovoCrossSiteRoutes),
  ): Promise<KovoCrossSiteOrigin>
  /**
   * Submit one form from a foreign origin in an isolated page with \`user\`'s own cookies (\`kovo.users.anon\`: none).
   * \`status\` is the target's first answer (a redirect included; 502 when a plain-HTTP target drops the connection).
   */
  submitForm(
    user: KovoUser | KovoPersonaId,
    form: KovoCrossSiteForm,
  ): Promise<{ readonly status: number; readonly origin: string }>
  /**
   * Open one WebSocket from a foreign origin in an isolated page with \`user\`'s own cookies. \`messages\` are the
   * received frames (binary as base64); \`closeCode\` is \`null\` when the socket never opened.
   */
  ws(
    user: KovoUser | KovoPersonaId,
    request: KovoCrossSiteWsRequest,
  ): Promise<{
    readonly connected: boolean
    readonly closeCode: number | null
    readonly messages: readonly string[]
    readonly origin: string
  }>
}
`
