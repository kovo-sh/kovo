/**
 * The ONE request-init normalizer of every brokered proof send (`layer: verify`): `user.fetch(url, init)`,
 * `kovo.http(persona, url, init)` and `kovo.jar().fetch(url, init)` take the same Fetch `RequestInit` spelling plus the
 * kovo carriers (`json`, `form`, `multipart`, ...).
 *
 *   - `headers` is a Fetch `HeadersInit`: a record, `[name, value]` pairs or a realm `Headers`;
 *   - `redirect` is the Fetch redirect mode: `'manual'` (the default: a 3xx is the response), `'error'` (a redirect
 *     response rejects with the Fetch `TypeError`, {@link refuseRedirectResponse}) or `'follow'` (explore only: the host
 *     refuses it in a proof round, a `kovo.sync` arm and a jar);
 *   - `role` fails closed: slot attribution is `kovo.diff` / `kovo.bind`, never a silent settlement tag;
 *   - a `ReadableStream` body fails with the Fetch `TypeError` (proof requests do not stream).
 * Normalizing is idempotent, so `user.fetch` runs it at the call (a misuse throws synchronously) and `kovo.http` again
 * over its own snapshot.
 */
import { isRealmBodyStream } from './prove-realm-fetch-web.ts'
import { isPrimitive, type ProveSandboxApiMisuseError } from './prove-sandbox-misuse.ts'

const REDIRECT_MODES = { manual: true, error: true, follow: true } as const
/** Fetch `RequestRedirect`. */
export type FetchRedirectMode = keyof typeof REDIRECT_MODES

const isRedirectMode = (v: unknown): v is FetchRedirectMode =>
  typeof v === 'string' && Object.hasOwn(REDIRECT_MODES, v)

/** A request init in the one spelling the wire codec reads (`redirect` validated; pairs joined into a record). */
export type NormalizedFetchInit = Record<string, unknown> & {
  readonly redirect: FetchRedirectMode
}

/**
 * Fetch `HeadersInit` `[name, value]` pairs as one header record: a repeated name (any case) joins its values with
 * `, ` exactly as `Headers.append`; a record or a realm `Headers` passes through (the codec reads both).
 */
function headersInitOf(raw: unknown, misuse: (why: string) => ProveSandboxApiMisuseError): unknown {
  if (!Array.isArray(raw)) return raw
  const joined = new Map<string, readonly [string, string]>()
  for (const pair of raw as readonly unknown[]) {
    const [name, value] = Array.isArray(pair) && pair.length === 2 ? (pair as unknown[]) : []
    if (typeof name !== 'string' || !isPrimitive(value))
      throw misuse('headers pairs must each be [name, string | number | boolean]')
    const prior = joined.get(name.toLowerCase())
    joined.set(
      name.toLowerCase(),
      prior ? [prior[0], `${prior[1]}, ${String(value)}`] : [name, String(value)],
    )
  }
  return Object.fromEntries(joined.values())
}

export function normalizeFetchInit(
  init: Readonly<Record<string, unknown>>,
  misuse: (why: string) => ProveSandboxApiMisuseError,
): NormalizedFetchInit {
  const { redirect = 'manual', headers, ...rest } = init
  if (Object.hasOwn(rest, 'role'))
    throw misuse('no role option: slots are kovo.diff arms or kovo.bind({ <slot>: res })')
  if (isRealmBodyStream(rest['body']))
    throw new TypeError(
      "a ReadableStream body needs duplex: 'half', which proof requests do not stream; " +
        'send the bytes (body: await res.bytes())',
    )
  if (!isRedirectMode(redirect))
    throw misuse(`redirect must be 'manual', 'error' or 'follow' (got ${JSON.stringify(redirect)})`)
  return {
    ...rest,
    ...(headers === undefined ? {} : { headers: headersInitOf(headers, misuse) }),
    redirect,
  }
}

/** Fetch redirect statuses (a `redirect: 'error'` fetch rejects on one). */
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])

/** Fetch `redirect: 'error'`: reject a redirect response (the exchange stays recorded); other modes pass it. */
export function refuseRedirectResponse(mode: FetchRedirectMode, status: number): void {
  if (mode === 'error' && REDIRECT_STATUSES.has(status))
    throw new TypeError(`fetch failed: redirect mode is 'error' and the response is a redirect`)
}
