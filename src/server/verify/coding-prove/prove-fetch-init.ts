/**
 * The ONE request-init normalizer of every brokered proof send (`layer: verify`): `user.fetch(url, init)`,
 * `kovo.http(persona, url, init)` and `kovo.jar().fetch(url, init)` take the same Fetch `RequestInit` spelling plus the
 * kovo carriers (`json`, `form`, `multipart`, ...).
 *
 *   - `headers` is a Fetch `HeadersInit`: a record, `[name, value]` pairs or a realm `Headers`;
 *   - `redirect` is the Fetch redirect mode: `'manual'` (the default: a 3xx is the response), `'error'` (a redirect
 *     response rejects with the Fetch `TypeError`, {@link refuseRedirectResponse}) or `'follow'` (explore only: the host
 *     refuses it in a proof round, a `kovo.sync` arm and a jar);
 *   - the Fetch fields in {@link BENIGN_INIT_FIELDS} are accepted at the values a brokered send already honors (the
 *     jar always sends its cookies, no HTTP cache, no CORS mode, one `Referer` framing) and dropped; any other value fails closed
 *     (`credentials: 'omit'` would not be honored: send as `kovo.users.anon`), as does every other key (`signal`);
 *   - a key set to `undefined` is absent, as in any Web IDL dictionary;
 *   - `role` fails closed: slot attribution is `kovo.diff` / `kovo.bind`, never a silent settlement tag;
 *   - a `ReadableStream` body fails with the Fetch `TypeError` (proof requests do not stream).
 * Normalizing is idempotent, so `user.fetch` runs it at the call (a misuse throws synchronously) and `kovo.http` again
 * over its own snapshot.
 */
import { isRealmBodyStream } from './prove-realm-fetch-web.ts'
import { isPrimitive, ProveSandboxApiMisuseError } from './prove-sandbox-misuse.ts'

const KOVO_HTTP_REQ_FIELDS =
  'method?, headers?: { name: value } | [[name, value], ...] | Headers, query?, cookies?, ' +
  'body? | json? | form? | bodyBase64? | ' +
  'multipart?: [{ name, value? | base64?, filename?, contentType? }], ' +
  "csrf?: 'auto' | 'omit' | { from, to }, authMutation?: { kind: 'bad_sig' | ... }, " +
  "raw429?, redirect?: 'manual' | 'error' | 'follow'"

/** The one signature line every refused `user.fetch` init is answered with. */
export const KOVO_HTTP_USAGE =
  `user.fetch(url: string | URL, { ${KOVO_HTTP_REQ_FIELDS} }); ` +
  'user = kovo.user(id) or a kovo.users member; mark control / probe arms with kovo.control / kovo.probe'

const REDIRECT_MODES = { manual: true, error: true, follow: true } as const
/** Fetch `RequestRedirect`. */
export type FetchRedirectMode = keyof typeof REDIRECT_MODES

const isRedirectMode = (v: unknown): v is FetchRedirectMode =>
  typeof v === 'string' && Object.hasOwn(REDIRECT_MODES, v)

const oneOf =
  (...accepted: readonly string[]) =>
  (v: unknown): boolean =>
    typeof v === 'string' && accepted.includes(v)

/** Fetch `ReferrerPolicy`, every value (`''`: the default policy). */
const REFERRER_POLICIES = [
  '',
  'no-referrer',
  'no-referrer-when-downgrade',
  'same-origin',
  'origin',
  'strict-origin',
  'origin-when-cross-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
] as const satisfies readonly ReferrerPolicy[]

/** Fetch `RequestMode`, every value (a brokered send has no CORS filter). */
const REQUEST_MODES = [
  'cors',
  'no-cors',
  'same-origin',
  'navigate',
] as const satisfies readonly RequestMode[]

/** Fetch `RequestCache`, every value (a brokered send has no HTTP cache). */
const REQUEST_CACHES = [
  'default',
  'no-store',
  'reload',
  'no-cache',
  'force-cache',
  'only-if-cached',
] as const satisfies readonly RequestCache[]

const quoted = (values: readonly string[]): string => values.map(v => `'${v}'`).join(', ')

interface BenignInitField {
  readonly accepts: (v: unknown) => boolean
  readonly problem: string
}

/** Fetch `RequestInit` fields with no effect on a brokered send at the accepted values (never sent, never recorded). */
const BENIGN_INIT_FIELDS: Readonly<
  Record<
    'credentials' | 'cache' | 'mode' | 'keepalive' | 'priority' | 'referrerPolicy',
    BenignInitField
  >
> = {
  credentials: {
    accepts: oneOf('include', 'same-origin'),
    problem:
      "credentials must be 'include' or 'same-origin' (the user's jar always sends its cookies); " +
      'for a request without this session use kovo.users.anon.fetch(url, init)',
  },
  cache: {
    accepts: oneOf(...REQUEST_CACHES),
    problem: `cache must be one of ${quoted(REQUEST_CACHES)} (every send reaches the target)`,
  },
  mode: {
    accepts: oneOf(...REQUEST_MODES),
    problem: `mode must be one of ${quoted(REQUEST_MODES)} (every response is readable)`,
  },
  keepalive: { accepts: v => typeof v === 'boolean', problem: 'keepalive must be a boolean' },
  priority: {
    accepts: oneOf('high', 'low', 'auto'),
    problem: "priority must be 'high', 'low' or 'auto'",
  },
  referrerPolicy: {
    accepts: oneOf(...REFERRER_POLICIES),
    problem:
      `referrerPolicy must be one of ${quoted(REFERRER_POLICIES)} ` +
      '(the host frames Referer the same way for every policy; set it in headers to send your own)',
  },
}

/** Options the wire codec reads after normalization. */
const KOVO_HTTP_OPTIONS = {
  url: true,
  method: true,
  headers: true,
  query: true,
  cookies: true,
  body: true,
  json: true,
  form: true,
  bodyBase64: true,
  multipart: true,
  csrf: true,
  authMutation: true,
  raw429: true,
  redirect: true,
}
export const KOVO_HTTP_OPTION_KEYS: ReadonlySet<string> = new Set(Object.keys(KOVO_HTTP_OPTIONS))

/** A request init in the one spelling the wire codec reads (`redirect` validated; pairs joined into a record). */
export type NormalizedFetchInit = Record<string, unknown> & {
  readonly redirect: FetchRedirectMode
}

/** A structured `kovo.mint` record: the one value of a script that owns a `Symbol.toPrimitive` guard (`structuredMint`). */
const isMintRecord = (v: unknown): boolean =>
  v !== null &&
  typeof v === 'object' &&
  typeof Object.getOwnPropertyDescriptor(v, Symbol.toPrimitive)?.value === 'function'

/** Refuses a mint record sent as a header value. Data properties only: a getter of the script's never runs here. */
function refuseMintRecords(headers: unknown): void {
  if (headers === null || typeof headers !== 'object') return
  for (const [name, { value }] of Object.entries(Object.getOwnPropertyDescriptors(headers))) {
    const [field, sent] = Array.isArray(value) ? (value as unknown[]) : [name, value]
    if (isMintRecord(sent))
      throw new ProveSandboxApiMisuseError(
        `user.fetch: "headers.${typeof field === 'string' ? field : name}" is a kovo.mint record, not a string: ` +
          'send one of its string properties',
        KOVO_HTTP_USAGE,
        'misuse_mint_coercion',
      )
  }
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
  const given = Object.fromEntries(Object.entries(init).filter(([, v]) => v !== undefined))
  const { redirect = 'manual', headers, ...rest } = given
  for (const [key, field] of Object.entries(BENIGN_INIT_FIELDS)) {
    if (!Object.hasOwn(rest, key)) continue
    if (!field.accepts(rest[key])) throw misuse(field.problem)
    delete rest[key]
  }
  if (Object.hasOwn(rest, 'role'))
    throw new ProveSandboxApiMisuseError(
      "user.fetch: no role option: send the request inside kovo.probe(fn), kovo.control(fn) or kovo.control('<slot>', fn)",
      KOVO_HTTP_USAGE,
      'misuse_legacy_role_option',
    )
  if (isRealmBodyStream(rest['body']))
    throw new TypeError(
      "a ReadableStream body needs duplex: 'half', which proof requests do not stream; " +
        'send the bytes (body: await res.bytes())',
    )
  if (!isRedirectMode(redirect))
    throw misuse(`redirect must be 'manual', 'error' or 'follow' (got ${JSON.stringify(redirect)})`)
  refuseMintRecords(headers)
  const normalized = {
    ...rest,
    ...(headers === undefined ? {} : { headers: headersInitOf(headers, misuse) }),
    redirect,
  }
  const unknownKeys = Object.keys(normalized).filter(key => !KOVO_HTTP_OPTION_KEYS.has(key))
  if (unknownKeys.length > 0)
    throw new ProveSandboxApiMisuseError(
      `user.fetch: unknown option key(s): ${unknownKeys.join(', ')}`,
      KOVO_HTTP_USAGE,
      'misuse_unknown_fetch_option',
    )
  return normalized
}

/** Fetch redirect statuses (a `redirect: 'error'` fetch rejects on one). */
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])

/** Fetch `redirect: 'error'`: reject a redirect response (the exchange stays recorded); other modes pass it. */
export function refuseRedirectResponse(mode: FetchRedirectMode, status: number): void {
  if (mode === 'error' && REDIRECT_STATUSES.has(status))
    throw new TypeError(`fetch failed: redirect mode is 'error' and the response is a redirect`)
}
