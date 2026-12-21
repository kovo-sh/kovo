/**
 * Stringified-nullish path segment guard (`layer: verify`): a `kovo.http` / `user.fetch` URL
 * whose raw path carries a whole segment `undefined`, `null` or `NaN` is almost always an interpolation bug
 * (`/links/${id}` with an unset `id`). The host fails it fast as `sandbox_api_misuse` before anything reaches the
 * wire, instead of letting the 404/400 surface later as an opaque settlement rejection. The match is exact,
 * case-sensitive and on raw (still percent-encoded) path segments only, so query values (`?id=null`), partial
 * segments (`/null-ttl`), other casings (`/NULL`) and deliberate encoded probes (`/%6Eull`) stay allowed. When an
 * earlier exchange of the round already answered non-2xx, the unset value most likely derives from that failed hop's
 * body: the guard defers so the settlement attributes the upstream failure (e.g. `setup_rejected_non2xx`, glue)
 * instead of masking it as script misuse.
 */
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** What JS template interpolation renders for `undefined`, `null` and `NaN` values. */
export const JS_STRINGIFIED_SEGMENTS: Readonly<Record<'undefined' | 'null' | 'NaN', true>> = {
  undefined: true,
  null: true,
  NaN: true,
}

const STRINGIFIED_SEGMENT_USAGE =
  'build request paths from resolved values; for a deliberate literal probe percent-encode the segment ' +
  '(e.g. `/%6Eull`, `/%75ndefined`, `/%4EaN`)'

/** Raw path of `url` (scheme + authority stripped when present, cut at the first `?` or `#`). */
function rawPathOf(url: string): string {
  const end = url.search(/[?#]/)
  const beforeQuery = end === -1 ? url : url.slice(0, end)
  const authority = /^(?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\//.exec(beforeQuery)
  if (authority === null) return beforeQuery
  const rest = beforeQuery.slice(authority[0].length)
  const slash = rest.indexOf('/')
  return slash === -1 ? '' : rest.slice(slash)
}

/** The first raw path segment of `url` that is exactly a JS-stringified nullish value, or `null` when none. */
export function stringifiedNullishSegmentOf(url: string): string | null {
  for (const segment of rawPathOf(url).split('/')) {
    if (Object.hasOwn(JS_STRINGIFIED_SEGMENTS, segment)) return segment
  }
  return null
}

/**
 * Throws `sandbox_api_misuse` when `url`'s path carries a stringified nullish segment and every `prior` exchange of
 * the round answered 2xx (see module doc).
 */
export function assertNoStringifiedPathSegment(
  url: string,
  prior: ReadonlyArray<{ readonly status: number }>,
): void {
  const segment = stringifiedNullishSegmentOf(url)
  if (segment === null) return
  if (prior.some(ex => ex.status < 200 || ex.status > 299)) return
  throw new ProveSandboxApiMisuseError(
    `kovo.http: request path ${JSON.stringify(rawPathOf(url))} has a literal \`${segment}\` segment ` +
      '(an interpolated value was unset)',
    STRINGIFIED_SEGMENT_USAGE,
  )
}
