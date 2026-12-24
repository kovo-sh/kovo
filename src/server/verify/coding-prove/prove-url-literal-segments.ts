/**
 * Stringified-nullish path segment guard (`layer: verify`): a `kovo.http` / `user.fetch` URL
 * whose raw path carries a whole segment `undefined`, `null` or `NaN` is almost always an interpolation bug
 * (`/links/${id}` with an unset `id`). The host fails it fast as `sandbox_api_misuse` before anything reaches the
 * wire, instead of letting the 404/400 surface later as an opaque settlement rejection. The match is exact,
 * case-sensitive and on raw (still percent-encoded) path segments only, so query values (`?id=null`), partial
 * segments (`/null-ttl`), other casings (`/NULL`) and deliberate encoded probes (`/%6Eull`) stay allowed. An earlier
 * non-2xx hop of the round (a failed setup, but just as well an expected 403 control or a 302 login) never lets the
 * request through: the refusal names that hop's status, so a failed setup stays visible as the likely cause.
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

/** The refusal of a stringified nullish path segment (`prove-unset-segment-cause.ts` names its upstream cause). */
export class ProveUnsetPathSegmentError extends ProveSandboxApiMisuseError {}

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
 * Throws `sandbox_api_misuse` when `url`'s path carries a stringified nullish segment. The latest non-2xx exchange of
 * `prior` (the round's exchanges so far) is named as the possible source of the unset value (see module doc).
 */
export function assertNoStringifiedPathSegment(
  url: string,
  prior: ReadonlyArray<{ readonly status: number }>,
): void {
  const segment = stringifiedNullishSegmentOf(url)
  if (segment === null) return
  const failed = prior.findLast(ex => ex.status < 200 || ex.status > 299)
  const upstream =
    failed === undefined
      ? ''
      : `; an earlier request of this round answered ${failed.status}: check \`res.ok\` before reading an id from its body`
  throw new ProveUnsetPathSegmentError(
    `kovo.http: request path ${JSON.stringify(rawPathOf(url))} has a literal \`${segment}\` segment ` +
      `(an interpolated ID expression resolved to \`${segment}\`)${upstream}`,
    STRINGIFIED_SEGMENT_USAGE,
  )
}
