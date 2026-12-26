/**
 * The one classifier of an HTTP request target: `canonical` (every parser reads the same path) or `ambiguous` (a dot
 * segment or an encoded separator, which the target's own router may read differently than the host does). An ambiguous
 * target is written to the wire verbatim, on a single local-lab hop only, and every policy that decides on a path
 * (denylists, destructive-content screen) decides on all of its {@link AdmittedRequestTarget} `readings`.
 */
import { posix } from 'node:path'
import {
  canonicalPathAndQuery,
  hasUnsafeAdmissionPath,
  type CanonicalPathAndQuery,
} from '../../core/scope/policy.ts'

declare const rawWirePathBrand: unique symbol

/** An origin-form request target of visible octets, minted only by {@link classifyRequestTarget}. */
export type RawWirePath = string & { readonly [rawWirePathBrand]: true }

export type AdmittedRequestTarget =
  | { readonly kind: 'canonical'; readonly path: CanonicalPathAndQuery }
  | {
      readonly kind: 'ambiguous'
      readonly raw: RawWirePath
      /** The route prefixes a server may resolve `raw` to ({@link routeReadings}); never empty. */
      readonly readings: readonly CanonicalPathAndQuery[]
    }

/** Origin-form with no authority or fragment, inside Node's request-target octets (no space, control, DEL, > 0xff). */
const isRawWirePath = (path: string): path is RawWirePath =>
  path.startsWith('/') &&
  !path.startsWith('//') &&
  !path.startsWith('/\\') &&
  !path.includes('#') &&
  // @syntactic-regex: rfc RFC 9112 §3.2 request-target — octets outside the visible range are never legal
  !/[^!-~\u0080-ÿ]/.test(path)

/** One percent-decoding pass over the ASCII octets: only they can spell a separator or a dot segment. */
const decodeAsciiOctets = (path: string): string =>
  // @syntactic-regex: rfc RFC 3986 §2.1 percent-encoding of one US-ASCII octet
  path.replace(/%([0-7][0-9a-f])/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))

/** The leading segments every parser agrees on: `path` up to its first ambiguous segment. */
function literalPrefix(path: string): string {
  const segments = path.split('/').filter(segment => segment !== '')
  const cut = segments.findIndex(hasUnsafeAdmissionPath)
  return `/${(cut < 0 ? segments : segments.slice(0, cut)).join('/')}`
}

/** `path` without its matrix parameters (RFC 3986 §3.3): each segment up to its first `;`. */
const withoutPathParameters = (path: string): string =>
  path
    .split('/')
    .map(segment => segment.split(';', 1)[0]!)
    .join('/')

/** `text` with `\` read literally and as `/`. */
const separatorSpellings = (text: string): readonly string[] => [text, text.replaceAll('\\', '/')]

/**
 * Every route a server may resolve `raw` to: as spelled and dot-resolved, before and after each decoding pass, with `\`
 * read literally and as `/`, and with matrix parameters kept or stripped at any pass (a server may strip them before or
 * after it decodes). A pass that decodes anything shortens the text, so each walk ends on its own.
 */
function routeReadings(raw: RawWirePath): readonly CanonicalPathAndQuery[] {
  const query = raw.indexOf('?')
  const search = query < 0 ? '' : raw.slice(query)
  const readings = new Set<CanonicalPathAndQuery>()
  const addReadings = (spelled: string): void => {
    for (const path of [spelled, posix.normalize(spelled)]) {
      const reading = canonicalPathAndQuery(`${literalPrefix(path)}${search}`)
      if (reading !== null) readings.add(reading)
    }
  }
  /** Parameter-stripped texts already walked: a walk that meets one has nothing new to add. */
  const stripped = new Set<string>()
  let text = query < 0 ? raw : raw.slice(0, query)
  for (;;) {
    for (const spelled of separatorSpellings(text)) {
      addReadings(spelled)
      let bare = withoutPathParameters(spelled)
      while (!stripped.has(bare)) {
        stripped.add(bare)
        separatorSpellings(bare).forEach(addReadings)
        bare = decodeAsciiOctets(bare)
      }
    }
    const decoded = decodeAsciiOctets(text)
    if (decoded === text) return [...readings]
    text = decoded
  }
}

/**
 * Classify `rawPath` (`url` is it resolved on its origin). `null` = refused: an ambiguous path on a hop that may not
 * carry one (`ambiguousAdmissible: false`) or one no request line can spell, or a path with no canonical form.
 */
export function classifyRequestTarget(
  rawPath: string,
  url: URL,
  ambiguousAdmissible: boolean,
): AdmittedRequestTarget | null {
  // A lone `.` segment is no confusion risk, so a hop that cannot send it verbatim sends the resolved path instead.
  const verbatimOnly = ambiguousAdmissible && rawPath.split('?', 1)[0]!.split('/').includes('.')
  if (verbatimOnly || hasUnsafeAdmissionPath(rawPath)) {
    return ambiguousAdmissible && isRawWirePath(rawPath) && !url.pathname.startsWith('//')
      ? { kind: 'ambiguous', raw: rawPath, readings: routeReadings(rawPath) }
      : null
  }
  const wire = `${url.pathname}${url.search}`
  const path = canonicalPathAndQuery(wire)
  return path !== null && path === wire ? { kind: 'canonical', path } : null
}

/** Every path a policy must decide on before the target is sent. */
export const targetReadings = (target: AdmittedRequestTarget): readonly CanonicalPathAndQuery[] =>
  target.kind === 'canonical' ? [target.path] : target.readings

/** The verbatim request target the wire writer must send (`undefined`: the parsed URL is already it). */
export const rawWirePathOf = (target: AdmittedRequestTarget | undefined): RawWirePath | undefined =>
  target?.kind === 'ambiguous' ? target.raw : undefined
