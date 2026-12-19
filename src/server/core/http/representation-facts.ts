/**
 * Request representation facts: `Content-Type` / `Content-Encoding` / multipart `boundary` parsed ONCE through the
 * shared case-insensitive `headerCI` read, so every admission/approval consumer agrees on header-name casing.
 * Pure, synchronous, zero I/O.
 */
import { type HeaderBag, headerCI } from './header-read.ts'

/** Multipart `boundary` parameter: absent, present-but-empty (`boundary=` / `boundary=""`), or a value. */
export type BoundaryFact =
  | { readonly kind: 'absent' }
  | { readonly kind: 'empty' }
  | { readonly kind: 'present'; readonly value: string }

export interface RequestRepresentationFacts {
  /** Trimmed raw `Content-Type` value (`''` when absent). */
  readonly contentType: string
  /** Lower-cased media type without parameters (`''` when absent). */
  readonly mediaType: string
  /** Lower-cased, comma-split `Content-Encoding` codings in order (empty segments kept, `[]` when absent). */
  readonly codings: readonly string[]
  /** Fail-closed: any `Content-Encoding` other than exactly one `identity` token is compressed. */
  readonly isCompressed: boolean
  readonly boundary: BoundaryFact
}

function unquote(value: string): string {
  return value.length >= 2 && value.startsWith('"') && value.endsWith('"')
    ? value.slice(1, -1)
    : value
}

function boundaryOf(contentType: string): BoundaryFact {
  for (const param of contentType.split(';').slice(1)) {
    const eq = param.indexOf('=')
    if (eq < 0 || param.slice(0, eq).trim().toLowerCase() !== 'boundary') continue
    const value = unquote(param.slice(eq + 1).trim()).trim()
    return value === '' ? { kind: 'empty' } : { kind: 'present', value }
  }
  return { kind: 'absent' }
}

export function requestRepresentationFacts(headers: HeaderBag): RequestRepresentationFacts {
  const contentType = headerCI(headers, 'content-type')
  const encoding = headerCI(headers, 'content-encoding')
  const codings = encoding === '' ? [] : encoding.split(',').map(c => c.trim().toLowerCase())
  return {
    contentType,
    mediaType: (contentType.split(';', 1)[0] ?? '').trim().toLowerCase(),
    codings,
    isCompressed: codings.length > 0 && !(codings.length === 1 && codings[0] === 'identity'),
    boundary: boundaryOf(contentType),
  }
}
