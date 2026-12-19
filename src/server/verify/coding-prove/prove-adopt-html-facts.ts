/** Attribute facts from HTML response text, read through the shared WHATWG HTML codec (`core/http/html-wire-codec.ts`). */
import { htmlTokens } from '../../core/http/html-wire-codec.ts'

type IdAttribute = 'href' | 'action' | 'value'

// @syntactic-regex: rfc — decimal integer or RFC 4122 canonical UUID scalar.
const ID_TOKEN_RE = /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i

export const isIdToken = (value: string): boolean => ID_TOKEN_RE.test(value)

const isIdAttribute = (name: string): name is IdAttribute =>
  name === 'href' || name === 'action' || name === 'value'

/** Decode the ampersand character reference in one pass, before interpreting URL delimiters. */
export function decodeAttributeAmpersands(value: string): string {
  let decoded = ''
  let start = 0
  for (let amp = value.indexOf('&'); amp !== -1; amp = value.indexOf('&', amp + 1)) {
    if (value.startsWith('&amp;', amp) || value.startsWith('&AMP;', amp)) {
      decoded += value.slice(start, amp) + '&'
      start = amp + '&amp;'.length
    }
  }
  return decoded + value.slice(start)
}

function pathSegmentNamesId(segment: string): boolean {
  if (!segment.includes('%')) return isIdToken(segment)
  try {
    return isIdToken(decodeURIComponent(segment))
  } catch (error) {
    if (error instanceof URIError) return false
    throw error
  }
}

function urlNamesId(value: string): boolean {
  let url: URL
  try {
    url = new URL(value, 'https://kovo.invalid')
  } catch (error) {
    if (error instanceof TypeError) return false
    throw error
  }
  if (url.pathname.split('/').some(pathSegmentNamesId)) return true
  for (const parameter of url.searchParams.values()) {
    if (isIdToken(parameter)) return true
  }
  return false
}

/** Count tags whose attributes name an ID. Only counts leave the scanner. */
export function htmlIdAttributeFacts(html: string): Record<IdAttribute, number> {
  const counts = { href: 0, action: 0, value: 0 }
  for (const token of htmlTokens(html)) {
    if (token.kind !== 'tag' || token.inTemplate) continue
    for (const { name, value: raw } of token.attributes) {
      if (!isIdAttribute(name)) continue
      const value = decodeAttributeAmpersands(raw)
      if (name === 'value' ? isIdToken(value) : urlNamesId(value)) counts[name] += 1
    }
  }
  return counts
}
