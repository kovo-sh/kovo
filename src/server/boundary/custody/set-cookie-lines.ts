/**
 * The `Set-Cookie` line reader of both cookie jars. A proxy may fold several lines into one comma-joined field; the wire
 * codec (`setCookieEntries`) cuts a fold only before an RFC 2616 token name and hands every other comma back as an
 * ambiguous segment. Custody names are wider (`app[session]`, {@link isCustodyCookieName}), so a segment that opens with
 * folding whitespace and a custody name directly followed by `=` starts its own cookie here.
 */
import { setCookieEntries } from '../../core/http/html-wire-codec.ts'
import { isCustodyCookieName } from './vault-bundle.ts'

/** Whether `segment` (the text just past a comma) opens a folded cookie; a DQUOTE in the name is value text (JSON). */
function opensFoldedCookie(segment: string): boolean {
  const pair = segment.trimStart()
  const name = pair.slice(0, pair.indexOf('='))
  return (
    pair.length < segment.length &&
    pair.includes('=') &&
    !name.includes('"') &&
    isCustodyCookieName(name)
  )
}

/** Whether a DQUOTE opened in `head` closes in `tail`: the comma between them is cookie-value text. */
const insideQuotes = (head: string, tail: string): boolean =>
  head.split('"').length % 2 === 0 && tail.includes('"')

/** Every `Set-Cookie` line of a header value (one field, `\n`-joined fields, or a list of fields), each trimmed. */
export function custodySetCookieLines(value: string | readonly string[] | undefined): string[] {
  if (value === undefined) return []
  const fields = typeof value === 'string' ? [value] : value
  return fields.flatMap(setCookieEntries).flatMap(segments => {
    const lines: string[] = []
    let line = segments[0] ?? ''
    for (const [index, segment] of segments.entries()) {
      if (index === 0) continue
      if (opensFoldedCookie(segment) && !insideQuotes(line, segments.slice(index).join(','))) {
        lines.push(line)
        line = segment
      } else line += `,${segment}`
    }
    return [...lines, line].map(text => text.trim()).filter(text => text.length > 0)
  })
}
