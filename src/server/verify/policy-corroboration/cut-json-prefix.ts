/**
 * The part of a cut JSON answer that is known whole. A capture that stopped early may end inside a string or a number, and
 * nothing says how the wire went on, so a value counts only when a delimiter follows it: everything after the last one is
 * dropped, even a string whose closing quote is the last byte captured. Pure text, no field name decides.
 */

const CLOSER_OF: ReadonlyMap<string, string> = new Map([
  ['{', '}'],
  ['[', ']'],
])

/**
 * `text` up to its last complete member, with the containers still open there closed, or `null`: no member is complete, or
 * the brackets do not nest. The caller parses the result, which rejects any other malformed text.
 */
export function wholeJsonPrefixOf(text: string): string | null {
  const closers: string[] = []
  /** Past the last complete member, and how many containers were open there (none of them closes later). */
  let [end, depth] = [0, 0]
  let isInString = false
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charAt(i)
    if (isInString) {
      if (ch === '\\') i += 1
      else if (ch === '"') isInString = false
      continue
    }
    const closer = CLOSER_OF.get(ch)
    if (ch === '"') isInString = true
    else if (closer !== undefined) closers.push(closer)
    else if (ch === ',' || ch === '}' || ch === ']') {
      if (ch !== ',' && closers.pop() !== ch) return null
      end = ch === ',' ? i : i + 1
      depth = closers.length
    }
  }
  if (end === 0) return null
  return `${text.slice(0, end)}${closers.slice(0, depth).toReversed().join('')}`
}
