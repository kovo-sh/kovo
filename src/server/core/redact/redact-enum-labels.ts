/**
 * Capability labels of a JSON string array (`["users:read","orders:read","token:read"]`) that only look like a credential
 * assignment: `token:read` has the shape of `password:letmein`, so shape alone never decides. A label stays readable only
 * when the same array states every word after its credential name in clear under at least two other names. Such a word is
 * shared vocabulary, and keeping the label shows no byte the array did not already show.
 */

/** One part of a label: `users`, `read`. A longer run may be a token. */
const isLabelPart = (part: string): boolean =>
  part.length >= 2 &&
  part.length <= LABEL_PART_LENGTH &&
  isLowerLetter(part[0]!) &&
  [...part].every(c => isLowerLetter(c) || (c >= '0' && c <= '9') || '_.-'.includes(c))

const LABEL_PART_LENGTH = 25
const isLowerLetter = (c: string): boolean => c >= 'a' && c <= 'z'

/** The parts of `resource:action[:action…]` in lower case; `null`: any other text. */
function labelPartsOf(text: string): readonly string[] | null {
  const parts = text.split(':')
  return parts.length >= 2 && parts.every(isLabelPart) ? parts : null
}

/** Names that must share a word before it is vocabulary: two equal settings (`user:admin`, `password:admin`) are not. */
const MIN_ATTESTING_NAMES = 2

interface ArrayElement {
  readonly start: number
  readonly text: string
}

/** The first offset at or after `at` that holds no JSON whitespace (RFC 8259 §2). */
function afterSpace(text: string, at: number): number {
  let next = at
  while (next < text.length && ' \t\n\r'.includes(text[next]!)) next += 1
  return next
}

/** The string elements of every whole array that holds nothing else. Linear: no character is scanned for two arrays. */
function stringArraysOf(text: string): readonly (readonly ArrayElement[])[] {
  const arrays: ArrayElement[][] = []
  for (let open = text.indexOf('['); open >= 0;) {
    const elements: ArrayElement[] = []
    let at = afterSpace(text, open + 1)
    while (text[at] === '"') {
      const start = at + 1
      const close = text.indexOf('"', start)
      if (close < 0) return arrays
      const element = text.slice(start, close)
      at = afterSpace(text, close + 1)
      // An escape may have hidden the real closing quote: nothing here is read as an array.
      if (element.includes('\\')) break
      elements.push({ start, text: element })
      if (text[at] === ']') arrays.push(elements)
      if (text[at] !== ',') break
      at = afterSpace(text, at + 1)
    }
    open = text.indexOf('[', at)
  }
  return arrays
}

/** `text` with each attested capability label overwritten by `maskChar` at equal length. */
export function maskCapabilityEnumLabels(
  text: string,
  isCredentialName: (name: string) => boolean,
  maskChar: string,
): string {
  const namesCredential = (segment: string): boolean => segment.split('.').some(isCredentialName)
  const parts: string[] = []
  let cursor = 0
  for (const elements of stringArraysOf(text)) {
    const labels = elements.flatMap(e => {
      const segments = labelPartsOf(e.text)
      return segments === null ? [] : [{ ...e, segments }]
    })
    const masked = labels.filter(l => l.segments.some(namesCredential))
    if (masked.length === 0) continue
    const namesOfWord = new Map<string, Set<string>>()
    for (const { segments } of labels) {
      if (segments.some(namesCredential)) continue
      const [name = '', ...words] = segments
      for (const word of words)
        namesOfWord.set(word, (namesOfWord.get(word) ?? new Set()).add(name))
    }
    for (const { start, text: label, segments } of masked) {
      const words = segments.slice(segments.findIndex(namesCredential) + 1)
      const isVocabulary = words.every(
        word => (namesOfWord.get(word)?.size ?? 0) >= MIN_ATTESTING_NAMES,
      )
      if (!isVocabulary) continue
      parts.push(text.slice(cursor, start), maskChar.repeat(label.length))
      cursor = start + label.length
    }
  }
  return cursor === 0 ? text : parts.join('') + text.slice(cursor)
}
