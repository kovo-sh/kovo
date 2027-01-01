import { decodeHtmlCharRefs, namedCharRefAt } from '../http/html-char-refs.ts'

/** A text as a browser reads it: its HTML character references decoded once. */
export interface DecodedRefs {
  readonly text: string
  /** Where each UTF-16 unit of `text` starts in the written text; one more entry holds the end of the last. */
  readonly at: Int32Array
}

// @syntactic-regex: rfc WHATWG HTML §13.5 — one numeric or named character reference, its `;` optional
const CHAR_REF = /&(?:#[xX][\da-fA-F]+|#\d+|[a-zA-Z][\da-zA-Z]*);?/g

// @syntactic-regex: rfc WHATWG HTML §13.5 — a character reference that the end of the text may have cut
const CUT_REF = /^&(?:#(?:[xX][\da-fA-F]*|\d*)|[a-zA-Z][\da-zA-Z]*)?$/

/** The character the reference `ref` stands for and how much of `ref` it takes; `null`: it is plain text. */
function readRef(ref: string): { readonly text: string; readonly end: number } | null {
  if (ref[1] !== '#') return namedCharRefAt(ref, 0)
  const text = decodeHtmlCharRefs(ref, 'attribute')
  return text === ref ? null : { text, end: ref.length }
}

/** `written` decoded, or `null` when it holds no reference. Of a `clipped` text, a reference cut by the end is left out. */
export function decodeRefs(written: string, clipped = false): DecodedRefs | null {
  if (!written.includes('&')) return null
  const last = written.lastIndexOf('&')
  const end = clipped && CUT_REF.test(written.slice(last)) ? last : written.length
  const at = new Int32Array(written.length + 1)
  const parts: string[] = []
  let length = 0
  let from = 0
  const copy = (to: number): void => {
    parts.push(written.slice(from, to))
    while (from < to) at[length++] = from++
  }
  for (const { 0: ref, index } of written.matchAll(CHAR_REF)) {
    if (index >= end) break
    const read = readRef(ref)
    if (read === null) continue
    copy(index)
    parts.push(read.text)
    for (let unit = 0; unit < read.text.length; unit += 1) at[length++] = index
    from = index + read.end
  }
  if (from === 0 && end === written.length) return null
  copy(end)
  at[length] = written.length
  return { text: parts.join(''), at }
}
