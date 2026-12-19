/**
 * HTML veto text (R3-05 confirmation kernel): what a browser would show of a control body, for ABSENCE checks only.
 *
 * HTML stays out of the wire-leaf sniff order and never yields credited body leaves (`wire-body-dispatch.ts`); its one
 * kernel role is to widen a "the control never shows this value" veto. A public copy the control serves entity-encoded
 * (`alice&#64;corp.test`), split by inline markup (`<b>alice</b> smith`) or re-wrapped across lines is still a public
 * copy, so it must veto a private-leaf claim exactly like the raw-byte match does.
 *
 * Soundness: the result is only ever unioned into veto haystacks, so extra text can only reject a claim, never confirm
 * one. The canonical tokenizer (`html-dom-codec.ts`) is total; a tail it discards (EOF inside a tag) is still covered by
 * the whole-body decoded view.
 */
import { htmlDomTokens } from '../core/http/html-dom-codec.ts'
import { decodeHtmlWireCharRefs } from '../core/http/html-wire-codec.ts'

const isAsciiWhitespace = (c: string): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\f' || c === '\r'

/** Every WHATWG ASCII-whitespace run as one space (inter-element whitespace a browser renders as one space). */
function collapseAsciiWhitespace(text: string): string {
  let out = ''
  let inRun = false
  for (const c of text) {
    if (!isAsciiWhitespace(c)) out += c
    else if (!inRun) out += ' '
    inRun = isAsciiWhitespace(c)
  }
  return out
}

/**
 * Veto haystack of a body read as HTML: the character-reference-decoded body, the document's decoded text content
 * (text runs and RCDATA / RAWTEXT bodies concatenated, comments dropped) and that text content whitespace-collapsed.
 * `''` for a body with no markup (the raw body already covers it).
 */
export function htmlVetoText(body: string): string {
  if (!body.includes('<') && !body.includes('&')) return ''
  let textContent = ''
  for (const token of htmlDomTokens(body).tokens) {
    if (token.kind === 'text') textContent += decodeHtmlWireCharRefs(token.raw)
    else if (token.kind === 'rawText') textContent += decodeHtmlWireCharRefs(token.text)
  }
  return [decodeHtmlWireCharRefs(body), textContent, collapseAsciiWhitespace(textContent)].join(
    '\n',
  )
}
