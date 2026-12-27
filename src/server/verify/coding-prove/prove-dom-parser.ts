/**
 * The host-side parse behind the proof scripts' read-only DOM (`prove-dom-linkedom.ts`): the slice of `linkedom` this
 * DOM reads, the closed `DOMParser` type enum, and `createProveDocument`. `linkedom` has no JS engine, so nothing in a
 * parsed page runs.
 */
import { createRequire } from 'node:module'

/** The `linkedom` surface this module reads (declared locally: the package is resolved lazily at first parse). */
export interface LdNode {
  readonly nodeType: number
  readonly parentNode: LdNode | null
  readonly textContent: string | null
}
export interface LdElement extends LdNode {
  readonly tagName: string
  readonly localName: string
  readonly parentElement: LdElement | null
  readonly children: ArrayLike<LdElement>
  readonly outerHTML: string
  readonly innerHTML: string
  getAttribute(name: string): string | null
  hasAttribute(name: string): boolean
  getAttributeNames(): string[]
  querySelector(sel: string): LdElement | null
  querySelectorAll(sel: string): ArrayLike<LdElement>
  closest(sel: string): LdElement | null
  matches(sel: string): boolean
}
export interface LdDocument extends LdNode {
  readonly documentElement: LdElement | null
  readonly head: LdElement | null
  readonly body: LdElement | null
  querySelector(sel: string): LdElement | null
  querySelectorAll(sel: string): ArrayLike<LdElement>
}
type LdParser = new () => { parseFromString(text: string, type: string): LdDocument }

/** WebIDL `DOMParserSupportedType`: the closed enum `DOMParser.parseFromString` accepts (anything else throws). */
type DOMParserSupportedType =
  | 'text/html'
  | 'text/xml'
  | 'application/xml'
  | 'application/xhtml+xml'
  | 'image/svg+xml'
export function isDOMParserSupportedType(type: string): type is DOMParserSupportedType {
  switch (type) {
    case 'text/html':
    case 'text/xml':
    case 'application/xml':
    case 'application/xhtml+xml':
    case 'image/svg+xml':
      return true
    default:
      return false
  }
}

let parserCtor: LdParser | undefined
/** The one host parse behind `DOMParser.parseFromString` (and RCDATA reference decoding): linkedom, with the HTML
 *  parser's guaranteed `html` / `head` / `body` (linkedom keeps a fragment's first element as the root). */
export function createProveDocument(text: string, type: DOMParserSupportedType): LdDocument {
  const parser = new (linkedomParser())()
  const doc = parser.parseFromString(text, type)
  if (type !== 'text/html' || doc.documentElement?.localName === 'html') return doc
  return parser.parseFromString(
    `<!doctype html><html><head></head><body>${text}</body></html>`,
    type,
  )
}
/** `linkedom` loads on the first parse only, so a tree without it fails just the `DOMParser` call (never module load). */
function linkedomParser(): LdParser {
  if (parserCtor !== undefined) return parserCtor
  const mod = createRequire(import.meta.url)('linkedom') as { DOMParser: LdParser }
  parserCtor = mod.DOMParser
  return parserCtor
}
