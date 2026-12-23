/**
 * The ONE universal lexical liveness grammar for Tier 2 Judged citations (`span-attestor.ts` `SourceLiveness`), used by
 * the run-close Judged pass and the offline trajectory replay. Pure string scanning: zero parser, AST or IR imports.
 *
 * A cited line counts as executable only when it is NOT:
 *   - blank;
 *   - comment-only in ANY grammar a cited file can come from (full-line `//`, `/* … *\/`, `# ` comments and `"""` /
 *     `'''` docstring interiors, plus every grammar's line-comment opener: `#`, `--`, `//`, `/*`, `<!--`);
 *   - inside a prose document (Markdown / plain text / reStructuredText / AsciiDoc): no line of prose is executable.
 * Lexical only: zero call-graph or reachability analysis, so a Spring annotation, a Django decorator, a YAML policy
 * key, or a SQL grant line stays live exactly like a JS guard call. Masking more is the fail-closed direction: a live
 * `#[attr]` or `--flag` line only rejects the citation, never mints a Judged verdict.
 */
import { extname } from 'node:path'
import type { SourceLiveness } from './span-attestor.ts'

/** Prose document formats: every line is text for humans, never code the app executes. */
// @syntactic-regex: wire-grammar IANA media-type file extensions of prose document formats — never authz / role / tenancy vocabulary
const PROSE_DOCUMENT_EXTENSIONS: ReadonlySet<string> = new Set([
  '.md',
  '.markdown',
  '.mdx',
  '.txt',
  '.rst',
  '.adoc',
  '.asciidoc',
])

/**
 * Copy-on-write edit buffer over `text`, one slot per UTF-16 code unit: `0` keeps the original unit, any other value is
 * the replacement unit. Never allocates a per-character string array.
 */
interface MaskBuf {
  readonly text: string
  readonly over: Uint16Array
}
const NL = 10,
  CR = 13,
  SPACE = 32
const unitAt = (out: MaskBuf, k: number): number => out.over[k] || out.text.charCodeAt(k)
function blank(out: MaskBuf, from: number, to: number): void {
  for (let k = Math.max(0, from); k < Math.min(out.over.length, to); k += 1) {
    const u = unitAt(out, k)
    if (u !== NL && u !== CR) out.over[k] = SPACE
  }
}
/** The edited text: untouched runs are sliced from the original (lone surrogates included), edits are repeated units. */
function renderMask(out: MaskBuf): string {
  const { text, over } = out
  let res = ''
  for (let k = 0; k < over.length;) {
    const u = over[k]!
    let j = k + 1
    while (j < over.length && over[j] === u) j += 1
    res += u === 0 ? text.slice(k, j) : String.fromCharCode(u).repeat(j - k)
    k = j
  }
  return res
}

/** Index just past the line-bounded string opened by the quote at `i` (backslash escapes), or its line break. */
function skipLineString(text: string, i: number): number {
  for (let k = i + 1; k < text.length; k += 1) {
    if (text[k] === '\\') k += 1
    else if (text[k] === text[i]) return k + 1
    else if (text[k] === '\n') return k
  }
  return text.length
}

/** Index of the closing triple quote of the block opened at `open` (three `q`s, backslash escapes), or -1. */
function tripleQuoteClose(text: string, open: number, q: string): number {
  for (let k = open + 3; k + 2 < text.length; k += 1) {
    if (text[k] === '\\') k += 1
    else if (text[k] === q && text[k + 1] === q && text[k + 2] === q) return k
  }
  return -1
}

const lineEnd = (text: string, from: number): number => {
  const nl = text.indexOf('\n', from)
  return nl < 0 ? text.length : nl
}

/** End of a full-line comment starting at `k` (the line's first non-blank character), or -1 when none starts there. */
function fullLineCommentEnd(text: string, k: number): number {
  if (text.startsWith('//', k)) return lineEnd(text, k)
  if (text.startsWith('/*', k)) {
    const close = text.indexOf('*/', k + 2)
    return close < 0 ? text.length : close + 2
  }
  // `# x` / bare `#`: never `#include`, `#[attr]`, `#!` or a private `#field`.
  const next = text[k + 1]
  return text[k] === '#' && (next === undefined || next === ' ' || next === '\t' || next === '\n')
    ? lineEnd(text, k)
    : -1
}

function backtickClose(text: string, open: number): number {
  for (let k = open + 1; k < text.length; k += 1) {
    if (text[k] === '\\') k += 1
    else if (text[k] === '`') return k
  }
  return -1
}

/**
 * Line-preserving copy of `text` with full-line comments (`//`, `/* … *\/`, `# `) and the interiors of multi-line
 * `"""` / `'''` string blocks blanked. Strings, backtick templates and mid-line comments are skipped so their content
 * never opens a comment or a block. Only ever blanks characters: line count and live offsets are unchanged.
 */
function maskLexicalComments(text: string): string {
  const out: MaskBuf = { text, over: new Uint16Array(text.length) }
  let atLineHead = true
  for (let k = 0; k < text.length;) {
    const c = text[k]!
    if (c === '\n' || c === ' ' || c === '\t' || c === '\r') {
      if (c === '\n') atLineHead = true
      k += 1
      continue
    }
    const commentEnd = atLineHead ? fullLineCommentEnd(text, k) : -1
    atLineHead = false
    if (commentEnd >= 0) {
      blank(out, k, commentEnd)
      k = commentEnd
    } else if ((c === '"' || c === "'") && text[k + 1] === c && text[k + 2] === c) {
      const close = tripleQuoteClose(text, k, c)
      if (close >= 0) blank(out, k + 3, close) // string content, never code
      k = close >= 0 ? close + 3 : k + 3
    } else if (c === '"' || c === "'") k = skipLineString(text, k)
    else if (c === '`') {
      const close = backtickClose(text, k)
      k = close < 0 ? text.length : close + 1
    } else if (text.startsWith('//', k) || (c === '#' && text[k + 1] === ' ')) k = lineEnd(text, k)
    else if (text.startsWith('/*', k)) {
      const close = text.indexOf('*/', k + 2)
      k = close < 0 ? text.length : close + 2
    } else k += 1
  }
  return renderMask(out)
}

/** Whether `body` (a line from its first non-blank character) opens a comment in any grammar a cited file can use. */
function opensAnyGrammarComment(body: string): boolean {
  const [a, b] = [body[0], body[1]]
  return (
    a === '#' ||
    (a === '-' && b === '-') ||
    (a === '/' && (b === '/' || b === '*')) ||
    body.startsWith('<!--')
  )
}

export const LEXICAL_SPAN_LIVENESS: SourceLiveness = Object.freeze({
  liveLines: (path: string, text: string): readonly boolean[] => {
    const lines = text.split('\n')
    if (PROSE_DOCUMENT_EXTENSIONS.has(extname(path).toLowerCase())) return lines.map(() => false)
    const masked = maskLexicalComments(text).split('\n')
    return lines.map((line, i) => {
      const kept = (masked[i] ?? '').trim()
      return kept !== '' && !opensAnyGrammarComment(line.trimStart())
    })
  },
})
