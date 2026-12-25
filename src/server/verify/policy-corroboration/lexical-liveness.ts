/**
 * The ONE universal lexical liveness grammar for Tier 2 Judged citations (`span-attestor.ts` `SourceLiveness`), used by
 * the run-close Judged pass and the offline trajectory replay. Pure string scanning: zero parser, AST or IR imports.
 *
 * A cited line counts as executable only when it is NOT:
 *   - blank, or punctuation only once comments and prose strings are blanked (`}`, `{/* … *\/}`, `""")`): a live line
 *     carries at least one letter or digit of code, so a closing brace never turns a span of comments into source;
 *   - comment-only in ANY grammar a cited file can come from (`//`, `/* … *\/`, `# ` and `<!-- … -->` comments wherever
 *     they open, `"""` / `'''` strings with their delimiters, a string literal standing alone as a statement (a
 *     one-line docstring), plus every grammar's line-comment opener: `#` (an ECMAScript `#member` is code), `--`, `//`,
 *     `/*`, `<!--`);
 *   - inside a prose document (Markdown / plain text / reStructuredText / AsciiDoc): no line of prose is executable.
 * Lexical only: zero call-graph or reachability analysis, so a Spring annotation, a Django decorator, a YAML policy
 * key, or a SQL grant line stays live exactly like a JS guard call. Masking more is the fail-closed direction: a live
 * `#[attr]` or `--flag` line only rejects the citation, never mints a Judged verdict. `maskedLines` still SHOWS a
 * line-leading `#[` line, tagged `ATTRIBUTE_OR_COMMENT_MARK`, so the span-claim check can see a guard attribute.
 */
import { extname } from 'node:path'
import {
  ATTRIBUTE_OR_COMMENT_MARK,
  MASKED_SOURCE_MARK,
  type SourceLiveness,
} from './span-attestor.ts'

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

/** End of a comment opening mid-line at `k`, or -1. An unclosed mid-line `/*` (a `/api/*` glob) opens none. */
function midLineCommentEnd(text: string, k: number): number {
  if (text.startsWith('//', k)) return lineEnd(text, k)
  if (text.startsWith('/*', k)) {
    const close = text.indexOf('*/', k + 2)
    return close < 0 ? -1 : close + 2
  }
  return text[k] === '#' && text[k + 1] === ' ' ? lineEnd(text, k) : -1
}

/** End of the `<!-- … -->` comment opening at `k` (the rest of the file when never closed), or -1. */
function markupCommentEnd(text: string, k: number): number {
  if (!text.startsWith('<!--', k)) return -1
  const close = text.indexOf('-->', k + 4)
  return close < 0 ? text.length : close + 3
}

/** The string ending just before `end` is a whole statement: only blanks and an optional `;` follow on its line. */
function endsStatement(text: string, end: number): boolean {
  const rest = text.slice(end, lineEnd(text, end)).trim()
  return rest === '' || rest === ';'
}

/**
 * Line-preserving copy of `text` with every comment (`//`, `/* … *\/`, `# `, `<!-- … -->`), every `"""` / `'''` string
 * (delimiters included) and every line-head string literal that is a whole statement blanked. Other strings and backtick
 * templates are skipped so their content never opens a comment or a block. Only ever blanks characters: line count and
 * live offsets are unchanged.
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
    const lineHead = atLineHead
    atLineHead = false
    const markupEnd = markupCommentEnd(text, k)
    const commentEnd =
      markupEnd >= 0
        ? markupEnd
        : lineHead
          ? fullLineCommentEnd(text, k)
          : midLineCommentEnd(text, k)
    if (commentEnd >= 0) {
      blank(out, k, commentEnd)
      k = commentEnd
    } else if ((c === '"' || c === "'") && text[k + 1] === c && text[k + 2] === c) {
      const close = tripleQuoteClose(text, k, c)
      const end = close >= 0 ? close + 3 : k + 3
      blank(out, k, end) // string content, never code
      k = end
    } else if (c === '"' || c === "'") {
      const end = skipLineString(text, k)
      if (lineHead && endsStatement(text, end)) blank(out, k, end)
      k = end
    } else if (c === '`') {
      const close = backtickClose(text, k)
      k = close < 0 ? text.length : close + 1
    } else k += 1
  }
  return renderMask(out)
}

/** ECMAScript sources (single-file components included). */
// @syntactic-regex: wire-grammar IANA media-type file extensions of ECMAScript sources — never authz / role / tenancy vocabulary
const ECMASCRIPT_EXTENSIONS: ReadonlySet<string> = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.mts',
  '.cts',
  '.tsx',
  '.vue',
  '.svelte',
])

// @syntactic-regex: wire-grammar ECMAScript PrivateIdentifier (`#` + IdentifierStart) — never a word list
const PRIVATE_MEMBER = /^#[\p{ID_Start}$_]/u

/**
 * Whether `body` (a line of the file at `path`, from its first non-blank character) opens a comment in any grammar the file
 * can use. `#guard(user) {` is a class member in ECMAScript, where a bare `#` opens no comment.
 */
function opensAnyGrammarComment(path: string, body: string): boolean {
  if (PRIVATE_MEMBER.test(body) && ECMASCRIPT_EXTENSIONS.has(extname(path).toLowerCase()))
    return false
  const [a, b] = [body[0], body[1]]
  return (
    a === '#' ||
    (a === '-' && b === '-') ||
    (a === '/' && (b === '/' || b === '*')) ||
    body.startsWith('<!--')
  )
}

// @syntactic-regex: wire-grammar Unicode letter / digit classes (any executable token has one) — never a word list
const CODE_TOKEN = /[\p{L}\p{N}]/u

export const LEXICAL_SPAN_LIVENESS: SourceLiveness = Object.freeze({
  liveLines: (path: string, text: string): readonly boolean[] => {
    const lines = text.split('\n')
    if (PROSE_DOCUMENT_EXTENSIONS.has(extname(path).toLowerCase())) return lines.map(() => false)
    const masked = maskLexicalComments(text).split('\n')
    return lines.map((line, i) => {
      const kept = masked[i] ?? ''
      return CODE_TOKEN.test(kept) && !opensAnyGrammarComment(path, kept.trimStart())
    })
  },
  maskedLines: (path: string, text: string): readonly string[] => {
    const lines = text.split('\n')
    if (PROSE_DOCUMENT_EXTENSIONS.has(extname(path).toLowerCase()))
      return lines.map(() => MASKED_SOURCE_MARK)
    const masked = maskLexicalComments(text).split('\n')
    return lines.map((line, i) => {
      const kept = (masked[i] ?? '').trimEnd()
      // `#[Attr]` opens an attribute in some grammars and a comment in others: shown, tagged, never counted live.
      if (kept.trimStart().startsWith('#[')) {
        const tagged = `${kept} ${ATTRIBUTE_OR_COMMENT_MARK}`
        return kept === line.trimEnd() ? tagged : `${tagged} ${MASKED_SOURCE_MARK}`
      }
      const shown = opensAnyGrammarComment(path, kept.trimStart()) ? '' : kept
      if (shown === line.trimEnd()) return line
      return shown === '' ? MASKED_SOURCE_MARK : `${shown} ${MASKED_SOURCE_MARK}`
    })
  },
})
