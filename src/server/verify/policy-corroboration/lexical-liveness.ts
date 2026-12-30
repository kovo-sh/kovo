/**
 * The ONE universal lexical liveness grammar for Tier 2 Judged citations (`span-attestor.ts` `SourceLiveness`), used by
 * the run-close Judged pass and the offline trajectory replay. Pure string scanning: zero parser, AST or IR imports.
 *
 * A cited line counts as executable only when it is NOT:
 *   - blank, or punctuation only once comments and prose strings are blanked (`}`, `{/* … *\/}`, `""")`): a live line
 *     carries at least one letter or digit of code, so a closing brace never turns a span of comments into source;
 *   - comment-only in ANY grammar a cited file can come from (`//`, `/* … *\/`, `# ` and `<!-- … -->` comments wherever
 *     they open, `"""` / `'''` strings with their delimiters, a string literal standing alone as a statement (a
 *     one-line docstring, its prefix included), plus every grammar's line-comment opener: `#` (an ECMAScript `#member` is code), `--`, `//`,
 *     `/*`, `<!--`);
 *   - inside a prose document (Markdown / plain text / reStructuredText / AsciiDoc): no line of prose is executable.
 * Lexical only: zero call-graph or reachability analysis, so a Spring annotation, a Django decorator, a YAML policy
 * key, or a SQL grant line stays live exactly like a JS guard call. Rust has no `#` comment, so a `#[attr]` / `#![attr]`
 * line of a `.rs` file is live too. Masking more is the fail-closed direction: a live `#[attr]` line of any other file, or
 * a `--flag` line, only rejects the citation, never mints a Judged verdict. `maskedLines` still SHOWS such a line-leading
 * `#[` line, tagged `ATTRIBUTE_OR_COMMENT_MARK`, so the span-claim check can see a guard attribute, and a
 * triple-quoted string inside an expression, tagged `STRING_LITERAL_MARK`, so it can see what a sink is handed.
 */
import { extname } from 'node:path'
import {
  ATTRIBUTE_OR_COMMENT_MARK,
  MASKED_SOURCE_MARK,
  STRING_LITERAL_MARK,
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
 * What one character of a source file is:
 *   - `code`: executable text, ordinary strings included;
 *   - `masked_prose`: a comment, or a string literal that is a statement of its own (a docstring);
 *   - `expr_triple_string`: a `"""` / `'''` literal inside an expression (a query passed to a call). Its text is data the
 *     code uses: shown to a reader, but never executable by itself.
 */
type LexicalSpanKind = 'code' | 'masked_prose' | 'expr_triple_string'

/** A run of characters of one kind other than `code`, in file order. */
interface LexicalSpan {
  readonly kind: Exclude<LexicalSpanKind, 'code'>
  readonly from: number
  readonly to: number
}

/** `text` with every span of a `hidden` kind blanked: line breaks, and so every line and offset, stay in place. */
function blankSpans(
  text: string,
  spans: readonly LexicalSpan[],
  hidden: (kind: LexicalSpan['kind']) => boolean,
): string {
  let out = ''
  let at = 0
  for (const { kind, from, to } of spans) {
    if (!hidden(kind)) continue
    out += text.slice(at, from)
    for (let k = from; k < to; k += 1) out += text[k] === '\n' || text[k] === '\r' ? text[k] : ' '
    at = to
  }
  return out + text.slice(at)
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

/** Every string prefix letter of the triple-quote grammar (raw, unicode, bytes, formatted), folded. */
const STRING_PREFIX_LETTERS = 'rubf'

/** Index of the `"""` / `'''` that opens at `k`, past its string prefix (`r"""`, `Rb'''`), or -1. */
function tripleQuoteOpen(text: string, k: number): number {
  let open = k
  while (open < text.length && STRING_PREFIX_LETTERS.includes(text[open]!.toLowerCase())) open += 1
  const q = text[open]
  return (q === '"' || q === "'") && text[open + 1] === q && text[open + 2] === q ? open : -1
}

/** The code characters after which a line break ends no statement: what follows is still their operand. */
const AWAITS_OPERAND = '([,=+\\'

/**
 * Every span of `text` that is no code, in order: comments (`//`, `/* … *\/`, `# `, `<!-- … -->`), `"""` / `'''` strings
 * (delimiters included) and every string literal that is a whole statement. A string is prose only at statement position
 * (it heads its line, no code before it awaits an operand and nothing follows it), a triple-quoted one with its prefix; any
 * other one is part of an expression. Other plain strings and backtick templates are skipped, so their content never
 * opens a comment or a block.
 */
function lexicalSpansOf(text: string): readonly LexicalSpan[] {
  const spans: LexicalSpan[] = []
  let atLineHead = true
  // The last character of code before `k` (`''`: none yet).
  let lastCode = ''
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
      spans.push({ kind: 'masked_prose', from: k, to: commentEnd })
      k = commentEnd
      continue
    }
    const isOperand = lastCode !== '' && AWAITS_OPERAND.includes(lastCode)
    // Mid-line, a prefix was already read as code: only a line-head one belongs to the statement.
    const triple = lineHead || c === '"' || c === "'" ? tripleQuoteOpen(text, k) : -1
    if (triple >= 0) {
      const close = tripleQuoteClose(text, triple, text[triple]!)
      const end = close >= 0 ? close + 3 : triple + 3
      const isStatement = lineHead && !isOperand && endsStatement(text, end)
      // An unclosed quote holds no string: only its delimiter is masked.
      const kind = isStatement || close < 0 ? 'masked_prose' : 'expr_triple_string'
      spans.push({ kind, from: kind === 'masked_prose' ? k : triple, to: end })
      if (kind === 'expr_triple_string') lastCode = text[triple]!
      k = end
      continue
    }
    if (c === '"' || c === "'") {
      const end = skipLineString(text, k)
      if (lineHead && !isOperand && endsStatement(text, end))
        spans.push({ kind: 'masked_prose', from: k, to: end })
      k = end
    } else if (c === '`') {
      const close = backtickClose(text, k)
      k = close < 0 ? text.length : close + 1
    } else k += 1
    lastCode = c
  }
  return spans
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

/** Rust sources: `#` opens no comment there, only an attribute. */
// @syntactic-regex: wire-grammar IANA media-type file extension of Rust sources — never authz / role / tenancy vocabulary
const RUST_EXTENSIONS: ReadonlySet<string> = new Set(['.rs'])

/** Whether `body` (a line's text from its first non-blank character) opens a Rust attribute: `#[attr]` or `#![attr]`. */
const opensRustAttribute = (path: string, body: string): boolean =>
  (body.startsWith('#[') || body.startsWith('#![')) &&
  RUST_EXTENSIONS.has(extname(path).toLowerCase())

// @syntactic-regex: wire-grammar ECMAScript PrivateIdentifier (`#` + IdentifierStart) — never a word list
const PRIVATE_MEMBER = /^#[\p{ID_Start}$_]/u

/**
 * Whether `body` (a line of the file at `path`, from its first non-blank character) opens a comment in any grammar the file
 * can use. `#guard(user) {` is a class member in ECMAScript and `#[guard]` an attribute in Rust: neither is a comment.
 */
function opensAnyGrammarComment(path: string, body: string): boolean {
  if (PRIVATE_MEMBER.test(body) && ECMASCRIPT_EXTENSIONS.has(extname(path).toLowerCase()))
    return false
  if (opensRustAttribute(path, body)) return false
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
    const masked = blankSpans(text, lexicalSpansOf(text), () => true).split('\n')
    return lines.map((_line, i) => {
      const kept = masked[i] ?? ''
      return CODE_TOKEN.test(kept) && !opensAnyGrammarComment(path, kept.trimStart())
    })
  },
  maskedLines: (path: string, text: string): readonly string[] => {
    const lines = text.split('\n')
    if (PROSE_DOCUMENT_EXTENSIONS.has(extname(path).toLowerCase()))
      return lines.map(() => MASKED_SOURCE_MARK)
    const spans = lexicalSpansOf(text)
    const masked = blankSpans(text, spans, kind => kind === 'masked_prose').split('\n')
    const code = blankSpans(text, spans, () => true).split('\n')
    return lines.map((line, i) => {
      const kept = (masked[i] ?? '').trimEnd()
      const live = (code[i] ?? '').trimEnd()
      // Text of a string literal in an expression: shown as it is, tagged, and never read as a comment of its own.
      if (live !== kept) {
        const tagged = `${kept} ${STRING_LITERAL_MARK}`
        return kept === line.trimEnd() ? tagged : `${tagged} ${MASKED_SOURCE_MARK}`
      }
      // `#[Attr]` opens an attribute in some grammars and a comment in others (never in Rust): shown, tagged, never counted live.
      const body = kept.trimStart()
      if (body.startsWith('#[') && !opensRustAttribute(path, body)) {
        const tagged = `${kept} ${ATTRIBUTE_OR_COMMENT_MARK}`
        return kept === line.trimEnd() ? tagged : `${tagged} ${MASKED_SOURCE_MARK}`
      }
      const shown = opensAnyGrammarComment(path, body) ? '' : kept
      if (shown === line.trimEnd()) return line
      return shown === '' ? MASKED_SOURCE_MARK : `${shown} ${MASKED_SOURCE_MARK}`
    })
  },
})
