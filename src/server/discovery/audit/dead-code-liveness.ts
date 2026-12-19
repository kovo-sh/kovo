/**
 * The ONE universal lexical liveness grammar for Tier 2 Judged citations (`verify/policy-corroboration/span-attestor.ts`
 * `SourceLiveness`), used by the run-close Judged pass and the offline trajectory replay.
 *
 * A cited line counts as executable only when it is NOT:
 *   - blank;
 *   - comment-only in ANY grammar a cited file can come from (the shared lexical dead-code mask — full-line comments and
 *     `"""` / `'''` docstring interiors — plus every grammar's line-comment opener: `#`, `--`, `//`, `/*`, `<!--`);
 *   - inside a prose document (Markdown / plain text / reStructuredText / AsciiDoc): no line of prose is executable.
 * Lexical only: zero call-graph or reachability analysis, so a Spring annotation, a Django decorator, a YAML policy
 * key, or a SQL grant line stays live exactly like a JS guard call. Masking more is the fail-closed direction: a live
 * `#[attr]` or `--flag` line only rejects the citation, never mints a Judged verdict.
 */
import { extname } from 'node:path'
import { maskDeadCode } from './dead-code-mask.ts'

/** Structurally `SourceLiveness`: per-line executable flags of one whole file (index `i` = line `i + 1`). */
export interface SpanLivenessGrammar {
  readonly liveLines: (path: string, text: string) => readonly boolean[]
}

/** Prose document formats: every line is text for humans, never code the app executes. */
// @syntactic-regex: file-format syntax (document container formats), never authz / role / tenancy vocabulary
const PROSE_DOCUMENT_EXTENSIONS: ReadonlySet<string> = new Set([
  '.md',
  '.markdown',
  '.mdx',
  '.txt',
  '.rst',
  '.adoc',
  '.asciidoc',
])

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

export const DEAD_CODE_LIVENESS: SpanLivenessGrammar = Object.freeze({
  liveLines: (path: string, text: string): readonly boolean[] => {
    const lines = text.split('\n')
    if (PROSE_DOCUMENT_EXTENSIONS.has(extname(path).toLowerCase())) return lines.map(() => false)
    const masked = maskDeadCode(text, 'lexical').split('\n')
    return lines.map((line, i) => {
      const kept = (masked[i] ?? '').trim()
      return kept !== '' && !opensAnyGrammarComment(line.trimStart())
    })
  },
})
