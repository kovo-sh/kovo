/**
 * Shared `@syntactic-regex` exemption-tag grammar for BOTH static scanners: `scripts/lib/bl-audit-debt.mts`
 * (Bitter-Lesson heuristic ratchet) and `scripts/lib/semantic-regex-scan.ts` (semantic-regex ban).
 *
 *   @syntactic-regex: <kind> <citation> [— <reason>]
 *
 * - `<kind>` is one of the closed `SYNTACTIC_TAG_KINDS` (`rfc | wire-grammar | canary | redaction | lexer`), exact
 *   lowercase. A free-text opener (`the`, `closed`, `JSON`, `RFC`, `protocol-enum`) is not a kind and is rejected.
 * - `<citation>` names the external grammar or host primitive the pattern implements. It is judged by token SHAPE
 *   only, never against a list of platform / spec names: it must carry a spec number (a digit, e.g. `9110`,
 *   `§5.6.2`, `ECMA-262`), a backtick code span (`` `HOST_MARKER_RE` ``), or a code identifier (`HOST_MARKER_RE`,
 *   `shieldToken()`, `ws.frame`). Plain English (`closed set`, `JSON names`) is not a citation.
 * - `[— <reason>]` is optional free text after an em dash (or ` -- `) and is never parsed.
 *
 * Tags are read from real comments only (TS leading / trailing comment ranges), so a string literal that spells the
 * tag never exempts anything.
 */
import ts from 'typescript-v6'

/** The closed exemption-kind enum (tenet 3: a tag kind is a discriminant, never free text). */
export const SYNTACTIC_TAG_KINDS = ['rfc', 'wire-grammar', 'canary', 'redaction', 'lexer'] as const
export type SyntacticTagKind = (typeof SYNTACTIC_TAG_KINDS)[number]

const SYNTACTIC_TAG_MARKER = '@syntactic-regex'

export type SyntacticTagRejection =
  | 'missing_kind'
  | 'unknown_kind'
  | 'missing_citation'
  | 'citation_not_a_reference'

export type SyntacticTag =
  | {
      readonly kind: 'valid'
      readonly tagKind: SyntacticTagKind
      readonly citation: string
      readonly reason: string
    }
  | {
      readonly kind: 'rejected'
      readonly rejection: SyntacticTagRejection
      /** The raw tag body after `@syntactic-regex:` (trimmed, comment closers stripped). */
      readonly raw: string
    }

const isTagKind = (word: string): word is SyntacticTagKind =>
  (SYNTACTIC_TAG_KINDS as readonly string[]).includes(word)

/** Tag body after the marker: up to the comment close, trimmed. */
const TAG_BODY_RE = /@syntactic-regex\s*:?([^\n]*)/
const COMMENT_CLOSE_RE = /\*\/.*$/
/** Reason separator: an em dash, or a spaced `--` / en dash. */
const REASON_SEP_RE = /\s*(?:—|\s--\s|\s–\s)\s*/
/** Citation token shapes: a spec number, a backtick code span, or a code identifier (`A_B`, `a.b`, `f()`, `aB`). */
const SPEC_NUMBER_RE = /\d/
const CODE_SPAN_RE = /`[^`\s][^`]*`/
const CODE_IDENT_RE =
  /^[(]?[A-Za-z_$][\w$]*(?:_[\w$]+|\.[A-Za-z_$][\w$]*|\(\)|[a-z][A-Z][\w$]*)[\w$.()]*[),;:]?$/

function isCitationToken(token: string): boolean {
  return SPEC_NUMBER_RE.test(token) || CODE_IDENT_RE.test(token)
}

/**
 * Parse one comment line / comment text holding the marker. `null` when the text does not carry the marker at all.
 */
export function parseSyntacticTag(text: string): SyntacticTag | null {
  const m = TAG_BODY_RE.exec(text)
  if (!m) return null
  const raw = m[1]!.replace(COMMENT_CLOSE_RE, '').trim()
  const rejected = (rejection: SyntacticTagRejection): SyntacticTag => ({
    kind: 'rejected',
    rejection,
    raw,
  })
  const head = /^(\S+)\s*([^]*)$/.exec(raw)
  if (!head) return rejected('missing_kind')
  const word = head[1]!
  if (!isTagKind(word)) return rejected('unknown_kind')
  const rest = head[2]!
  const sep = REASON_SEP_RE.exec(rest)
  const citation = (sep ? rest.slice(0, sep.index) : rest).trim()
  const reason = sep ? rest.slice(sep.index + sep[0].length).trim() : ''
  // `<kind> — RFC 9110 §5.6.2 ...` puts the citation right after the dash: the reference may sit in either slot.
  const body = rest.trim()
  if (body === '') return rejected('missing_citation')
  const isReference = CODE_SPAN_RE.test(body) || body.split(/\s+/).some(isCitationToken)
  if (!isReference) return rejected('citation_not_a_reference')
  return { kind: 'valid', tagKind: word, citation: citation === '' ? reason : citation, reason }
}

export interface LocatedSyntacticTag {
  /** 1-based line holding the `@syntactic-regex` marker. */
  readonly line: number
  /** 1-based last line of the comment holding the marker (the code it tags starts on the next line). */
  readonly commentEndLine: number
  readonly tag: SyntacticTag
}

/**
 * Every `@syntactic-regex` marker inside a real comment of `sf` (deduplicated by comment position), sorted by line.
 * A source text that never spells the marker costs one `includes` and no walk.
 */
export function collectSyntacticTags(sf: ts.SourceFile): LocatedSyntacticTag[] {
  const text = sf.text
  if (!text.includes(SYNTACTIC_TAG_MARKER)) return []
  const seen = new Set<number>()
  const out: LocatedSyntacticTag[] = []
  const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
  const take = (pos: number, end: number): void => {
    if (seen.has(pos)) return
    seen.add(pos)
    const comment = text.slice(pos, end)
    if (!comment.includes(SYNTACTIC_TAG_MARKER)) return
    const commentEndLine = lineOf(end)
    let offset = 0
    for (const line of comment.split('\n')) {
      const tag = parseSyntacticTag(line)
      if (tag !== null) out.push({ line: lineOf(pos + offset), commentEndLine, tag })
      offset += line.length + 1
    }
  }
  const visit = (node: ts.Node): void => {
    // Every comment is trivia right after some node or token boundary: before a node (`const X = // tag`) it is a
    // trailing / leading range at that node's `pos`; before a bare token (`)\n // tag\n .replace(`) it is a range
    // at the preceding node's `end`.
    for (const at of [node.pos, node.end]) {
      ts.forEachTrailingCommentRange(text, at, take)
      ts.forEachLeadingCommentRange(text, at, take)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  // Comments after the last statement are trivia of the EOF token.
  ts.forEachTrailingCommentRange(text, sf.endOfFileToken.pos, take)
  ts.forEachLeadingCommentRange(text, sf.endOfFileToken.pos, take)
  return out.sort((a, b) => a.line - b.line)
}
