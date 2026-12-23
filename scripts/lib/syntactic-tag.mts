/**
 * Shared `@syntactic-regex` exemption-tag grammar for BOTH static scanners: `scripts/lib/bl-audit-debt.mts`
 * (Bitter-Lesson heuristic ratchet) and `scripts/lib/semantic-regex-scan.ts` (semantic-regex ban).
 *
 *   @syntactic-regex: <kind> <citation> [— <reason>]
 *
 * - `<kind>` is one of the closed `SYNTACTIC_TAG_KINDS` (`rfc | wire-grammar | canary | redaction | lexer`), exact
 *   lowercase. A free-text opener (`the`, `closed`, `JSON`, `RFC`, `protocol-enum`) is not a kind and is rejected.
 * - `<citation>` sits strictly BEFORE the reason separator (`<kind> — RFC 9110` is `citation_after_separator`).
 *   What it must name depends on the kind:
 *   - `rfc` / `wire-grammar`: a concrete published standard (`STANDARD_CITATION_RE`: `RFC 9110`, `WHATWG`,
 *     `ECMA-262`, `ISO 8601`, `JSON`, `HTTP`, `GraphQL`, ...); `wire-grammar` also takes a concrete protocol / wire
 *     format (`WIRE_PROTOCOL_RE`: `PostgreSQL`, `MySQL`, `SQLite`, `OCI`, `Unicode`, `IPv4`, ...) or, in backticks
 *     only, the host codec export that implements the grammar. A bare code identifier never cites a standard
 *     (`citation_not_a_standard`).
 *   - `canary` / `redaction` / `lexer` (host primitives): a spec number (a digit), a backtick code span
 *     (`` `HOST_MARKER_RE` ``) or a code identifier with structure (`HOST_MARKER_RE`, `shieldToken()`, `ws.frame`); a
 *     bare camelCase word is not a citation. Plain English (`closed set`) is `citation_not_a_reference`.
 * - `[— <reason>]` is optional free text after an em dash (or ` -- ` / ` – `) and is never parsed.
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
  | 'citation_after_separator'
  | 'citation_not_a_standard'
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
/** Host-primitive citation shapes: a spec number, a backtick code span, or a structured code identifier. */
const SPEC_NUMBER_RE = /\d/
const CODE_SPAN_RE = /`[^`\s][^`]*`/
const CODE_IDENT_RE = /^[(]?[A-Za-z_$][\w$]*(?:_[\w$]+|\.[A-Za-z_$][\w$]*|\(\))[\w$.()]*[),;:]?$/
/** Whole-token, case-sensitive alternation over literal tokens (`.` escaped; `\d+` / ` ?` stay pattern syntax). */
const wholeTokenRe = (tokens: readonly string[]) =>
  new RegExp(`(?<![\\w-])(?:${tokens.join('|')})(?![\\w])`)
/** A concrete published standard. */
const STANDARD_CITATION_RE = wholeTokenRe([
  'RFC ?\\d+',
  'ISO(?:/IEC)? ?\\d+',
  'ECMA-262',
  'WHATWG',
  'IANA',
  'W3C',
  'GraphQL',
  'OIDC',
  'POSIX',
  'SQL',
  'HTML',
  'CSS',
  'DOM',
  'URL',
  'HTTP',
  'JSON',
  'JWT',
  'JWS',
  'JWE',
  'PEM',
  'DER',
  'ASN\\.1',
  'UTF-8',
  'MIME',
  'UUID',
  'SemVer',
  'YAML',
  'TOML',
  'XML',
  'RegExp',
  'WebSocket',
  'SSE',
])
/** A concrete wire protocol / format beyond the standards bodies (`wire-grammar` only). */
const WIRE_PROTOCOL_RE = wholeTokenRe([
  'PostgreSQL',
  'MySQL',
  'SQLite',
  'OCI',
  'Unicode',
  'IPv4',
  'IPv6',
  'TLS',
  'DNS',
  'TCP',
  'HAR',
])

function citationRejection(
  tagKind: SyntacticTagKind,
  citation: string,
): SyntacticTagRejection | null {
  switch (tagKind) {
    case 'rfc':
      return STANDARD_CITATION_RE.test(citation) ? null : 'citation_not_a_standard'
    case 'wire-grammar':
      return STANDARD_CITATION_RE.test(citation) ||
        WIRE_PROTOCOL_RE.test(citation) ||
        CODE_SPAN_RE.test(citation)
        ? null
        : 'citation_not_a_standard'
    case 'canary':
    case 'redaction':
    case 'lexer':
      return CODE_SPAN_RE.test(citation) ||
        citation.split(/\s+/).some(t => SPEC_NUMBER_RE.test(t) || CODE_IDENT_RE.test(t))
        ? null
        : 'citation_not_a_reference'
    default:
      return assertNever(tagKind)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled SyntacticTagKind ${JSON.stringify(x)}`)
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
  if (citation === '')
    return rejected(reason === '' ? 'missing_citation' : 'citation_after_separator')
  const rejection = citationRejection(word, citation)
  if (rejection !== null) return rejected(rejection)
  return { kind: 'valid', tagKind: word, citation, reason }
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
